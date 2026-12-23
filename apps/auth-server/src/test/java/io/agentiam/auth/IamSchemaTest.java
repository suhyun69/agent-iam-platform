package io.agentiam.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.agentiam.auth.contract.AuthAudit;
import io.agentiam.test.DbFaults;
import io.agentiam.test.Race;
import io.agentiam.test.TestDatabase;
import java.util.Arrays;
import java.util.UUID;
import javax.sql.DataSource;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.dao.DataAccessException;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.transaction.support.TransactionTemplate;

/** migration을 빈 DB에 적용한 뒤, 코드가 틀려도 DB가 막아야 하는 것을 확인한다. */
@SpringBootTest
@ActiveProfiles("local")
@Import(TestDatabase.Iam.class)
class IamSchemaTest {

    @Autowired
    JdbcTemplate jdbc;

    @Autowired
    DataSource dataSource;

    @Autowired
    TransactionTemplate transaction;

    @Autowired
    AuthAudit audit;

    final UUID member = UUID.randomUUID();
    final UUID connection = UUID.randomUUID();
    final UUID delegation = UUID.randomUUID();

    @Test
    void connectsAsTheIamRole() {
        assertThat(jdbc.queryForObject("SELECT current_user", String.class)).isEqualTo("iam");
        assertThatThrownBy(() -> jdbc.execute("CREATE TABLE member.intruder (id int)"))
                .isInstanceOf(DataAccessException.class).hasMessageContaining("permission denied");
    }

    @Test
    void emailIsUniqueAndNormalized() {
        account(member, member + "@example.test");

        rejected("accounts_email_key", () -> account(UUID.randomUUID(), member + "@example.test"));
        rejected("accounts_email_normalized", () -> account(UUID.randomUUID(), "A" + member + "@example.test"));
        rejected("accounts_email_normalized", () -> account(UUID.randomUUID(), " " + member + "@example.test"));
    }

    @Test
    void connectionHasOneDelegation() {
        grant();

        rejected("delegations_one_per_connection", () -> delegation(UUID.randomUUID(), connection));
    }

    @Test
    void delegationAndAuthorizationAreBoundOneToOne() {
        grant();
        var first = authorization(null);
        bind(first, delegation);
        var otherConnection = UUID.randomUUID();
        var otherDelegation = UUID.randomUUID();
        connection(otherConnection);
        delegation(otherDelegation, otherConnection);

        rejected("grant_bindings_one_per_delegation", () -> bind(authorization(null), delegation));
        rejected("grant_bindings_pkey", () -> bind(first, otherDelegation));
        rejected("oauth_authorization_id_fkey", () -> bind("missing", otherDelegation));
    }

    @Test
    void endedStateNeedsTimeAndReason() {
        grant();

        rejected("delegations_ended",
                () -> jdbc.update("UPDATE delegations SET status = 'REVOKED' WHERE delegation_id = ?", delegation));
        rejected("delegations_ended",
                () -> jdbc.update("UPDATE delegations SET ended_at = now() WHERE delegation_id = ?", delegation));
        rejected("connections_ended", () -> jdbc.update(
                "UPDATE connections SET status = 'DISCONNECTED' WHERE connection_id = ?", connection));
    }

    @Test
    void refreshTokenBelongsToOneAuthorization() {
        authorization("token-" + member);

        rejected("oauth2_authorization_refresh_key", () -> authorization("token-" + member));
    }

    @Test
    void lifecycleAuditIsWrittenOnce() {
        var ended = new AuthAudit.Event(AuthAudit.Type.DELEGATION_ENDED, member, "claude-code", connection, delegation,
                "MEMBER_REVOKED");
        var denied = new AuthAudit.Event(AuthAudit.Type.POLICY_DENIED, member, "claude-code", connection, delegation,
                "DELEGATION_REVOKED");

        var outcomes = Race.run(10, () -> {
            audit.record(ended);
            return true;
        });
        audit.record(denied);
        audit.record(denied);

        assertThat(outcomes).filteredOn(Race.Outcome::succeeded).hasSize(1);
        assertThat(auditCount()).isEqualTo(3);
        rejected("auth_audit_events_delegation", () -> audit.record(
                new AuthAudit.Event(AuthAudit.Type.DELEGATION_CREATED, member, null, null, null, null)));
    }

    @Test
    void everyAuditTypeIsAccepted() {
        Arrays.stream(AuthAudit.Type.values()).forEach(
                type -> audit.record(new AuthAudit.Event(type, member, null, null, delegation, null)));

        assertThat(auditCount()).isEqualTo(AuthAudit.Type.values().length);
    }

    @Test
    void faultsRollBackTheWholeTransaction() {
        var event = new AuthAudit.Event(AuthAudit.Type.ACCOUNT_DISABLED, member, null, null, null, null);
        Runnable work = () -> transaction.executeWithoutResult(status -> {
            account(member, member + "@example.test");
            audit.record(event);
        });

        try (var ignored = DbFaults.failInserts(dataSource, "auth_audit_events")) {
            assertThatThrownBy(work::run).hasMessageContaining("test fault");
        }
        try (var ignored = DbFaults.crashOnInsert(dataSource, "auth_audit_events")) {
            assertThatThrownBy(work::run).isInstanceOf(RuntimeException.class);
        }
        assertThat(accountCount()).isZero();

        work.run();
        assertThat(accountCount()).isEqualTo(1);
        try (var ignored = DbFaults.lockRows(dataSource, "SELECT 1 FROM accounts WHERE member_id = ? FOR UPDATE", member)) {
            assertThatThrownBy(() -> jdbc.queryForList(
                    "SELECT 1 FROM accounts WHERE member_id = ? FOR UPDATE NOWAIT", member))
                    .isInstanceOf(DataAccessException.class);
        }
        assertThat(jdbc.queryForList("SELECT 1 FROM accounts WHERE member_id = ? FOR UPDATE NOWAIT", member)).hasSize(1);
    }

    private void grant() {
        account(member, member + "@example.test");
        connection(connection);
        delegation(delegation, connection);
    }

    private void connection(UUID id) {
        jdbc.update("INSERT INTO connections (connection_id, member_id, registered_client_id) VALUES (?, ?, ?)",
                id, member, client());
    }

    private void account(UUID id, String email) {
        jdbc.update("INSERT INTO accounts (member_id, email, password_hash) VALUES (?, ?, 'x')", id, email);
    }

    private void delegation(UUID id, UUID connectionId) {
        jdbc.update("INSERT INTO delegations (delegation_id, connection_id, expires_at) "
                + "VALUES (?, ?, now() + interval '30 days')", id, connectionId);
    }

    private String client() {
        var id = UUID.randomUUID().toString();
        jdbc.update("""
                INSERT INTO oauth2_registered_client (id, client_id, client_name, client_authentication_methods,
                    authorization_grant_types, scopes, client_settings, token_settings)
                VALUES (?, ?, 'test', 'none', 'authorization_code', 'member:read', '{}', '{}')
                """, id, id);
        return id;
    }

    private String authorization(String refreshToken) {
        var id = UUID.randomUUID().toString();
        jdbc.update("""
                INSERT INTO oauth2_authorization
                    (id, registered_client_id, principal_name, authorization_grant_type, refresh_token_value)
                VALUES (?, 'client', ?, 'authorization_code', ?)
                """, id, member.toString(), refreshToken);
        return id;
    }

    private void bind(String authorizationId, UUID delegationId) {
        jdbc.update("INSERT INTO grant_bindings (oauth_authorization_id, delegation_id) VALUES (?, ?)",
                authorizationId, delegationId);
    }

    private int auditCount() {
        return jdbc.queryForObject("SELECT count(*) FROM auth_audit_events WHERE member_id = ?", Integer.class, member);
    }

    private int accountCount() {
        return jdbc.queryForObject("SELECT count(*) FROM accounts WHERE member_id = ?", Integer.class, member);
    }

    private static void rejected(String constraint, Runnable insert) {
        assertThatThrownBy(insert::run).isInstanceOf(DataIntegrityViolationException.class)
                .hasMessageContaining(constraint);
    }
}
