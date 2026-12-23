package io.agentiam.member;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.agentiam.test.Race;
import io.agentiam.test.TestDatabase;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.dao.DataAccessException;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ActiveProfiles;

/** migration을 빈 DB에 적용한 뒤, 코드가 틀려도 DB가 막아야 하는 것을 확인한다. */
@SpringBootTest
@ActiveProfiles("local")
@Import(TestDatabase.Member.class)
class MemberSchemaTest {

    @Autowired
    JdbcTemplate jdbc;

    final UUID member = UUID.randomUUID();

    @Test
    void connectsAsTheMemberRole() {
        assertThat(jdbc.queryForObject("SELECT current_user", String.class)).isEqualTo("member");
        assertThatThrownBy(() -> jdbc.execute("CREATE TABLE iam.intruder (id int)"))
                .isInstanceOf(DataAccessException.class).hasMessageContaining("permission denied");
    }

    @Test
    void memberHasOneProfile() {
        var outcomes = Race.run(10, () -> profile(member, "회원-1"));

        assertThat(outcomes).filteredOn(Race.Outcome::succeeded).hasSize(1);
        rejected("member_profiles_pkey", () -> profile(member, "회원-2"));
    }

    @Test
    void displayNameIsBounded() {
        assertThat(profile(UUID.randomUUID(), "가".repeat(50))).isEqualTo(1);
        for (var name : new String[] {"", " a", "a ", "가".repeat(51)}) {
            rejected("member_profiles_display_name", () -> profile(UUID.randomUUID(), name));
        }
    }

    @Test
    void idempotencyKeyIsUniquePerPrincipalAndOperation() {
        idempotency(member, "conn-1", "PROFILE_UPDATE", "key");

        rejected("idempotency_requests_pkey", () -> idempotency(member, "conn-1", "PROFILE_UPDATE", "key"));

        idempotency(UUID.randomUUID(), "conn-1", "PROFILE_UPDATE", "key");
        idempotency(member, "conn-2", "PROFILE_UPDATE", "key");
        idempotency(member, "conn-1", "OTHER", "key");
        idempotency(member, "conn-1", "PROFILE_UPDATE", "key-2");
    }

    @Test
    void successfulChangeHasOneAudit() {
        audit("PROFILE_UPDATE", "SUCCESS", "member", null, 2L, UUID.randomUUID());

        rejected("member_audit_events_update_key",
                () -> audit("PROFILE_UPDATE", "SUCCESS", "member", null, 2L, UUID.randomUUID()));
        rejected("member_audit_events_version",
                () -> audit("PROFILE_UPDATE", "SUCCESS", "member", null, null, UUID.randomUUID()));

        audit("PROFILE_UPDATE", "DENIED", "member", null, null, null);
        audit("PROFILE_UPDATE", "DENIED", "member", null, null, null);
        audit("PROFILE_READ", "SUCCESS", "member", null, null, UUID.randomUUID());
        audit("PROFILE_READ", "SUCCESS", "member", null, null, UUID.randomUUID());
    }

    @Test
    void successNeedsADecisionAndDelegationIds() {
        rejected("member_audit_events_decision", () -> audit("PROFILE_READ", "SUCCESS", "member", null, null, null));
        rejected("member_audit_events_principal",
                () -> audit("PROFILE_READ", "SUCCESS", "delegated_connection", null, null, UUID.randomUUID()));
        rejected("member_audit_events_principal",
                () -> audit("PROFILE_READ", "SUCCESS", "member", UUID.randomUUID(), null, UUID.randomUUID()));

        audit("PROFILE_READ", "SUCCESS", "delegated_connection", UUID.randomUUID(), null, UUID.randomUUID());
    }

    private int profile(UUID id, String name) {
        return jdbc.update("INSERT INTO member_profiles (member_id, display_name) VALUES (?, ?)", id, name);
    }

    private void idempotency(UUID id, String principal, String operation, String key) {
        jdbc.update("INSERT INTO idempotency_requests (member_id, principal_key, operation, idempotency_key, "
                + "request_hash, result) VALUES (?, ?, ?, ?, ?, '{}')", id, principal, operation, key, new byte[32]);
    }

    private void audit(
            String action, String outcome, String principalType, UUID delegation, Long version, UUID decision) {
        jdbc.update("INSERT INTO member_audit_events (event_id, action, outcome, member_id, principal_type, client_id, "
                + "connection_id, delegation_id, target_id, profile_version, decision_id) "
                + "VALUES (?, ?, ?, ?, ?, 'web', ?, ?, ?, ?, ?)", UUID.randomUUID(), action, outcome, member,
                principalType, delegation, delegation, member, version, decision);
    }

    private static void rejected(String constraint, Runnable insert) {
        assertThatThrownBy(insert::run).isInstanceOf(DataIntegrityViolationException.class)
                .hasMessageContaining(constraint);
    }
}
