package io.agentiam.auth.delegation;

import static org.assertj.core.api.Assertions.assertThat;

import io.agentiam.auth.contract.DelegationLifecycle;
import io.agentiam.auth.contract.DelegationLifecycle.Created;
import io.agentiam.security.Scopes;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.support.TransactionTemplate;

/** 새 ID로 데이터를 만들고 저장된 상태를 읽는다. DB를 함께 쓰므로 자기가 만든 ID만 본다. */
public final class DelegationFixture {

    /** 연결과 위임의 저장된 상태. */
    public record State(String connection, String delegation, String endReason, int version, Instant endedAt) {
    }

    private final JdbcTemplate jdbc;
    private final TransactionTemplate transaction;
    private final DelegationLifecycle lifecycle;

    public final String client = UUID.randomUUID().toString();

    public DelegationFixture(JdbcTemplate jdbc, TransactionTemplate transaction, DelegationLifecycle lifecycle) {
        this.jdbc = jdbc;
        this.transaction = transaction;
        this.lifecycle = lifecycle;
        jdbc.update("""
                INSERT INTO oauth2_registered_client (id, client_id, client_name, client_authentication_methods,
                    authorization_grant_types, scopes, client_settings, token_settings)
                VALUES (?, ?, 'test', 'none', 'authorization_code', 'member:read', '{}', '{}')
                """, client, publicClientId());
    }

    public String publicClientId() {
        return "public-" + client;
    }

    public UUID member() {
        var member = UUID.randomUUID();
        jdbc.update("INSERT INTO accounts (member_id, email, password_hash) VALUES (?, ?, 'x')",
                member, member + "@example.test");
        return member;
    }

    /** code만 있고 토큰은 없는 authorization. */
    public String authorization(UUID member) {
        var id = UUID.randomUUID().toString();
        jdbc.update("""
                INSERT INTO oauth2_authorization (id, registered_client_id, principal_name, authorization_grant_type,
                    authorization_code_value, authorization_code_issued_at, authorization_code_expires_at)
                VALUES (?, ?, ?, 'authorization_code', ?, now(), now() + interval '5 minutes')
                """, id, client, member.toString(), "code-" + id);
        return id;
    }

    /** 동의 한 번. authorization과 위임을 같은 트랜잭션에 저장한다. */
    public Created consent(UUID member) {
        return transaction.execute(status ->
                lifecycle.create(member, client, authorization(member), Scopes.ALL));
    }

    public String authorizationOf(Created created) {
        return jdbc.queryForObject("SELECT oauth_authorization_id FROM grant_bindings WHERE delegation_id = ?",
                String.class, created.delegationId());
    }

    public void expireCode(Created created) {
        jdbc.update("UPDATE oauth2_authorization SET authorization_code_expires_at = now() WHERE id = ?",
                authorizationOf(created));
    }

    public void issueToken(Created created) {
        jdbc.update("UPDATE oauth2_authorization SET access_token_value = ? WHERE id = ?",
                "token-" + created.delegationId(), authorizationOf(created));
    }

    /** DB 시계는 움직이지 못하므로 만들어진 시각과 기한을 과거로 옮긴다. */
    public void expireDelegation(Created created) {
        jdbc.update("""
                UPDATE delegations SET created_at = now() - interval '30 days', expires_at = now()
                WHERE delegation_id = ?
                """, created.delegationId());
    }

    public State state(Created created) {
        return jdbc.queryForObject("""
                SELECT c.status AS connection, d.status AS delegation, d.end_reason, d.version, d.ended_at
                FROM delegations d JOIN connections c USING (connection_id) WHERE d.delegation_id = ?
                """, (rs, n) -> new State(rs.getString("connection"), rs.getString("delegation"),
                rs.getString("end_reason"), rs.getInt("version"),
                rs.getTimestamp("ended_at") == null ? null : rs.getTimestamp("ended_at").toInstant()),
                created.delegationId());
    }

    public void assertActive(Created created) {
        assertThat(state(created)).isEqualTo(new State("ACTIVE", "ACTIVE", null, 1, null));
        assertThat(endAudits(created)).isEmpty();
    }

    /** 연결과 위임이 함께 끝났고 감사가 한 건이다. */
    public void assertEnded(Created created, String status, String reason) {
        var state = state(created);
        assertThat(state).isEqualTo(new State("DISCONNECTED", status, reason, 2, state.endedAt()));
        assertThat(endAudits(created)).containsExactly(reason);
    }

    /** 종료 감사의 reason_code. */
    public List<String> endAudits(Created created) {
        return jdbc.queryForList(
                "SELECT reason_code FROM auth_audit_events WHERE delegation_id = ? AND type = 'DELEGATION_ENDED'",
                String.class, created.delegationId());
    }

    public List<String> audits(UUID member) {
        return jdbc.queryForList("SELECT type FROM auth_audit_events WHERE member_id = ? ORDER BY occurred_at",
                String.class, member);
    }

    public int activeDelegations(UUID member) {
        return jdbc.queryForObject("""
                SELECT count(*) FROM delegations d JOIN connections c USING (connection_id)
                WHERE c.member_id = ? AND (d.status = 'ACTIVE' OR c.status = 'ACTIVE')
                """, Integer.class, member);
    }

    /** 다른 트랜잭션이 행 잠금을 기다리기 시작할 때까지 기다린다. */
    public void awaitLockWait() {
        var deadline = System.nanoTime() + Duration.ofSeconds(10).toNanos();
        while (jdbc.queryForObject("""
                SELECT count(*) FROM pg_stat_activity
                WHERE datname = current_database() AND wait_event_type = 'Lock'
                """, Integer.class) == 0) {
            assertThat(System.nanoTime()).as("잠금을 기다리는 트랜잭션이 없다").isLessThan(deadline);
            Thread.onSpinWait();
        }
    }
}
