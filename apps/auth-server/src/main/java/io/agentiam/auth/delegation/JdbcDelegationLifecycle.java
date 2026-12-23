package io.agentiam.auth.delegation;

import io.agentiam.auth.contract.AuthAudit;
import io.agentiam.auth.contract.DelegationLifecycle;
import io.agentiam.auth.contract.EndReason;
import io.agentiam.security.Scopes;
import io.agentiam.tla.TlaAction;
import java.time.Duration;
import java.util.Set;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

/**
 * 끝난 시각에는 {@code clock_timestamp()}를 쓴다. {@code now()}는 트랜잭션을 시작한 시각이라, 잠금을 기다렸다면
 * 위임이 만들어진 시각보다 앞설 수 있다.
 */
@Component
@Transactional
class JdbcDelegationLifecycle implements DelegationLifecycle {

    private final JdbcClient jdbc;
    private final DelegationRows rows;
    private final AuthAudit audit;
    private final Duration ttl;

    JdbcDelegationLifecycle(JdbcClient jdbc, DelegationRows rows, AuthAudit audit,
            @Value("${agent-iam.ttl.delegation}") Duration ttl) {
        this.jdbc = jdbc;
        this.rows = rows;
        this.audit = audit;
        this.ttl = ttl;
    }

    @Override
    @Transactional(propagation = Propagation.MANDATORY)
    @TlaAction({"R09.Create", "R12.Create", "R13.Consent", "R16.Create", "R20.Consent"})
    public Created create(UUID memberId, String registeredClientId, String oauthAuthorizationId, Set<String> scopes) {
        if (scopes.isEmpty() || !Scopes.ALL.containsAll(scopes)) {
            throw new IllegalArgumentException("위임할 수 없는 scope: " + scopes);
        }
        // 정지가 먼저 커밋되면 여기서 거절되고, 생성이 먼저면 정지가 기다렸다가 이 위임도 끝낸다.
        if (!rows.lockAccount(memberId).filter("ACTIVE"::equals).isPresent()) {
            throw new AccountNotActiveException(memberId);
        }
        var created = new Created(UUID.randomUUID(), UUID.randomUUID());
        jdbc.sql("""
                INSERT INTO connections (connection_id, member_id, registered_client_id, created_at)
                VALUES (?, ?, ?, clock_timestamp())
                """).params(created.connectionId(), memberId, registeredClientId).update();
        jdbc.sql("""
                INSERT INTO delegations (delegation_id, connection_id, created_at, expires_at)
                SELECT ?, ?, t.now, t.now + make_interval(secs => ?) FROM (SELECT clock_timestamp() AS now) t
                """).params(created.delegationId(), created.connectionId(), (double) ttl.toSeconds()).update();
        for (var scope : scopes) {
            jdbc.sql("INSERT INTO delegation_scopes (delegation_id, scope) VALUES (?, ?)")
                    .params(created.delegationId(), scope).update();
        }
        jdbc.sql("INSERT INTO grant_bindings (oauth_authorization_id, delegation_id) VALUES (?, ?)")
                .params(oauthAuthorizationId, created.delegationId()).update();
        var clientId = jdbc.sql("SELECT client_id FROM oauth2_registered_client WHERE id = ?")
                .param(registeredClientId).query(String.class).single();
        audit.record(new AuthAudit.Event(AuthAudit.Type.DELEGATION_CREATED, memberId, clientId,
                created.connectionId(), created.delegationId(), null));
        return created;
    }

    @Override
    @TlaAction({"R08.Revoke", "R09.Revoke", "R12.End", "R16.Revoke"})
    public boolean end(UUID delegationId, EndReason reason) {
        var row = rows.lock(delegationId).orElse(null);
        if (row == null) {
            return false;
        }
        var ended = jdbc.sql("""
                UPDATE delegations
                SET status = ?, version = version + 1, ended_at = clock_timestamp(), end_reason = ?
                WHERE delegation_id = ? AND status = 'ACTIVE'
                """).params(reason.status().name(), reason.name(), delegationId).update();
        if (ended == 0) {
            return false;
        }
        jdbc.sql("""
                UPDATE connections SET status = 'DISCONNECTED', disconnected_at = clock_timestamp()
                WHERE connection_id = ? AND status = 'ACTIVE'
                """).param(row.connectionId()).update();
        audit.record(new AuthAudit.Event(AuthAudit.Type.DELEGATION_ENDED, row.memberId(), row.clientId(),
                row.connectionId(), delegationId, reason.name()));
        return true;
    }

    @Override
    @TlaAction("R13.Disable")
    public boolean disableAccount(UUID memberId) {
        // 로그인 세대도 올려 정지 전의 session을 모두 무효로 만든다.
        // 이 UPDATE가 계정 행을 잠근다. 다음 문장은 그동안 커밋된 위임까지 본다(READ COMMITTED).
        if (!changeAccount(memberId, "ACTIVE", "DISABLED", AuthAudit.Type.ACCOUNT_DISABLED)) {
            return false;
        }
        jdbc.sql("""
                SELECT d.delegation_id FROM delegations d JOIN connections c USING (connection_id)
                WHERE c.member_id = ? AND d.status = 'ACTIVE'
                """).param(memberId).query(UUID.class).list()
                .forEach(delegationId -> end(delegationId, EndReason.ACCOUNT_DISABLED));
        return true;
    }

    @Override
    @TlaAction("R13.Enable")
    public boolean enableAccount(UUID memberId) {
        return changeAccount(memberId, "DISABLED", "ACTIVE", AuthAudit.Type.ACCOUNT_ENABLED);
    }

    private boolean changeAccount(UUID memberId, String from, String to, AuthAudit.Type type) {
        var changed = jdbc.sql("""
                UPDATE accounts
                SET status = ?, updated_at = clock_timestamp(), login_generation = login_generation + ?
                WHERE member_id = ? AND status = ?
                """).params(to, to.equals("DISABLED") ? 1 : 0, memberId, from).update() == 1;
        if (changed) {
            audit.record(new AuthAudit.Event(type, memberId, null, null, null, null));
        }
        return changed;
    }
}
