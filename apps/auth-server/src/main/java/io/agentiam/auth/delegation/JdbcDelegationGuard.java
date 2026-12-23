package io.agentiam.auth.delegation;

import io.agentiam.api.PolicyDecision.Reason;
import io.agentiam.auth.contract.DelegationGuard;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

@Component
@Transactional(propagation = Propagation.MANDATORY)
class JdbcDelegationGuard implements DelegationGuard {

    private final JdbcClient jdbc;
    private final DelegationRows rows;

    JdbcDelegationGuard(JdbcClient jdbc, DelegationRows rows) {
        this.jdbc = jdbc;
        this.rows = rows;
    }

    @Override
    public Optional<Locked> lock(UUID delegationId) {
        return rows.lock(delegationId).map(this::check);
    }

    @Override
    public Optional<Locked> lockByAuthorization(String oauthAuthorizationId) {
        return jdbc.sql("SELECT delegation_id FROM grant_bindings WHERE oauth_authorization_id = ?")
                .param(oauthAuthorizationId).query(UUID.class).optional()
                .flatMap(this::lock);
    }

    private Locked check(DelegationRows.Row row) {
        // now()는 트랜잭션을 시작한 시각이라, 잠금을 기다리는 동안 지난 만료를 놓친다.
        var checkedAt = jdbc.sql("SELECT clock_timestamp()").query(OffsetDateTime.class).single().toInstant();
        var scopes = Set.copyOf(jdbc.sql("SELECT scope FROM delegation_scopes WHERE delegation_id = ?")
                .param(row.delegationId()).query(String.class).list());
        return new Locked(row.memberId(), row.clientId(), row.connectionId(), row.delegationId(), scopes,
                row.expiresAt(), checkedAt, reason(row, checkedAt));
    }

    private static Reason reason(DelegationRows.Row row, Instant now) {
        if (!row.accountStatus().equals("ACTIVE")) {
            return Reason.ACCOUNT_DISABLED;
        }
        if (row.status().equals("REVOKED")) {
            return Reason.DELEGATION_REVOKED;
        }
        if (!row.status().equals("ACTIVE") || !now.isBefore(row.expiresAt())) {
            return Reason.DELEGATION_EXPIRED;
        }
        return row.connectionStatus().equals("ACTIVE") ? Reason.ALLOWED : Reason.CONNECTION_DISCONNECTED;
    }
}
