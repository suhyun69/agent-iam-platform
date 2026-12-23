package io.agentiam.auth.policy;

import io.agentiam.api.DelegationLookupRequest;
import io.agentiam.api.DelegationView;
import io.agentiam.api.PolicyCheckRequest;
import io.agentiam.api.PolicyDecision;
import io.agentiam.api.PolicyDecision.Decision;
import io.agentiam.api.PolicyDecision.Reason;
import io.agentiam.auth.contract.AuthAudit;
import io.agentiam.tla.TlaAction;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;

/** 요청마다 DB에서 읽은 상태로만 판단한다. 캐시하지 않고 행을 잠그지 않는다. */
@Service
class DelegationPolicy {

    /** 결정 규칙을 바꾸면 올린다. */
    static final String VERSION = "1";

    private static final Logger log = LoggerFactory.getLogger(DelegationPolicy.class);

    private final JdbcClient jdbc;
    private final AuthAudit audit;

    DelegationPolicy(JdbcClient jdbc, AuthAudit audit) {
        this.jdbc = jdbc;
        this.audit = audit;
    }

    @TlaAction({"R01.Authorize", "R07.Decide", "R08.Decide", "R10.Decide", "R13.Decide", "R18.Allow"})
    PolicyDecision decide(PolicyCheckRequest request) {
        var state = read(request.memberId(), request.delegationId());
        var reason = request.delegationId() == null
                ? state.checkAccount()
                : state.checkDelegation(request.memberId(), request.clientId(), request.connectionId());
        if (reason == Reason.ALLOWED && request.delegationId() != null
                && !state.delegation().scopes().contains(request.action().requiredScope())) {
            reason = Reason.SCOPE_NOT_GRANTED;
        }
        if (reason != Reason.ALLOWED) {
            recordDenial(request.memberId(), request.clientId(), request.connectionId(), request.delegationId(), reason);
        }
        return new PolicyDecision(UUID.randomUUID(), reason == Reason.ALLOWED ? Decision.ALLOW : Decision.DENY, reason,
                VERSION, state.readAt());
    }

    /** @return 유효하지 않거나 토큰의 값과 다르면 비어 있다 */
    Optional<DelegationView> lookup(DelegationLookupRequest request) {
        var state = read(request.memberId(), request.delegationId());
        var reason = state.checkDelegation(request.memberId(), request.clientId(), request.connectionId());
        if (reason != Reason.ALLOWED) {
            recordDenial(request.memberId(), request.clientId(), request.connectionId(), request.delegationId(), reason);
            return Optional.empty();
        }
        var found = state.delegation();
        return Optional.of(new DelegationView(found.memberId(), found.clientId(), found.clientName(),
                found.connectionId(), found.delegationId(), found.scopes(), found.expiresAt(), false));
    }

    /**
     * 시각은 문장이 시작된 때이고 상태는 그 뒤에 읽는다. 그래서 결정 시각 전에 커밋된 철회는 반드시 보인다(R08).
     *
     * @param delegationId 회원이 직접 부른 요청이면 null
     */
    private DelegationState read(UUID memberId, UUID delegationId) {
        return jdbc.sql("""
                SELECT statement_timestamp() AS read_at, a.status AS account_status,
                       d.delegation_id, d.status AS delegation_status, d.expires_at,
                       c.connection_id, c.member_id, c.status AS connection_status, r.client_id, r.client_name,
                       ARRAY(SELECT s.scope FROM delegation_scopes s WHERE s.delegation_id = d.delegation_id
                             ORDER BY s.scope) AS scopes
                FROM (VALUES (1)) AS always_one_row
                LEFT JOIN accounts a ON a.member_id = :memberId
                LEFT JOIN (delegations d
                           JOIN connections c ON c.connection_id = d.connection_id
                           JOIN oauth2_registered_client r ON r.id = c.registered_client_id)
                       ON d.delegation_id = CAST(:delegationId AS uuid)
                """)
                .param("memberId", memberId)
                .param("delegationId", delegationId)
                .query(DelegationPolicy::state)
                .single();
    }

    private static DelegationState state(ResultSet row, int index) throws SQLException {
        var delegationId = row.getObject("delegation_id", UUID.class);
        var delegation = delegationId == null ? null : new DelegationState.Delegation(delegationId,
                row.getObject("connection_id", UUID.class), row.getObject("member_id", UUID.class),
                row.getString("client_id"), row.getString("client_name"), row.getString("delegation_status"),
                instant(row, "expires_at"), row.getString("connection_status"),
                List.of((String[]) row.getArray("scopes").getArray()));
        return new DelegationState(instant(row, "read_at"), row.getString("account_status"), delegation);
    }

    private static Instant instant(ResultSet row, String column) throws SQLException {
        return row.getObject(column, OffsetDateTime.class).toInstant();
    }

    /** 감사를 저장하지 못해도 거절은 그대로다(Q8). */
    private void recordDenial(UUID memberId, String clientId, UUID connectionId, UUID delegationId, Reason reason) {
        try {
            audit.record(new AuthAudit.Event(
                    AuthAudit.Type.POLICY_DENIED, memberId, clientId, connectionId, delegationId, reason.name()));
        } catch (RuntimeException e) {
            log.error("거절 감사를 저장하지 못했다: reason={}, delegationId={}", reason, delegationId, e);
        }
    }
}
