package io.agentiam.auth.policy;

import io.agentiam.api.PolicyDecision.Reason;
import io.agentiam.tla.TlaVariable;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

/**
 * SQL 한 번으로 읽은 계정, 연결, 위임의 상태. 모두 같은 순간의 값이다.
 *
 * @param readAt 읽은 DB 시각이자 결정 시각
 * @param accountStatus 계정이 없으면 null
 * @param delegation 회원이 직접 부른 요청이거나 위임이 없으면 null
 */
record DelegationState(
        @TlaVariable({"R10.now", "R18.decidedAt"}) Instant readAt,
        @TlaVariable("R13.account") String accountStatus,
        @TlaVariable("R02.grant") Delegation delegation) {

    private static final String ACTIVE = "ACTIVE";

    /** @param clientId 공개 client_id */
    record Delegation(UUID delegationId, UUID connectionId, UUID memberId, String clientId, String clientName,
            @TlaVariable({"R08.status", "R10.status", "R13.dlg"}) String status,
            @TlaVariable("R10.expiresAt") Instant expiresAt, String connectionStatus, List<String> scopes) {
    }

    /** 회원이 직접 부른 요청. 계정만 본다. */
    Reason checkAccount() {
        if (accountStatus == null) {
            return Reason.ACCOUNT_NOT_FOUND;
        }
        return ACTIVE.equals(accountStatus) ? Reason.ALLOWED : Reason.ACCOUNT_DISABLED;
    }

    /** 위임이 유효하고 토큰의 회원, 연결, client가 DB와 모두 같을 때만 {@link Reason#ALLOWED}다. */
    Reason checkDelegation(UUID memberId, String clientId, UUID connectionId) {
        var account = checkAccount();
        if (account != Reason.ALLOWED) {
            return account;
        }
        if (delegation == null) {
            return Reason.DELEGATION_NOT_FOUND;
        }
        if (!delegation.memberId().equals(memberId) || !delegation.clientId().equals(clientId)
                || !delegation.connectionId().equals(connectionId)) {
            return Reason.IDENTITY_MISMATCH;
        }
        if (delegation.status().equals("REVOKED")) {
            return Reason.DELEGATION_REVOKED;
        }
        // 만료 표시는 늦을 수 있으므로 시각도 본다. 만료 시각과 같은 순간은 만료다.
        if (!delegation.status().equals(ACTIVE) || !readAt.isBefore(delegation.expiresAt())) {
            return Reason.DELEGATION_EXPIRED;
        }
        return delegation.connectionStatus().equals(ACTIVE) ? Reason.ALLOWED : Reason.CONNECTION_DISCONNECTED;
    }
}
