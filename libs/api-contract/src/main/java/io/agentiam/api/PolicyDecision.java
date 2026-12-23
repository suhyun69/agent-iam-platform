package io.agentiam.api;

import java.time.Instant;
import java.util.UUID;

/**
 * 인가 결정. DENY도 HTTP 200으로 온다. 200이 아니거나 읽을 수 없는 응답은 모두 거절로 다룬다(R07).
 *
 * @param policyVersion 결정한 규칙의 버전
 * @param decidedAt Auth DB의 시각
 */
public record PolicyDecision(
        UUID decisionId, Decision decision, Reason reason, String policyVersion, Instant decidedAt) {

    public enum Decision {
        ALLOW, DENY
    }

    public enum Reason {
        ALLOWED,
        ACCOUNT_NOT_FOUND,
        ACCOUNT_DISABLED,
        DELEGATION_NOT_FOUND,
        /** 토큰의 회원, 연결, client 중 하나가 DB와 다르다. */
        IDENTITY_MISMATCH,
        DELEGATION_REVOKED,
        DELEGATION_EXPIRED,
        CONNECTION_DISCONNECTED,
        SCOPE_NOT_GRANTED
    }

    /** 확실한 ALLOW일 때만 참이다. */
    public boolean allowed() {
        return decision == Decision.ALLOW && reason == Reason.ALLOWED && decisionId != null;
    }
}
