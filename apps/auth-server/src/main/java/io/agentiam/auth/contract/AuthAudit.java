package io.agentiam.auth.contract;

import java.util.UUID;

/** 인증 감사. 부른 쪽의 트랜잭션에 참여하므로, 상태 변경과 함께 커밋되거나 함께 롤백된다(R16). */
public interface AuthAudit {

    enum Type {
        DELEGATION_CREATED, DELEGATION_ENDED, CONSENT_DENIED, POLICY_DENIED, ACCOUNT_DISABLED, ACCOUNT_ENABLED
    }

    /**
     * 요청에 적힌 값을 그대로 남기므로 존재하지 않는 ID일 수 있다. 모르는 값은 null이다.
     *
     * @param clientId 공개 client_id
     * @param reasonCode {@link EndReason}이나 {@code PolicyDecision.Reason}의 이름
     */
    record Event(Type type, UUID memberId, String clientId, UUID connectionId, UUID delegationId, String reasonCode) {
    }

    /** event ID, trace ID, 시각은 여기서 채운다. */
    void record(Event event);
}
