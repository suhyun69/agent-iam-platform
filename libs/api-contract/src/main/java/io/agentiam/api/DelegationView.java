package io.agentiam.api;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

/**
 * 유효한 위임의 정보. 유효하지 않으면 이 응답 대신 {@link ErrorCode#ACCESS_DENIED}가 온다.
 *
 * @param agentVerified MVP에서는 항상 거짓이다
 */
public record DelegationView(
        UUID memberId, String clientId, String clientName, UUID connectionId, UUID delegationId,
        List<String> scopes, Instant expiresAt, boolean agentVerified) {
}
