package io.agentiam.auth.contract;

import io.agentiam.api.PolicyDecision.Reason;
import java.time.Instant;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

/**
 * 토큰을 발급하기 직전에 위임이 유효한지 확인하고, 발급을 커밋할 때까지 끝나지 못하게 잡아 둔다(R11).
 *
 * <p>계정 → 연결 → 위임 순서로 {@code FOR NO KEY UPDATE} 잠금을 건다. 부른 쪽에 트랜잭션이 없으면 예외를 던진다.
 * 인가 결정({@code /internal/v1/delegations/check})은 잠그지 않으므로 이것을 쓰지 않는다.
 */
public interface DelegationGuard {

    /**
     * 잠근 순간의 위임.
     *
     * @param clientId 공개 client_id
     * @param checkedAt 유효성을 판단한 DB 시각. 새 토큰의 만료도 이 시각에서 계산한다
     * @param reason 유효하면 {@link Reason#ALLOWED}, 아니면 유효하지 않은 이유
     */
    record Locked(UUID memberId, String clientId, UUID connectionId, UUID delegationId, Set<String> scopes,
            Instant expiresAt, Instant checkedAt, Reason reason) {

        public boolean valid() {
            return reason == Reason.ALLOWED;
        }
    }

    /** @return 위임이 없으면 비어 있다. 있으면 유효하지 않아도 준다 */
    Optional<Locked> lock(UUID delegationId);

    /**
     * grant binding으로 위임을 찾아 잠근다. 부르기 전에 {@code oauth2_authorization} 행을 먼저 잠근다.
     *
     * @return 위임이 없는 authorization(웹 client 등)이면 비어 있다
     */
    Optional<Locked> lockByAuthorization(String oauthAuthorizationId);
}
