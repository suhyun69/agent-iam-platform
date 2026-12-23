package io.agentiam.security;

import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

/**
 * 한 요청의 신원. {@link TokenKind#actor}가 검증된 JWT에서만 만든다. 요청 본문, 헤더, session에서 만들지 않는다(R02).
 *
 * @param memberId 자원의 소유자이자 권한의 주인
 * @param clientId 회원이 쓴 client. 내부 토큰에서는 교환한 서비스가 아니라 원래 client다
 * @param connectionId 위임 요청에만 있다
 * @param delegationId 위임 요청에만 있다
 * @param tokenId 감사에 남기는 {@code jti}
 */
public record ActorContext(
        UUID memberId, String clientId, PrincipalType principalType, UUID connectionId, UUID delegationId,
        String tokenId) {

    public ActorContext {
        Objects.requireNonNull(memberId, "memberId");
        Objects.requireNonNull(clientId, "clientId");
        Objects.requireNonNull(tokenId, "tokenId");
        var delegated = principalType == PrincipalType.DELEGATED_CONNECTION;
        if (principalType == PrincipalType.SERVICE || delegated != (connectionId != null)
                || delegated != (delegationId != null)) {
            throw new IllegalArgumentException("principal_type과 연결, 위임이 맞지 않는다");
        }
    }

    public boolean delegated() {
        return principalType == PrincipalType.DELEGATED_CONNECTION;
    }

    /** 멱등 키의 호출 주체(Q10): 위임 요청은 연결 ID, 웹 요청은 client ID. */
    public String principalKey() {
        return delegated() ? connectionId.toString() : clientId;
    }

    /** 인증된 agent. MVP에는 agent를 인증할 방법이 없어 항상 비어 있다. */
    public Optional<UUID> verifiedAgentId() {
        return Optional.empty();
    }
}
