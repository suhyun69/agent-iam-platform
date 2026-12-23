package io.agentiam.security;

import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtIssuerValidator;
import org.springframework.security.oauth2.jwt.JwtTimestampValidator;

/**
 * Auth가 발급하는 access token의 종류. 서비스마다 받을 종류를 정하고 나머지는 거절한다.
 *
 * <table>
 * <caption>종류별 계약</caption>
 * <tr><th>종류</th><th>aud</th><th>받는 곳</th><th>필수 claim</th></tr>
 * <tr><td>MCP</td><td>공개 MCP 주소</td><td>mcp-server, Auth의 토큰 교환</td>
 *     <td>principal_type, client_id, connection_id, delegation_id</td></tr>
 * <tr><td>INTERNAL</td><td>Member API</td><td>{@code /internal/v1/**}</td>
 *     <td>MCP의 claim, origin_client_id, act.sub</td></tr>
 * <tr><td>WEB</td><td>Member API</td><td>{@code /api/v1/**}</td><td>principal_type, client_id</td></tr>
 * <tr><td>SERVICE</td><td>Auth</td><td>Auth의 {@code /internal/v1/**}</td><td>principal_type, client_id</td></tr>
 * </table>
 */
public enum TokenKind {
    MCP(PrincipalType.DELEGATED_CONNECTION),
    INTERNAL(PrincipalType.DELEGATED_CONNECTION),
    WEB(PrincipalType.MEMBER),
    SERVICE(PrincipalType.SERVICE);

    /** 서버 사이의 시계 오차(Q13). */
    public static final Duration CLOCK_SKEW = Duration.ofSeconds(5);

    private final PrincipalType principalType;

    TokenKind(PrincipalType principalType) {
        this.principalType = principalType;
    }

    public PrincipalType principalType() {
        return principalType;
    }

    /** 발급자, 대상, 만료, 종류를 모두 확인한다. 서명은 decoder가 확인한다. */
    public OAuth2TokenValidator<Jwt> validator(String issuer, String audience, Clock clock) {
        var time = new JwtTimestampValidator(CLOCK_SKEW);
        time.setClock(clock);
        return new DelegatingOAuth2TokenValidator<>(List.of(time, new JwtIssuerValidator(issuer), jwt -> {
            if (!List.of(audience).equals(jwt.getAudience())) {
                return failure("audience가 맞지 않는다");
            }
            return hasRequiredClaims(jwt) ? OAuth2TokenValidatorResult.success() : failure("이 자리에 쓸 수 없는 토큰이다");
        }));
    }

    /** 이 종류로 검증된 토큰에서 신원을 만든다. 서비스 토큰에는 회원이 없으므로 부를 수 없다. */
    public ActorContext actor(Jwt jwt) {
        if (this == SERVICE || !hasRequiredClaims(jwt)) {
            throw new IllegalArgumentException(this + " 토큰에서 회원의 신원을 만들 수 없다");
        }
        var client = jwt.getClaimAsString(this == INTERNAL ? TokenClaims.ORIGIN_CLIENT_ID : TokenClaims.CLIENT_ID);
        return new ActorContext(uuid(jwt.getSubject()), client, principalType,
                uuid(jwt.getClaims().get(TokenClaims.CONNECTION_ID)),
                uuid(jwt.getClaims().get(TokenClaims.DELEGATION_ID)), jwt.getId());
    }

    private boolean hasRequiredClaims(Jwt jwt) {
        var claims = jwt.getClaims();
        var delegated = principalType == PrincipalType.DELEGATED_CONNECTION;
        var service = this == SERVICE;
        var act = claims.get(TokenClaims.ACT);
        return principalType.claim().equals(claims.get(TokenClaims.PRINCIPAL_TYPE))
                && jwt.getExpiresAt() != null
                && text(jwt.getId())
                && text(claims.get(TokenClaims.CLIENT_ID))
                && (service ? text(jwt.getSubject()) : uuid(jwt.getSubject()) != null)
                && delegated == (uuid(claims.get(TokenClaims.CONNECTION_ID)) != null)
                && delegated == (uuid(claims.get(TokenClaims.DELEGATION_ID)) != null)
                && (this == INTERNAL) == text(claims.get(TokenClaims.ORIGIN_CLIENT_ID))
                && (this == INTERNAL ? act instanceof Map<?, ?> actor && actor.size() == 1
                        && claims.get(TokenClaims.CLIENT_ID).equals(actor.get("sub")) : act == null)
                && !claims.containsKey(TokenClaims.AGENT_ID);
    }

    private static boolean text(Object value) {
        return value instanceof String text && !text.isBlank();
    }

    private static UUID uuid(Object value) {
        try {
            return value instanceof String text ? UUID.fromString(text) : null;
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static OAuth2TokenValidatorResult failure(String description) {
        return OAuth2TokenValidatorResult.failure(new OAuth2Error("invalid_token", description, null));
    }
}
