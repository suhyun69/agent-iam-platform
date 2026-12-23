package io.agentiam.auth.oauth;

import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import io.agentiam.auth.contract.DelegationLifecycle;
import io.agentiam.auth.contract.EndReason;
import io.agentiam.security.ActorContext;
import io.agentiam.security.TokenKind;
import java.util.Optional;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.security.oauth2.jwt.JwtIssuerValidator;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2TokenRevocationAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.stereotype.Component;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * {@code /oauth2/revoke}. 토큰 하나가 아니라 그 토큰의 위임을 끝낸다(Q6).
 *
 * <p>모르는 토큰은 RFC 7009대로 성공으로 답한다. 다른 client의 토큰이면 아무것도 바꾸지 않고 거절한다.
 */
@Component
class TokenRevocation {

    private final AuthorizationStore store;
    private final RefreshTokenGrant refreshTokens;
    private final Grants grants;
    private final DelegationLifecycle lifecycle;
    private final TransactionTemplate transaction;
    private final JwtDecoder accessTokens;

    TokenRevocation(AuthorizationStore store, RefreshTokenGrant refreshTokens, Grants grants,
            DelegationLifecycle lifecycle, TransactionTemplate transaction, JWKSource<SecurityContext> keys,
            OAuthProperties properties) {
        this.store = store;
        this.refreshTokens = refreshTokens;
        this.grants = grants;
        this.lifecycle = lifecycle;
        this.transaction = transaction;
        // 만료된 토큰으로도 위임을 끝낼 수 있게 발급자와 서명만 확인한다.
        var decoder = NimbusJwtDecoder.withJwkSource(keys).build();
        decoder.setJwtValidator(new JwtIssuerValidator(properties.issuer()));
        this.accessTokens = decoder;
    }

    Authentication authenticate(Authentication authentication) {
        var request = (OAuth2TokenRevocationAuthenticationToken) authentication;
        var client = Grants.clientOf(request);
        transaction.executeWithoutResult(status -> {
            if (!revokeByRefreshToken(request.getToken(), client)) {
                revokeByAccessToken(request.getToken(), client);
            }
        });
        request.setAuthenticated(true);
        return request;
    }

    /** @return refresh token이 아니면 거짓 */
    private boolean revokeByRefreshToken(String token, RegisteredClient client) {
        var authorization = store.lockByRefreshToken(token).or(() -> refreshTokens.lockBySpent(token));
        authorization.ifPresent(found -> {
            requireOwner(found.getRegisteredClientId().equals(client.getId()));
            grants.end(found.getId(), client.getClientId(), EndReason.CLIENT_REVOKED);
        });
        return authorization.isPresent();
    }

    /** DB에는 마지막 access token만 남으므로 claim의 위임 ID를 쓴다. 서명을 확인했으므로 믿을 수 있다. */
    private void revokeByAccessToken(String token, RegisteredClient client) {
        actorOf(token).ifPresent(actor -> {
            requireOwner(actor.clientId().equals(client.getClientId()));
            lifecycle.end(actor.delegationId(), EndReason.CLIENT_REVOKED);
        });
    }

    private Optional<ActorContext> actorOf(String token) {
        try {
            return Optional.of(TokenKind.MCP.actor(accessTokens.decode(token)));
        } catch (JwtException e) {
            return Optional.empty();
        } catch (IllegalArgumentException e) {
            // 우리가 발급했지만 위임이 없는 토큰. 끝낼 것이 없으므로 끝낸 것처럼 답하지 않는다.
            throw new OAuth2AuthenticationException(OAuth2ErrorCodes.UNSUPPORTED_TOKEN_TYPE);
        }
    }

    private static void requireOwner(boolean owner) {
        if (!owner) {
            throw new OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_CLIENT);
        }
    }
}
