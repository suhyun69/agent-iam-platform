package io.agentiam.auth.oauth;

import io.agentiam.auth.contract.EndReason;
import io.agentiam.tla.TlaAction;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Optional;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2RefreshTokenAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2RefreshTokenAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.stereotype.Component;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * refresh token을 쓸 때마다 새것으로 바꾼다. 이미 바꾼 것이 다시 오면 탈취로 보고 위임을 끝낸다(R19).
 *
 * <p>같은 token이 동시에 오면 뒤의 요청은 행 잠금에서 기다렸다가 재사용으로 판정된다.
 */
@Component
class RefreshTokenGrant {

    private final AuthorizationStore store;
    private final Grants grants;
    private final JdbcClient jdbc;
    private final TransactionTemplate transaction;
    private final OAuth2RefreshTokenAuthenticationProvider library;

    RefreshTokenGrant(AuthorizationStore store, Grants grants, TokenIssuer issuer, JdbcClient jdbc,
            TransactionTemplate transaction) {
        this.store = store;
        this.grants = grants;
        this.jdbc = jdbc;
        this.transaction = transaction;
        this.library = new OAuth2RefreshTokenAuthenticationProvider(store, issuer.generator());
        this.library.setTokenSingleUseRegistry(AuthorizationCodeGrant.databaseOnly());
    }

    Authentication authenticate(Authentication authentication) {
        var request = (OAuth2RefreshTokenAuthenticationToken) authentication;
        var client = Grants.clientOf(request);
        return CommittedOutcome.in(transaction, () -> store.lockByRefreshToken(request.getRefreshToken())
                .map(authorization -> rotate(request, client, authorization))
                .orElseGet(() -> reuse(request.getRefreshToken(), client)));
    }

    /** 위임이 유효한지는 {@link TokenIssuer}가 같은 트랜잭션에서 잠그고 확인한다. 거절하면 교체도 롤백된다. */
    @TlaAction({"R09.Refresh", "R11.Refresh", "R19.Rotate"})
    CommittedOutcome rotate(OAuth2RefreshTokenAuthenticationToken request, RegisteredClient client,
            OAuth2Authorization authorization) {
        if (!authorization.getRegisteredClientId().equals(client.getId())) {
            return CommittedOutcome.invalidGrant();
        }
        grants.requireSameResource(request.getAdditionalParameters(), client);
        jdbc.sql("INSERT INTO spent_refresh_tokens (token_hash, oauth_authorization_id) VALUES (?, ?)")
                .param(sha256(request.getRefreshToken())).param(authorization.getId()).update();
        return CommittedOutcome.issued(library.authenticate(request));
    }

    @TlaAction("R19.Reuse")
    CommittedOutcome reuse(String refreshToken, RegisteredClient client) {
        lockBySpent(refreshToken).ifPresent(authorization ->
                grants.end(authorization.getId(), client.getClientId(), EndReason.REFRESH_TOKEN_REUSED));
        return CommittedOutcome.invalidGrant();
    }

    /** 이미 교체된 token이 속한 authorization을 찾아 잠근다. */
    Optional<OAuth2Authorization> lockBySpent(String refreshToken) {
        return jdbc.sql("SELECT oauth_authorization_id FROM spent_refresh_tokens WHERE token_hash = ?")
                .param(sha256(refreshToken)).query(String.class).optional()
                .flatMap(store::lockById);
    }

    private static byte[] sha256(String token) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(token.getBytes(StandardCharsets.UTF_8));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
