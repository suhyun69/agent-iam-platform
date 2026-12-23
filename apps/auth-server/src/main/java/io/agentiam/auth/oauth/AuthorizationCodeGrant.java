package io.agentiam.auth.oauth;

import io.agentiam.auth.contract.EndReason;
import io.agentiam.tla.TlaAction;
import org.springframework.cache.support.NoOpCache;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationCode;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2TokenSingleUseRegistry;
import org.springframework.stereotype.Component;
import org.springframework.transaction.support.TransactionTemplate;

/** code를 토큰으로 바꾼다. code 사용과 토큰 저장이 한 트랜잭션이라 code 하나로 한 번만 발급한다(R04). */
@Component
class AuthorizationCodeGrant {

    private final AuthorizationStore store;
    private final Grants grants;
    private final TransactionTemplate transaction;
    private final OAuth2AuthorizationCodeAuthenticationProvider library;

    AuthorizationCodeGrant(AuthorizationStore store, Grants grants, TokenIssuer issuer,
            TransactionTemplate transaction) {
        this.store = store;
        this.grants = grants;
        this.transaction = transaction;
        this.library = new OAuth2AuthorizationCodeAuthenticationProvider(store, issuer.generator());
        this.library.setTokenSingleUseRegistry(databaseOnly());
    }

    /**
     * 라이브러리는 한 번 쓴 토큰을 메모리에도 적는다. 서버가 여럿이거나 다시 뜨면 틀리고, DB 행 잠금이 같은 일을 하므로
     * 끈다.
     */
    static OAuth2TokenSingleUseRegistry databaseOnly() {
        return new OAuth2TokenSingleUseRegistry(new NoOpCache("oauth-single-use"));
    }

    @TlaAction({"R03.IssueToken", "R04.Exchange", "R20.ExchangeCode"})
    Authentication authenticate(Authentication authentication) {
        var request = (OAuth2AuthorizationCodeAuthenticationToken) authentication;
        var client = Grants.clientOf(request);
        return CommittedOutcome.in(transaction, () -> {
            var authorization = store.lockByCode(request.getCode()).orElse(null);
            // 라이브러리는 다른 client가 낸 code를 무효로 만든다. 남의 연결을 망칠 수 있으므로 먼저 거절한다.
            if (authorization == null || !authorization.getRegisteredClientId().equals(client.getId())) {
                return CommittedOutcome.invalidGrant();
            }
            if (isUsed(authorization)) {
                grants.end(authorization.getId(), client.getClientId(), EndReason.CODE_REUSED);
                return CommittedOutcome.invalidGrant();
            }
            grants.requireSameResource(request.getAdditionalParameters(), client);
            return CommittedOutcome.issued(library.authenticate(request));
        });
    }

    /** verifier 없이 code만 다시 온 때도 재사용이다. client 인증이 거절하기 전에 부른다. */
    void endIfUsed(String code, String clientId) {
        transaction.executeWithoutResult(status -> store.lockByCode(code)
                .filter(AuthorizationCodeGrant::isUsed)
                .ifPresent(authorization -> grants.end(authorization.getId(), clientId, EndReason.CODE_REUSED)));
    }

    private static boolean isUsed(OAuth2Authorization authorization) {
        var code = authorization.getToken(OAuth2AuthorizationCode.class);
        return code != null && code.isInvalidated();
    }
}
