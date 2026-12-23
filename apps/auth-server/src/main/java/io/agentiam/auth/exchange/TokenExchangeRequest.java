package io.agentiam.auth.exchange;

import java.util.Map;
import java.util.Set;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationGrantAuthenticationToken;

/** 형식만 확인한 교환 요청. 라이브러리의 기본 provider가 받지 못하도록 따로 만든 타입이다. */
final class TokenExchangeRequest extends OAuth2AuthorizationGrantAuthenticationToken {

    private final String subjectToken;
    private final Set<String> scopes;

    /** @param client 토큰 endpoint가 인증한 client */
    TokenExchangeRequest(Authentication client, String subjectToken, Set<String> scopes) {
        super(AuthorizationGrantType.TOKEN_EXCHANGE, client, Map.of());
        this.subjectToken = subjectToken;
        this.scopes = Set.copyOf(scopes);
    }

    String subjectToken() {
        return subjectToken;
    }

    Set<String> scopes() {
        return scopes;
    }
}
