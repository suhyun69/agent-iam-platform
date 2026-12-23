package io.agentiam.auth.exchange;

import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;

/** 토큰 endpoint의 오류. {@code error_description}에는 ASCII만 쓸 수 있다(RFC 6749 §5.2). */
final class ExchangeErrors {

    static final String INVALID_TARGET = "invalid_target";

    private ExchangeErrors() {
    }

    static OAuth2AuthenticationException error(String code, String description) {
        return new OAuth2AuthenticationException(new OAuth2Error(code, description, null));
    }
}
