package io.agentiam.auth.contract;

import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.web.authentication.AuthenticationConverter;

/**
 * 토큰 endpoint에 끼우는 grant 하나. bean으로 등록하면 OAuth 설정이 가져간다.
 *
 * <p>OAuth 설정은 같은 grant를 다루는 라이브러리의 기본 구현을 빼고 이것을 넣는다. 기본 토큰 교환은 scope 확대와
 * 다른 audience를 막지 않으므로 남기면 안 된다(docs/compatibility.md). client 인증은 이미 끝난 뒤에 불린다.
 */
public interface TokenGrantExtension {

    AuthorizationGrantType grantType();

    /** 다른 grant의 요청이면 null을 준다. */
    AuthenticationConverter converter();

    AuthenticationProvider provider();
}
