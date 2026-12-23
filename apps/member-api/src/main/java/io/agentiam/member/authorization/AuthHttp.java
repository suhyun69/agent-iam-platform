package io.agentiam.member.authorization;

import io.agentiam.member.config.MemberProperties;
import org.springframework.boot.http.client.ClientHttpRequestFactoryBuilder;
import org.springframework.boot.http.client.HttpClientSettings;
import org.springframework.boot.http.client.HttpRedirects;
import org.springframework.http.client.ClientHttpRequestFactory;
import org.springframework.stereotype.Component;

/** Auth를 부르는 모든 HTTP의 공통 설정. 시간을 제한하고, 토큰이 다른 곳으로 가지 않게 redirect를 따르지 않는다. */
@Component
class AuthHttp {

    private final ClientHttpRequestFactory requestFactory;

    AuthHttp(MemberProperties properties) {
        var policy = properties.policy();
        requestFactory = ClientHttpRequestFactoryBuilder.jdk().build(HttpClientSettings.defaults()
                .withTimeouts(policy.connectTimeout(), policy.readTimeout())
                .withRedirects(HttpRedirects.DONT_FOLLOW));
    }

    ClientHttpRequestFactory requestFactory() {
        return requestFactory;
    }
}
