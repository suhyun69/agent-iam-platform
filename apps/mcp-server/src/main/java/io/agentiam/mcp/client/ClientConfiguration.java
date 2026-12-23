package io.agentiam.mcp.client;

import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.http.client.ClientHttpRequestFactoryBuilder;
import org.springframework.boot.http.client.HttpClientSettings;
import org.springframework.boot.http.client.HttpRedirects;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.client.ClientHttpRequestFactory;

@Configuration(proxyBeanMethods = false)
@EnableConfigurationProperties(McpProperties.class)
class ClientConfiguration {

    /** 뒷단을 부르는 모든 HTTP의 공통 설정. 시간을 제한하고, 토큰이 다른 곳으로 가지 않게 redirect를 따르지 않는다. */
    @Bean
    ClientHttpRequestFactory backendRequestFactory(McpProperties properties) {
        return ClientHttpRequestFactoryBuilder.jdk().build(HttpClientSettings.defaults()
                .withTimeouts(properties.connectTimeout(), properties.readTimeout())
                .withRedirects(HttpRedirects.DONT_FOLLOW));
    }
}
