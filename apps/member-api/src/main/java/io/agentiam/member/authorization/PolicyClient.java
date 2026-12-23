package io.agentiam.member.authorization;

import io.agentiam.api.PolicyCheckRequest;
import io.agentiam.api.PolicyDecision;
import io.agentiam.member.config.MemberProperties;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.converter.json.JacksonJsonHttpMessageConverter;
import org.springframework.stereotype.Component;
import org.springframework.web.client.HttpClientErrorException;
import org.springframework.web.client.RestClient;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.json.JsonMapper;

/** Auth의 {@code POST /internal/v1/delegations/check}. 결정을 확실히 읽지 못하면 항상 예외를 던진다. */
@Component
class PolicyClient {

    private final RestClient http;
    private final ServiceTokens tokens;

    PolicyClient(RestClient.Builder builder, JsonMapper json, AuthHttp auth, ServiceTokens tokens,
            MemberProperties properties) {
        // Auth가 응답에 필드를 더해도 읽을 수 있어야 한다. 모르는 필드는 결정에 영향을 주지 않는다.
        var lenient = json.rebuild().disable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES).build();
        this.http = builder.requestFactory(auth.requestFactory())
                .baseUrl(properties.policy().url())
                .configureMessageConverters(c -> c.withJsonConverter(new JacksonJsonHttpMessageConverter(lenient)))
                .build();
        this.tokens = tokens;
    }

    PolicyDecision check(PolicyCheckRequest request) {
        var token = tokens.get();
        try {
            var response = http.post().uri("/internal/v1/delegations/check")
                    .headers(headers -> headers.setBearerAuth(token))
                    .contentType(MediaType.APPLICATION_JSON)
                    .accept(MediaType.APPLICATION_JSON)
                    .body(request)
                    .retrieve()
                    .toEntity(PolicyDecision.class);
            if (response.getStatusCode() != HttpStatus.OK || response.getBody() == null) {
                throw new IllegalStateException("결정이 아닌 응답: " + response.getStatusCode());
            }
            return response.getBody();
        } catch (HttpClientErrorException.Unauthorized e) {
            // Auth의 서명 키가 바뀌었을 수 있다. 이 요청은 거절하고 다음 요청이 새 토큰을 받게 한다.
            tokens.discard();
            throw e;
        }
    }
}
