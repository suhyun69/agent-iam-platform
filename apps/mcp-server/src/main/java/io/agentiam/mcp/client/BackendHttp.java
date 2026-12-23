package io.agentiam.mcp.client;

import io.agentiam.api.ApiError;
import io.agentiam.api.ErrorCode;
import java.util.Optional;
import java.util.function.Consumer;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.http.client.ClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.json.JsonMapper;

/**
 * Auth와 Member의 {@code /internal/v1}을 부른다. 실패해도 다시 부르지 않는다. 다만 응답 없이 연결이 끊긴 GET은
 * JDK의 HTTP client가 스스로 다시 보낼 수 있다. 변경(PATCH)과 Auth 호출(POST)은 다시 보내지 않는다.
 */
@Component
class BackendHttp {

    /** 뒷단의 응답. 본문을 로그나 도구 결과에 옮기지 않는다. */
    final class Reply {

        private final int status;
        private final byte[] body;

        private Reply(int status, byte[] body) {
            this.status = status;
            this.body = body;
        }

        int status() {
            return status;
        }

        /** 200이고 읽을 수 있을 때만 있다. */
        <T> Optional<T> value(Class<T> type) {
            return status == 200 ? read(type) : Optional.empty();
        }

        /** 계약대로 온 오류의 코드. HTTP 상태와 맞지 않으면 믿지 않는다. */
        Optional<ErrorCode> error() {
            return read(ApiError.class).map(ApiError::code).filter(code -> code.status() == status);
        }

        private <T> Optional<T> read(Class<T> type) {
            try {
                return Optional.ofNullable(json.readValue(body, type));
            } catch (JacksonException e) {
                return Optional.empty();
            }
        }
    }

    private final RestClient http;
    private final JsonMapper json;

    BackendHttp(RestClient.Builder builder, ClientHttpRequestFactory backendRequestFactory, JsonMapper json) {
        this.http = builder.clone().requestFactory(backendRequestFactory).build();
        // 뒷단이 응답에 필드를 더해도 읽을 수 있어야 한다.
        this.json = json.rebuild().disable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES).build();
    }

    /** @throws RestClientException 응답을 받지 못했다. 메시지에 내부 주소가 있으므로 부른 쪽이 바꿔 던진다 */
    Reply send(HttpMethod method, String url, String token, Object body, Consumer<RestClient.RequestBodySpec> more) {
        var request = http.method(method).uri(url)
                .headers(headers -> headers.setBearerAuth(token))
                .accept(MediaType.APPLICATION_JSON, MediaType.APPLICATION_PROBLEM_JSON);
        if (body != null) {
            request.contentType(MediaType.APPLICATION_JSON).body(body);
        }
        more.accept(request);
        return request.exchangeForRequiredValue((sent, response) ->
                new Reply(response.getStatusCode().value(), response.getBody().readAllBytes()));
    }
}
