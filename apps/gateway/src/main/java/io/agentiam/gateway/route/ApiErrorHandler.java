package io.agentiam.gateway.route;

import com.fasterxml.jackson.annotation.JsonInclude;
import io.agentiam.observability.TraceIds;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebExceptionHandler;
import reactor.core.publisher.Mono;
import tools.jackson.databind.json.JsonMapper;

/** gateway가 직접 만드는 오류를 모두 계약의 {@code ApiError} 형식으로 답한다. 뒷단이 준 오류는 건드리지 않는다. */
@Component
@Order(-2) // Spring Boot의 기본 오류 응답(-1)보다 먼저
class ApiErrorHandler implements WebExceptionHandler {

    private static final Logger log = LoggerFactory.getLogger(ApiErrorHandler.class);

    /** contracts/member-api.openapi.yaml의 ApiError. gateway는 api-contract에 의존하지 않는다. */
    @JsonInclude(JsonInclude.Include.NON_NULL)
    record Body(String title, int status, String code, String traceId) {
    }

    private final JsonMapper json;
    private final TraceIds traceIds;

    ApiErrorHandler(JsonMapper json, TraceIds traceIds) {
        this.json = json;
        this.traceIds = traceIds;
    }

    @Override
    public Mono<Void> handle(ServerWebExchange exchange, Throwable error) {
        var response = exchange.getResponse();
        if (response.isCommitted()) {
            return Mono.error(error);
        }
        return Mono.defer(() -> {
            var status = status(error);
            if (status == HttpStatus.INTERNAL_SERVER_ERROR) {
                log.error("요청을 처리하지 못했다", error);
            }
            var code = switch (status) {
                case BAD_REQUEST -> "INVALID_REQUEST";
                case UNAUTHORIZED -> "UNAUTHENTICATED";
                case NOT_FOUND -> "NOT_FOUND";
                case TOO_MANY_REQUESTS -> "RATE_LIMITED";
                default -> "INTERNAL_ERROR";
            };
            var body = json.writeValueAsBytes(new Body(code, status.value(), code, traceIds.current().orElse(null)));
            response.setStatusCode(status);
            response.getHeaders().setContentType(MediaType.APPLICATION_PROBLEM_JSON);
            response.getHeaders().setContentLength(body.length);
            return response.writeWith(Mono.just(response.bufferFactory().wrap(body)));
        });
    }

    /** 계약에 있는 상태만 쓴다. */
    private static HttpStatus status(Throwable error) {
        if (!(error instanceof ResponseStatusException e)) {
            return HttpStatus.INTERNAL_SERVER_ERROR;
        }
        return switch (e.getStatusCode().value()) {
            case 401 -> HttpStatus.UNAUTHORIZED;
            case 404 -> HttpStatus.NOT_FOUND;
            case 429 -> HttpStatus.TOO_MANY_REQUESTS;
            default -> e.getStatusCode().is4xxClientError()
                    ? HttpStatus.BAD_REQUEST : HttpStatus.INTERNAL_SERVER_ERROR;
        };
    }
}
