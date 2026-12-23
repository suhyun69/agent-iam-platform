package io.agentiam.member.config;

import io.agentiam.api.ErrorCode;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.context.request.WebRequest;
import org.springframework.web.servlet.mvc.method.annotation.ResponseEntityExceptionHandler;

@RestControllerAdvice
class ApiErrorHandler extends ResponseEntityExceptionHandler {

    private static final Logger log = LoggerFactory.getLogger(ApiErrorHandler.class);

    private final ApiErrors errors;

    ApiErrorHandler(ApiErrors errors) {
        this.errors = errors;
    }

    @ExceptionHandler
    ResponseEntity<Object> rejected(ApiException e) {
        return errors.response(e.code(), e.getMessage());
    }

    /** DB 장애도 여기로 온다. 커밋 도중 연결이 끊기면 커밋 여부를 모르므로 성공으로 답하지 않는다. */
    @ExceptionHandler
    ResponseEntity<Object> unexpected(Exception e) {
        log.error("요청을 처리하지 못했다", e);
        return errors.response(ErrorCode.INTERNAL_ERROR, null);
    }

    /** Spring MVC가 찾아낸 잘못된 요청. */
    @Override
    protected ResponseEntity<Object> handleExceptionInternal(
            Exception e, Object body, HttpHeaders headers, HttpStatusCode status, WebRequest request) {
        if (status.is5xxServerError()) {
            return unexpected(e);
        }
        return status.value() == 404
                ? errors.response(ErrorCode.NOT_FOUND, null)
                : errors.response(ErrorCode.INVALID_REQUEST, "요청의 형식이 계약과 다르다");
    }
}
