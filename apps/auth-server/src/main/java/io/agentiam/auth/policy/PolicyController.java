package io.agentiam.auth.policy;

import io.agentiam.api.ApiError;
import io.agentiam.api.DelegationLookupRequest;
import io.agentiam.api.ErrorCode;
import io.agentiam.api.PolicyCheckRequest;
import io.agentiam.api.PolicyDecision;
import io.agentiam.observability.TraceIds;
import jakarta.validation.Validator;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.HttpMediaTypeException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.cfg.CoercionAction;
import tools.jackson.databind.cfg.CoercionInputShape;
import tools.jackson.databind.json.JsonMapper;

/** Member API와 MCP 서버만 부른다. 호출자는 {@link InternalSecurityConfiguration}이 확인한다. */
@RestController
class PolicyController {

    static final String CHECK = "/internal/v1/delegations/check";
    static final String LOOKUP = "/internal/v1/delegations/lookup";

    private static final Logger log = LoggerFactory.getLogger(PolicyController.class);

    private final DelegationPolicy policy;
    private final JsonMapper strictJson;
    private final Validator validator;
    private final TraceIds traceIds;

    PolicyController(DelegationPolicy policy, JsonMapper json, Validator validator, TraceIds traceIds) {
        this.policy = policy;
        // 이름을 잘못 적거나 빈 위임 ID를 버리면 위임 요청이 회원이 직접 부른 요청으로 바뀐다. 그래서 모두 거절한다.
        this.strictJson = json.rebuild()
                .enable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
                .withCoercionConfigDefaults(
                        config -> config.setCoercion(CoercionInputShape.EmptyString, CoercionAction.Fail))
                .build();
        this.validator = validator;
        this.traceIds = traceIds;
    }

    @PostMapping(CHECK)
    PolicyDecision check(@RequestBody String body) {
        var request = parse(body, PolicyCheckRequest.class);
        if ((request.connectionId() == null) != (request.delegationId() == null)) {
            throw new InvalidRequestException();
        }
        return policy.decide(request);
    }

    @PostMapping(LOOKUP)
    ResponseEntity<Object> lookup(@RequestBody String body) {
        return policy.lookup(parse(body, DelegationLookupRequest.class))
                .<ResponseEntity<Object>>map(ResponseEntity::ok)
                .orElseGet(() -> error(ErrorCode.ACCESS_DENIED, "유효한 위임이 아니다"));
    }

    @ExceptionHandler({InvalidRequestException.class, JacksonException.class, HttpMessageNotReadableException.class,
            HttpMediaTypeException.class})
    ResponseEntity<Object> invalid() {
        return error(ErrorCode.INVALID_REQUEST, "요청의 형식이 계약과 다르다");
    }

    @ExceptionHandler
    ResponseEntity<Object> unexpected(Exception e) {
        log.error("인가 결정을 내리지 못했다", e);
        return error(ErrorCode.INTERNAL_ERROR, "요청을 처리하지 못했다");
    }

    private <T> T parse(String body, Class<T> type) {
        var request = strictJson.readValue(body, type);
        if (request == null || !validator.validate(request).isEmpty()) {
            throw new InvalidRequestException();
        }
        return request;
    }

    private ResponseEntity<Object> error(ErrorCode code, String detail) {
        return ResponseEntity.status(code.status()).contentType(MediaType.parseMediaType(ApiError.MEDIA_TYPE))
                .body(ApiError.of(code, detail, traceIds.current().orElse(null)));
    }

    private static class InvalidRequestException extends RuntimeException {
    }
}
