package io.agentiam.member.config;

import io.agentiam.api.ApiError;
import io.agentiam.api.ErrorCode;
import io.agentiam.observability.TraceIds;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Component;
import tools.jackson.databind.json.JsonMapper;

/** 오류 응답을 만드는 한 곳. filter와 controller가 같은 형식으로 답한다. */
@Component
public class ApiErrors {

    private final TraceIds traceIds;
    private final JsonMapper json;

    ApiErrors(TraceIds traceIds, JsonMapper json) {
        this.traceIds = traceIds;
        this.json = json;
    }

    public ResponseEntity<Object> response(ErrorCode code, String detail) {
        return ResponseEntity.status(code.status())
                .contentType(MediaType.parseMediaType(ApiError.MEDIA_TYPE))
                .body(body(code, detail));
    }

    public void write(HttpServletResponse response, ErrorCode code, String detail) throws IOException {
        response.setStatus(code.status());
        response.setContentType(ApiError.MEDIA_TYPE);
        response.getOutputStream().write(json.writeValueAsBytes(body(code, detail)));
    }

    private ApiError body(ErrorCode code, String detail) {
        return ApiError.of(code, detail, traceIds.current().orElse(null));
    }
}
