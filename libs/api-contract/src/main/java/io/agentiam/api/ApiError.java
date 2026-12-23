package io.agentiam.api;

import com.fasterxml.jackson.annotation.JsonInclude;

/**
 * 오류 응답. RFC 9457의 {@code application/problem+json} 형식이다.
 *
 * @param detail 사람이 읽을 설명. 토큰, 비밀번호, 거절의 자세한 이유를 넣지 않는다
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record ApiError(String title, int status, ErrorCode code, String detail, String traceId) {

    public static final String MEDIA_TYPE = "application/problem+json";

    public static ApiError of(ErrorCode code, String detail, String traceId) {
        return new ApiError(code.name(), code.status(), code, detail, traceId);
    }
}
