package io.agentiam.member.config;

import io.agentiam.api.ErrorCode;

/** 정해진 코드로 답하는 실패. {@code detail}은 응답에 그대로 나가므로 거절의 자세한 이유를 넣지 않는다. */
public class ApiException extends RuntimeException {

    private final ErrorCode code;

    public ApiException(ErrorCode code, String detail) {
        super(detail);
        this.code = code;
    }

    public ErrorCode code() {
        return code;
    }
}
