package io.agentiam.mcp.client;

import io.agentiam.api.ErrorCode;

/**
 * 뒷단을 부르지 못했거나 뒷단이 거절했다. 원래 예외에는 응답 본문, 토큰, 내부 주소가 들어 있을 수 있으므로
 * cause로 잇지 않고, 로그에 남겨도 되는 이유만 담는다.
 */
public class BackendException extends RuntimeException {

    private final ErrorCode code;

    BackendException(ErrorCode code, String reason) {
        super(reason);
        this.code = code;
    }

    /** client에 알릴 오류 코드. */
    public ErrorCode code() {
        return code;
    }

    /** 예외의 종류만 적는다. 메시지는 쓰지 않는다. */
    static String kinds(Throwable e) {
        var kinds = new StringBuilder(e.getClass().getSimpleName());
        for (var cause = e.getCause(); cause != null; cause = cause.getCause()) {
            kinds.append(" <- ").append(cause.getClass().getSimpleName());
        }
        return kinds.toString();
    }
}
