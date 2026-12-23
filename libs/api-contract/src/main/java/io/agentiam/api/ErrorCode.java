package io.agentiam.api;

/** 모든 HTTP API가 함께 쓰는 오류 코드. */
public enum ErrorCode {
    INVALID_REQUEST(400),
    UNAUTHENTICATED(401),
    /** 토큰에 필요한 scope가 없다. */
    INSUFFICIENT_SCOPE(403),
    /** 인가가 거절되었다. 자세한 이유는 감사에만 남긴다. */
    ACCESS_DENIED(403),
    NOT_FOUND(404),
    /** 같은 멱등 키에 다른 내용이 왔다. */
    IDEMPOTENCY_KEY_REUSED(409),
    RATE_LIMITED(429),
    INTERNAL_ERROR(500),
    /** Auth에서 결정을 받지 못했다. */
    POLICY_UNAVAILABLE(503),
    /** 인가 후 5초가 지나 롤백했다. 같은 키로 다시 시도할 수 있다. */
    COMMIT_DEADLINE_EXCEEDED(503);

    private final int status;

    ErrorCode(int status) {
        this.status = status;
    }

    public int status() {
        return status;
    }
}
