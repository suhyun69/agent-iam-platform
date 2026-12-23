package io.agentiam.api;

public final class ApiHeaders {

    public static final String IDEMPOTENCY_KEY = "Idempotency-Key";

    /** 멱등 키의 형식. 1~128자의 영문, 숫자, {@code . _ : -}만 받는다. */
    public static final String IDEMPOTENCY_KEY_PATTERN = "[A-Za-z0-9._:-]{1,128}";

    private ApiHeaders() {
    }
}
