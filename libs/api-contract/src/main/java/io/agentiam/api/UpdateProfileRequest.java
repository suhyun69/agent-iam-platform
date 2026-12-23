package io.agentiam.api;

import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;

/** 표시명 변경. 멱등 키는 {@link ApiHeaders#IDEMPOTENCY_KEY} 헤더로 보낸다. */
public record UpdateProfileRequest(
        @NotNull @Pattern(regexp = DISPLAY_NAME) String displayName) {

    /** 1~50자. 앞뒤 공백과 제어 문자는 받지 않는다. */
    public static final String DISPLAY_NAME = "(?U)(?=.{1,50}$)[^\\s\\p{C}]([^\\p{C}]*[^\\s\\p{C}])?";
}
