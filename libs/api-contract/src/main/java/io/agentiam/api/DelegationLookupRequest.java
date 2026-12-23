package io.agentiam.api;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import java.util.UUID;

/** {@code POST /internal/v1/delegations/lookup}의 요청(A1). 값은 모두 검증된 MCP 토큰에서 온다. */
public record DelegationLookupRequest(
        @NotNull UUID memberId, @NotBlank String clientId, @NotNull UUID connectionId, @NotNull UUID delegationId) {
}
