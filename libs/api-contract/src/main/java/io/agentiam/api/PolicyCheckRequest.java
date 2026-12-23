package io.agentiam.api;

import com.fasterxml.jackson.annotation.JsonInclude;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import java.util.UUID;

/**
 * {@code POST /internal/v1/delegations/check}의 요청. 값은 모두 검증된 토큰에서 온다.
 *
 * @param clientId 회원이 쓴 client. 위임 요청에서는 DB의 연결과 대조한다
 * @param connectionId 회원이 직접 부른 요청이면 비운다
 * @param delegationId 회원이 직접 부른 요청이면 비운다
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record PolicyCheckRequest(
        @NotNull UUID memberId, @NotBlank String clientId, UUID connectionId, UUID delegationId,
        @NotNull Action action) {
}
