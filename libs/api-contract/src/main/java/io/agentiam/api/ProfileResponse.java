package io.agentiam.api;

import java.time.Instant;
import java.util.UUID;

/** 프로필. 조회와 변경이 같은 형식으로 답하며, 멱등 재호출은 처음 결과를 그대로 준다. */
public record ProfileResponse(UUID memberId, String displayName, long version, Instant updatedAt) {
}
