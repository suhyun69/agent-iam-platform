package io.agentiam.mcp.tool;

import io.agentiam.api.ErrorCode;
import io.modelcontextprotocol.spec.McpSchema.CallToolResult;

/** 실패를 {@code contracts/README.md}의 형식으로 바꾼다. 글은 {@code 코드: 설명} 한 줄이고 뒷단의 말을 옮기지 않는다. */
final class ToolErrors {

    private ToolErrors() {
    }

    /** @param changes 변경하는 도구인가. 그러면 같은 키로 다시 부르라고 알린다 */
    static CallToolResult result(ErrorCode code, boolean changes) {
        return CallToolResult.builder().isError(true).addTextContent(code + ": " + description(code, changes)).build();
    }

    private static String description(ErrorCode code, boolean changes) {
        var retry = changes ? " 같은 idempotency_key로 다시 부른다." : " 잠시 뒤 다시 부른다.";
        return switch (code) {
            case INVALID_REQUEST -> "인자가 도구의 입력 스키마와 다르다.";
            case INSUFFICIENT_SCOPE ->
                    "이 연결에는 필요한 권한이 없다. 연결의 권한은 늘릴 수 없으므로 권한을 허용해 다시 연결해야 한다.";
            case ACCESS_DENIED -> "이 연결의 위임이 끝났거나 유효하지 않다. 회원이 다시 연결해야 한다.";
            case IDEMPOTENCY_KEY_REUSED ->
                    "같은 idempotency_key를 이미 다른 내용에 썼다. 새 변경이면 새 idempotency_key를 쓴다.";
            case POLICY_UNAVAILABLE -> "권한을 확인하지 못했다." + retry;
            case COMMIT_DEADLINE_EXCEEDED -> "제한 시간 안에 처리하지 못했다." + retry;
            case UNAUTHENTICATED -> "인증 토큰이 만료되어 실행하지 않았다." + retry;
            case INTERNAL_ERROR, NOT_FOUND, RATE_LIMITED ->
                    (changes ? "요청을 처리하지 못했고 변경되었는지 알 수 없다." : "요청을 처리하지 못했다.") + retry;
        };
    }
}
