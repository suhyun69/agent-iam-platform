package io.agentiam.e2e;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;
import tools.jackson.databind.JsonNode;

/** MCP client가 가진 토큰. */
record Connection(String access, String refresh) {

    private static final Browser CLIENT = new Browser();
    private static final Pattern EVENT = Pattern.compile("^data:\\s*(\\{.*)$", Pattern.MULTILINE);

    /** @param error 도구가 실패했으면 {@code 코드: 설명}, 요청 자체가 실패했으면 HTTP 상태 */
    record Result(int status, JsonNode content, String error) {

        boolean succeeded() {
            return error == null;
        }

        String text(String name) {
            assertThat(error).isNull();
            return content.get(name).asString();
        }

        void assertError(String code) {
            assertThat(status).isEqualTo(200);
            assertThat(error).startsWith(code + ":");
            assertThat(content).isNull();
        }
    }

    Result call(String tool) {
        return call(tool, Map.of());
    }

    Result call(String tool, Map<String, ?> arguments, String... headers) {
        return call(access, tool, arguments, headers);
    }

    Result update(String name, String key) {
        return call("update_my_display_name", Map.of("display_name", name, "idempotency_key", key));
    }

    static Browser.Reply raw(String token, String tool, Map<String, ?> arguments, String... headers) {
        var all = new ArrayList<>(List.of("Accept", "application/json, text/event-stream"));
        all.addAll(List.of(headers));
        if (token != null) {
            all.addAll(List.of("Authorization", "Bearer " + token));
        }
        return CLIENT.json("POST", "/mcp", Map.of("jsonrpc", "2.0", "id", 1, "method", "tools/call",
                "params", Map.of("name", tool, "arguments", arguments)), all.toArray(String[]::new));
    }

    static Result call(String token, String tool, Map<String, ?> arguments, String... headers) {
        var reply = raw(token, tool, arguments, headers);
        if (reply.status() != 200) {
            return new Result(reply.status(), null, "HTTP " + reply.status());
        }
        var event = EVENT.matcher(reply.body());
        var result = Browser.JSON.readTree(event.find() ? event.group(1) : reply.body()).get("result");
        assertThat(result).as(reply.body()).isNotNull();
        if (result.path("isError").asBoolean(false)) {
            return new Result(200, null, result.get("content").get(0).get("text").asString());
        }
        return new Result(200, result.get("structuredContent"), null);
    }
}
