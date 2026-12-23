package io.agentiam.mcp.tool;

import static org.assertj.core.api.Assertions.assertThat;

import io.agentiam.mcp.client.FakeBackends;
import io.agentiam.mcp.client.FakeBackends.Grant;
import io.agentiam.test.TestDatabase;
import io.modelcontextprotocol.spec.McpSchema.CallToolRequest;
import java.io.IOException;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

/** client가 보는 도구가 {@code contracts/mcp-tools/*.json}과 같은가. */
class ToolContractTest extends McpServerTest {

    private static final String READ = "member:read";
    private static final String UPDATE = "member:profile:update";

    @Test
    void toolsAreExactlyTheContract() throws IOException {
        var contract = new TreeMap<String, JsonNode>();
        try (var files = Files.list(TestDatabase.repositoryRoot().resolve("contracts/mcp-tools"))) {
            for (var file : files.toList()) {
                var tool = (ObjectNode) JSON.readTree(Files.readString(file));
                tool.remove("requiredScope");
                contract.put(tool.get("name").asString(), tool);
            }
        }
        var served = new TreeMap<String, JsonNode>();
        result(Grant.of(READ).token(), "tools/list", Map.of()).get("tools")
                .forEach(tool -> served.put(tool.get("name").asString(), tool));

        assertThat(contract).hasSize(4);
        assertThat(served).isEqualTo(contract);
    }

    @Test
    void onlyToolsAreOffered() {
        var result = result(Grant.of(READ).token(), "initialize", Map.of("protocolVersion", "2025-11-25",
                "capabilities", Map.of(), "clientInfo", Map.of("name", "test", "version", "1")));
        assertThat(result.get("capabilities").propertyNames()).containsExactly("tools");
    }

    @Test
    void everyToolAnswersTheSdkClient() {
        var grant = Grant.of(READ, UPDATE);
        var token = grant.token();
        try (var client = connect(() -> token)) {
            assertThat(client.listTools().tools()).hasSize(4);
            assertThat(client.callTool(CallToolRequest.builder("whoami").build()).structuredContent()).isEqualTo(Map.of(
                    "member_id", grant.member().toString(), "client_id", "claude-code", "client_name", "Claude Code",
                    "connection_id", grant.connection().toString(), "delegation_id", grant.delegation().toString(),
                    "agent_verified", false));
            assertThat(client.callTool(CallToolRequest.builder("list_my_delegated_permissions").build())
                    .structuredContent()).isEqualTo(Map.of("delegation_id", grant.delegation().toString(),
                            "scopes", List.of(UPDATE, READ), "expires_at", "2027-01-22T00:00:00Z"));
            assertThat(client.callTool(CallToolRequest.builder("get_my_profile").build()).structuredContent())
                    .isEqualTo(Map.of("member_id", grant.member().toString(), "display_name",
                            FakeBackends.nameOf(grant.member()), "version", 1, "updated_at", "2026-12-23T01:02:03Z"));
            assertThat(client.callTool(CallToolRequest.builder("update_my_display_name").arguments(
                    Map.of("display_name", "새 이름", "idempotency_key", "key-1")).build()).structuredContent())
                    .isEqualTo(Map.of("member_id", grant.member().toString(), "display_name", "새 이름",
                            "version", 2, "updated_at", "2026-12-23T01:02:03Z"));
        }

        // 도구마다 필요한 scope 하나만 요청하고, 교환한 토큰을 한 번씩만 쓴다.
        assertThat(FakeBackends.exchanges(token)).extracting(request -> FakeBackends.form(request).get("scope"))
                .containsExactly(READ, UPDATE);
        var sent = FakeBackends.memberRequests(grant);
        assertThat(sent).extracting(FakeBackends::bearer).hasSize(2).doesNotHaveDuplicates()
                .doesNotContain(token.getTokenValue());
        assertThat(sent.getLast().header("Idempotency-Key")).isEqualTo("key-1");
    }

    @Test
    void internalTokensAreNeverReused() {
        var grant = Grant.of(READ);
        var token = grant.token();
        for (var i = 0; i < 3; i++) {
            assertSuccess(call(token, "get_my_profile", Map.of()));
        }
        assertThat(FakeBackends.exchanges(token)).hasSize(3);
        assertThat(FakeBackends.memberRequests(grant)).extracting(FakeBackends::bearer).hasSize(3)
                .doesNotHaveDuplicates();
    }

    @ParameterizedTest
    @ValueSource(strings = {"whoami", "list_my_delegated_permissions", "get_my_profile", "update_my_display_name"})
    void argumentsOutsideTheSchemaAreRejected(String tool) {
        var grant = Grant.of(READ, UPDATE);
        var token = grant.token();
        var valid = tool.equals("update_my_display_name")
                ? Map.of("display_name", "이름", "idempotency_key", "key") : Map.<String, String>of();
        for (var extra : List.of("member_id", "agent_id", "unknown")) {
            var arguments = new LinkedHashMap<String, Object>(valid);
            arguments.put(extra, grant.member().toString());
            assertError(call(token, tool, arguments), "INVALID_REQUEST");
            arguments.put(extra, null);
            assertError(call(token, tool, arguments), "INVALID_REQUEST");
        }
        assertThat(FakeBackends.exchanges(token)).isEmpty();
        assertThat(FakeBackends.memberRequests(grant)).isEmpty();
    }

    @Test
    void updateArgumentsFollowTheSchema() {
        var grant = Grant.of(READ, UPDATE);
        var token = grant.token();
        var invalid = new ArrayList<Map<String, ?>>(List.of(
                Map.of(), Map.of("display_name", "이름"), Map.of("idempotency_key", "key"),
                Map.of("display_name", "", "idempotency_key", "key"),
                Map.of("display_name", "가".repeat(51), "idempotency_key", "key"),
                Map.of("display_name", 1, "idempotency_key", "key"),
                Map.of("display_name", "이름", "idempotency_key", ""),
                Map.of("display_name", "이름", "idempotency_key", "a b"),
                Map.of("display_name", "이름", "idempotency_key", "a\n"),
                Map.of("display_name", "이름", "idempotency_key", "a".repeat(129))));
        for (var arguments : invalid) {
            assertError(call(token, "update_my_display_name", arguments), "INVALID_REQUEST");
        }
        assertThat(FakeBackends.memberRequests(grant)).isEmpty();
        assertSuccess(call(token, "update_my_display_name",
                Map.of("display_name", "😀".repeat(50), "idempotency_key", "a".repeat(128))));
    }

    /** 인자를 아예 보내지 않는 client도 있다. */
    @Test
    void argumentsMayBeOmitted() {
        assertSuccess(result(Grant.of(READ).token(), "tools/call", Map.of("name", "whoami")));
    }
}
