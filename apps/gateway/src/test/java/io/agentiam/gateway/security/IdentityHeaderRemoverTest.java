package io.agentiam.gateway.security;

import static org.assertj.core.api.Assertions.assertThat;

import io.agentiam.gateway.route.GatewayFixture;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class IdentityHeaderRemoverTest extends GatewayFixture {

    private static final List<String> FORGED = List.of("X-Member-Id", "X-Agent-Id", "X-Delegation-Id",
            "X-Connection-Id", "X-Client-Id", "X-Origin-Client-Id", "X-Actor", "X-Principal-Type", "X-Subject",
            "X-User-Id", "X-User", "X-Remote-User", "Remote-User", "X-Scope", "X-Roles", "x-member-id", "X_Member_Id",
            "X-MEMBER_ID");

    @Test
    void identityHeadersAreRemovedOnEveryUpstream() throws Exception {
        var forged = FORGED.stream().map(name -> name + ": forged").toArray(String[]::new);
        sendRaw("GET", "/login", forged);
        sendRaw("GET", "/.well-known/oauth-protected-resource/mcp", forged);
        sendRaw("GET", "/mcp", with(forged, "Authorization: " + bearer(mcpToken(Map.of()))));
        sendRaw("GET", "/api/v1/me", with(forged, "Authorization: " + bearer(webToken(Map.of()))));

        assertThat(AUTH.requests()).isNotEmpty();
        for (var seen : List.of(last(AUTH), last(MCP), last(MEMBER))) {
            assertThat(seen.headers().values().stream().flatMap(List::stream)).doesNotContain("forged");
        }
        assertThat(last(MCP).path()).isEqualTo("/mcp");
        assertThat(last(MEMBER).path()).isEqualTo("/api/v1/me");
    }

    @Test
    void otherHeadersAreKept() throws Exception {
        var token = bearer(mcpToken(Map.of()));
        sendRaw("POST", "/mcp", "Authorization: " + token, "Mcp-Session-Id: s1", "Mcp-Protocol-Version: 2025-11-25",
                "Last-Event-ID: 7", "Idempotency-Key: k1", "Accept: text/event-stream", "Content-Length: 0");

        var seen = last(MCP);
        assertThat(seen.header("Authorization")).isEqualTo(token);
        assertThat(seen.header("Mcp-Session-Id")).isEqualTo("s1");
        assertThat(seen.header("Mcp-Protocol-Version")).isEqualTo("2025-11-25");
        assertThat(seen.header("Last-Event-ID")).isEqualTo("7");
        assertThat(seen.header("Idempotency-Key")).isEqualTo("k1");
        assertThat(seen.header("Accept")).isEqualTo("text/event-stream");
    }

    private static String[] with(String[] lines, String line) {
        var all = Arrays.copyOf(lines, lines.length + 1);
        all[lines.length] = line;
        return all;
    }
}
