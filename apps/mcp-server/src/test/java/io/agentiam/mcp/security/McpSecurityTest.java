package io.agentiam.mcp.security;

import static org.assertj.core.api.Assertions.assertThat;

import io.agentiam.mcp.client.FakeBackends;
import io.agentiam.mcp.client.FakeBackends.Grant;
import io.agentiam.mcp.tool.McpServerTest;
import io.agentiam.test.StubServer.Response;
import io.agentiam.test.TestTokens;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.function.Consumer;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.security.oauth2.jwt.Jwt;

class McpSecurityTest extends McpServerTest {

    private static final String READ = "member:read";
    private static final String METADATA = "/.well-known/oauth-protected-resource/mcp";
    private static final String CHALLENGE = "resource_metadata=\"" + TestTokens.ISSUER + METADATA + "\"";

    @Test
    void missingTokenPointsToTheMetadata() {
        for (var method : List.of("initialize", "tools/list", "tools/call")) {
            var response = send("POST", "/mcp", rpc(method, Map.of()));
            assertThat(response.statusCode()).isEqualTo(401);
            assertThat(response.headers().allValues("WWW-Authenticate")).containsExactly("Bearer " + CHALLENGE);
        }
    }

    static Stream<String> unusableTokens() {
        var id = UUID.randomUUID();
        var tokens = FakeBackends.TOKENS;
        Stream<Consumer<Map<String, Object>>> changes = Stream.of(
                claims -> claims.put("aud", List.of("urn:service:member-api")),
                claims -> claims.put("aud", List.of(TestTokens.MCP_RESOURCE, "urn:service:member-api")),
                claims -> claims.put("aud", List.of(TestTokens.MCP_RESOURCE + "/")),
                claims -> claims.put("iss", "http://evil.test"),
                claims -> {
                    claims.put("iat", Instant.now().minusSeconds(60));
                    claims.put("exp", Instant.now().minusSeconds(10));
                },
                claims -> claims.put("principal_type", "member"),
                claims -> claims.remove("delegation_id"),
                claims -> claims.remove("connection_id"),
                claims -> claims.put("agent_id", UUID.randomUUID().toString()),
                claims -> claims.put("act", Map.of("sub", "agent")));
        return Stream.concat(
                changes.map(change -> tokens.mcp(id, id, id, READ, change)),
                Stream.of(tokens.internal(id, id, id, READ, claims -> { }),
                        tokens.internal(id, id, id, READ, c -> c.put("aud", List.of(TestTokens.MCP_RESOURCE))),
                        tokens.web(id, READ, claims -> { }),
                        tokens.web(id, READ, claims -> claims.put("aud", List.of(TestTokens.MCP_RESOURCE))),
                        tokens.service("svc-mcp", "delegation:read", claims -> { }),
                        new TestTokens().mcp(id, id, id, READ, claims -> { })))
                .map(token -> "Bearer " + token.getTokenValue());
    }

    @ParameterizedTest
    @MethodSource("unusableTokens")
    @ValueSource(strings = {"Bearer not-a-jwt", "Bearer ", "Basic c3ZjLW1jcDpzZWNyZXQ="})
    void unusableTokenIsRejected(String authorization) {
        var response = send("POST", "/mcp", rpc("tools/list", Map.of()), "Authorization", authorization);
        assertThat(response.statusCode()).isEqualTo(401);
        assertThat(response.body()).isEmpty();
        assertThat(response.headers().allValues("WWW-Authenticate"))
                .containsExactly("Bearer error=\"invalid_token\", " + CHALLENGE);
    }

    /** 시계 오차 안이어도 교환할 수 없는 토큰이다. 도구 오류를 주면 client가 갱신하지 않는다. */
    @ParameterizedTest
    @ValueSource(strings = {"whoami", "get_my_profile"})
    void justExpiredTokenIsRefreshedNotExecuted(String tool) {
        var grant = Grant.of(READ);
        var token = token(grant, claims -> {
            claims.put("iat", Instant.now().minusSeconds(300));
            claims.put("exp", Instant.now().minusSeconds(1));
        });
        var response = send("POST", "/mcp", rpc("tools/call", Map.of("name", tool, "arguments", Map.of())),
                "Authorization", "Bearer " + token.getTokenValue());
        assertThat(response.statusCode()).isEqualTo(401);
        assertThat(response.headers().allValues("WWW-Authenticate"))
                .containsExactly("Bearer error=\"invalid_token\", " + CHALLENGE);
        assertThat(FakeBackends.exchanges(token)).isEmpty();
    }

    /** 이 서버의 시계가 Auth보다 늦어도 방금 받은 토큰을 거절하지 않는다. 거절하면 갱신이 겹쳐 연결이 끊길 수 있다. */
    @Test
    void newTokenFromAFasterClockIsAccepted() {
        var token = token(Grant.of(READ), claims -> claims.put("nbf", Instant.now().plusSeconds(3)));
        assertSuccess(call(token, "get_my_profile", Map.of()));
    }

    private static Jwt token(Grant grant, Consumer<Map<String, Object>> change) {
        return FakeBackends.TOKENS.mcp(grant.member(), grant.connection(), grant.delegation(), READ, change);
    }

    @Test
    void tokenInTheQueryIsNotAccepted() {
        var token = Grant.of(READ).token().getTokenValue();
        assertThat(send("POST", "/mcp?access_token=" + token, rpc("tools/list", Map.of())).statusCode())
                .isEqualTo(401);
    }

    /** 토큰의 잘못이 아니므로 다시 로그인하게 만들지 않는다. */
    @Test
    void missingKeysAreNotTheTokensFault() {
        var id = UUID.randomUUID();
        var newKey = new TestTokens().mcp(id, id, id, READ, claims -> { }).getTokenValue();
        FakeBackends.failWith(FakeBackends.JWKS, Response.json(500, "{}"));
        var response = send("POST", "/mcp", rpc("tools/list", Map.of()), "Authorization", "Bearer " + newKey);
        assertThat(response.statusCode()).isEqualTo(503);
        assertThat(response.headers().firstValue("WWW-Authenticate")).isEmpty();
    }

    @Test
    void metadataIsPublic() {
        var response = send("GET", METADATA, null);
        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(JSON.readTree(response.body())).isEqualTo(JSON.readTree("""
                {
                  "resource": "http://localhost:8080/mcp",
                  "authorization_servers": ["http://localhost:8080"],
                  "scopes_supported": ["member:profile:update", "member:read"],
                  "bearer_methods_supported": ["header"],
                  "tls_client_certificate_bound_access_tokens": false
                }"""));
        // Host를 속여도 같은 주소를 준다. 만료된 토큰이 있어도 읽을 수 있다.
        var forwarded = send("GET", METADATA, null, "X-Forwarded-Host", "evil.test", "Authorization", "Bearer old");
        assertThat(forwarded.body()).isEqualTo(response.body());
    }

    @ParameterizedTest
    @ValueSource(strings = {"GET", "DELETE", "PUT", "PATCH", "OPTIONS"})
    void onlyPostIsSupported(String method) {
        var token = Grant.of(READ).token().getTokenValue();
        var response = send(method, "/mcp", null, "Authorization", "Bearer " + token);
        assertThat(response.statusCode()).isEqualTo(405);
        assertThat(response.headers().firstValue("Allow")).hasValue("POST");
        assertThat(send(method, "/mcp", null).statusCode()).isEqualTo(401);
    }

    @ParameterizedTest
    @CsvSource({"/actuator/health,200", "/actuator/health/liveness,200", "/actuator/metrics,404", "/actuator,404",
            "/,404", "/mcp/,404", "/mcp/x,404", "/error,404", "/sse,404",
            "/.well-known/oauth-protected-resource,404", "/.well-known/oauth-protected-resource/other,404"})
    void nothingElseIsOpen(String path, int status) {
        var token = Grant.of(READ).token().getTokenValue();
        assertThat(send("GET", path, null).statusCode()).isEqualTo(status);
        assertThat(send("GET", path, null, "Authorization", "Bearer " + token).statusCode()).isEqualTo(status);
    }
}
