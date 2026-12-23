package io.agentiam.gateway.security;

import static org.assertj.core.api.Assertions.assertThat;

import com.nimbusds.jose.jwk.JWKSet;
import io.agentiam.gateway.route.GatewayFixture;
import io.agentiam.security.Audiences;
import io.agentiam.security.TokenClaims;
import io.agentiam.test.Race;
import io.agentiam.test.StubServer.Response;
import io.agentiam.test.TestTokens;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.stream.IntStream;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

class TokenCheckTest extends GatewayFixture {

    private static final String METADATA =
            "resource_metadata=\"http://localhost:8080/.well-known/oauth-protected-resource/mcp\"";
    private static final UUID ID = UUID.randomUUID();

    static Stream<Arguments> badTokens() {
        var expired = Map.<String, Object>of("iat", Instant.now().minusSeconds(600), "exp",
                Instant.now().minusSeconds(60));
        var issuer = Map.<String, Object>of("iss", "http://evil.example");
        var stranger = new TestTokens();
        var internal = TOKENS.internal(ID, ID, ID, "member:read", c -> { }).getTokenValue();
        var service = TOKENS.service("svc-member", "policy:check", c -> { }).getTokenValue();
        return Stream.of(
                Arguments.of("웹 토큰을 MCP에", "POST", "/mcp", webToken(Map.of())),
                Arguments.of("내부 토큰을 MCP에", "POST", "/mcp", internal),
                Arguments.of("서비스 토큰을 MCP에", "POST", "/mcp", service),
                Arguments.of("audience만 MCP인 웹 토큰", "POST", "/mcp",
                        webToken(Map.of("aud", List.of(TestTokens.MCP_RESOURCE)))),
                Arguments.of("audience가 다른 MCP 토큰", "POST", "/mcp",
                        mcpToken(Map.of("aud", List.of("http://other.example/mcp")))),
                Arguments.of("audience가 둘인 MCP 토큰", "POST", "/mcp",
                        mcpToken(Map.of("aud", List.of(TestTokens.MCP_RESOURCE, Audiences.MEMBER_API)))),
                Arguments.of("만료된 MCP 토큰", "POST", "/mcp", mcpToken(expired)),
                Arguments.of("발급자가 다른 MCP 토큰", "POST", "/mcp", mcpToken(issuer)),
                Arguments.of("agent_id가 있는 MCP 토큰", "POST", "/mcp", mcpToken(Map.of(TokenClaims.AGENT_ID, "a"))),
                Arguments.of("다른 키로 서명한 MCP 토큰", "POST", "/mcp",
                        stranger.mcp(ID, ID, ID, "member:read", c -> { }).getTokenValue()),
                Arguments.of("형식이 틀린 토큰", "POST", "/mcp", "not-a-jwt"),
                Arguments.of("MCP 토큰을 프로필 조회에", "GET", "/api/v1/me", mcpToken(Map.of())),
                Arguments.of("MCP 토큰을 프로필 변경에", "PATCH", "/api/v1/me/profile", mcpToken(Map.of())),
                Arguments.of("내부 토큰을 프로필 조회에", "GET", "/api/v1/me", internal),
                Arguments.of("내부 토큰을 프로필 변경에", "PATCH", "/api/v1/me/profile", internal),
                Arguments.of("서비스 토큰을 프로필 조회에", "GET", "/api/v1/me", service),
                Arguments.of("audience가 다른 웹 토큰", "GET", "/api/v1/me",
                        webToken(Map.of("aud", List.of(Audiences.AUTH_SERVER)))),
                Arguments.of("만료된 웹 토큰", "GET", "/api/v1/me", webToken(expired)),
                Arguments.of("만료된 웹 토큰으로 변경", "PATCH", "/api/v1/me/profile", webToken(expired)));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("badTokens")
    void wrongTokensAreRejected(String name, String method, String path, String token) throws Exception {
        var response = send(method, path, "Authorization", bearer(token));

        assertThat(response.statusCode()).isEqualTo(401);
        assertThat(response.body()).contains("\"code\":\"UNAUTHENTICATED\"").contains("\"status\":401")
                .contains("\"traceId\"").doesNotContain(token);
        assertThat(response.headers().allValues("WWW-Authenticate")).containsExactly(path.equals("/mcp")
                ? "Bearer error=\"invalid_token\", " + METADATA : "Bearer error=\"invalid_token\"");
        assertNothingForwarded();
    }

    @Test
    void missingTokenPointsToResourceMetadata() throws Exception {
        for (var method : List.of("GET", "POST", "DELETE")) {
            var response = send(method, "/mcp");

            assertThat(response.statusCode()).isEqualTo(401);
            assertThat(response.headers().allValues("WWW-Authenticate")).containsExactly("Bearer " + METADATA);
            assertThat(response.headers().firstValue("Content-Type")).hasValue("application/problem+json");
        }
        assertThat(send("GET", "/api/v1/me").headers().allValues("WWW-Authenticate")).containsExactly("Bearer");
        assertNothingForwarded();
    }

    @Test
    void tokenInQueryIsNotAccepted() throws Exception {
        assertThat(send("GET", "/api/v1/me?access_token=" + webToken(Map.of())).statusCode()).isEqualTo(401);
        assertNothingForwarded();
    }

    /** 401로 답하면 정상 client가 토큰을 버리고 다시 로그인하려 한다. */
    @Test
    void requestsFailWhenSigningKeysCannotBeRead() throws Exception {
        KEYS.answer(r -> Response.json(500, "{}"));
        forgetSharedKeys();
        var unknownKey = new TestTokens().mcp(ID, ID, ID, "member:read", c -> { }).getTokenValue();

        var response = send("POST", "/mcp", "Authorization", bearer(unknownKey));

        assertThat(response.statusCode()).isEqualTo(500);
        assertThat(response.body()).contains("\"code\":\"INTERNAL_ERROR\"");
        assertNothingForwarded();
        forgetSharedKeys(); // 실패도 함께 쓰므로 다음 테스트에 남기지 않는다
    }

    /** 로그인하지 않은 사람이 kid를 바꿔 가며 보내도 Auth에 그만큼 묻지 않는다. MCP와 웹이 조회를 함께 쓴다. */
    @Test
    void unknownKeysShareOneLookup() throws Exception {
        var calls = IntStream.range(0, 20).mapToObj(i -> {
            var stranger = new TestTokens();
            return i % 2 == 0
                    ? call("POST", "/mcp", stranger.mcp(ID, ID, ID, "member:read", c -> { }).getTokenValue())
                    : call("GET", "/api/v1/me", stranger.web(ID, "member:read", c -> { }).getTokenValue());
        }).toList();
        forgetSharedKeys();
        var before = KEYS.requests().size();
        var started = System.nanoTime();

        var results = Race.run(calls);

        // 느린 기계에서 간격을 넘기면 그만큼 더 묻는다.
        var intervals = (int) (Duration.ofNanos(System.nanoTime() - started).toMillis() / 1000);
        assertThat(results).allSatisfy(result -> assertThat(result.value()).isEqualTo(401));
        assertThat(KEYS.requests().size() - before).isBetween(1, 1 + intervals);
    }

    @Test
    void newSigningKeyIsAcceptedAfterTheInterval() throws Exception {
        var next = new TestTokens();
        var token = next.mcp(ID, ID, ID, "member:read", c -> { }).getTokenValue();
        assertThat(send("POST", "/mcp", "Authorization", bearer(token)).statusCode()).isEqualTo(401);

        var both = new JWKSet(List.of(TOKENS.key().toPublicJWK(), next.key().toPublicJWK())).toString();
        KEYS.answer(r -> Response.json(200, both));
        forgetSharedKeys();

        assertThat(send("POST", "/mcp", "Authorization", bearer(token)).statusCode()).isEqualTo(200);
    }

    private Callable<Integer> call(String method, String path, String token) {
        return () -> send(method, path, "Authorization", bearer(token)).statusCode();
    }

    /** gateway는 받은 공개 키를 1초 동안 함께 쓴다. */
    private static void forgetSharedKeys() throws InterruptedException {
        Thread.sleep(1100);
    }

    @Test
    void sessionCookieAndCsrfHeaderReachAuth() throws Exception {
        send("POST", "/api/v1/me/delegations/" + ID + "/revoke",
                "Cookie", "JSESSIONID=abc; other=1", "X-CSRF-TOKEN", "csrf-value");

        assertThat(last(AUTH).header("Cookie")).isEqualTo("JSESSIONID=abc; other=1");
        assertThat(last(AUTH).header("X-CSRF-TOKEN")).isEqualTo("csrf-value");
    }
}
