package io.agentiam.gateway.route;

import static org.assertj.core.api.Assertions.assertThat;

import io.agentiam.test.StubServer;
import io.agentiam.test.StubServer.Response;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class RoutingTest extends GatewayFixture {

    private static final String ID = "0b9c1c1e-9f0c-4f0e-8a55-0a3c1b8f6a11";

    @ParameterizedTest
    @CsvSource({
            "GET,    /login,                                            auth,   none",
            "POST,   /login,                                            auth,   none",
            "GET,    /signup,                                           auth,   none",
            "POST,   /signup,                                           auth,   none",
            "POST,   /oauth2/authorize,                                 auth,   none",
            "GET,    /oauth2/consent,                                   auth,   none",
            "GET,    /oauth2/authorize,                                 auth,   none",
            "POST,   /oauth2/token,                                     auth,   none",
            "POST,   /oauth2/revoke,                                    auth,   none",
            "GET,    /.well-known/oauth-authorization-server,           auth,   none",
            "GET,    /oauth2/jwks,                                      auth,   none",
            "GET,    /.well-known/oauth-protected-resource/mcp,         mcp,    none",
            "GET,    /mcp,                                              mcp,    mcp",
            "POST,   /mcp,                                              mcp,    mcp",
            "DELETE, /mcp,                                              mcp,    mcp",
            "GET,    /api/v1/me,                                        member, web",
            "PATCH,  /api/v1/me/profile,                                member, web",
            "GET,    /api/v1/me/connections,                            auth,   none",
            "GET,    /api/v1/me/delegations,                            auth,   none",
            "POST,   /api/v1/me/delegations/" + ID + "/revoke,          auth,   none",
            "POST,   /api/v1/me/connections/" + ID + "/disconnect,      auth,   none"})
    void everyPublicRouteReachesItsUpstream(String method, String path, String upstream, String token)
            throws Exception {
        var response = switch (token) {
            case "mcp" -> send(method, path, "Authorization", bearer(mcpToken(Map.of())));
            case "web" -> send(method, path, "Authorization", bearer(webToken(Map.of())));
            default -> send(method, path);
        };

        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(response.body()).isEqualTo("\"" + upstream + "\"");
        var seen = last(stub(upstream));
        assertThat(seen.method()).isEqualTo(method);
        assertThat(seen.path()).isEqualTo(path);
    }

    @ParameterizedTest
    @CsvSource({
            "GET, /", "GET, /unknown", "PUT, /signup", "DELETE, /login", "PUT, /oauth2/authorize", "POST, /oauth2/consent", "GET, /oauth2/token",
            "GET, /oauth2/introspect", "POST, /oauth2/introspect", "POST, /oauth2/jwks", "GET, /mcp/", "POST, /mcp/",
            "GET, /mcp/x", "PUT, /mcp", "PATCH, /mcp", "OPTIONS, /mcp", "GET, /api/v1/me/", "POST, /api/v1/me",
            "DELETE, /api/v1/me", "GET, /api/v1/me/profile", "PUT, /api/v1/me/profile", "GET, /API/v1/me",
            "GET, /api/v1/members", "POST, /api/v1/me/delegations", "GET, /api/v1/me/delegations/x/revoke",
            "POST, /api/v1/me/delegations/x/y/revoke", "POST, /api/v1/me/delegations/revoke",
            "GET, /.well-known/oauth-protected-resource", "GET, /.well-known/openid-configuration",
            "GET, /actuator/env", "GET, /actuator/metrics", "GET, /actuator/gateway/routes", "HEAD, /login"})
    void unlistedPathsAndMethodsAreBlocked(String method, String path) throws Exception {
        for (var token : new String[] {mcpToken(Map.of()), webToken(Map.of())}) {
            var response = send(method, path, "Authorization", bearer(token));

            assertThat(response.statusCode()).isEqualTo(404);
            if (!method.equals("HEAD")) {
                assertThat(response.body()).contains("\"code\":\"NOT_FOUND\"");
            }
        }
        assertNothingForwarded();
    }

    @Test
    void corsPreflightIsNotForwarded() throws Exception {
        sendRaw("OPTIONS", "/api/v1/me", "Origin: https://evil.example", "Access-Control-Request-Method: GET");

        assertNothingForwarded();
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "/internal/v1/me", "/internal/v1/me/profile", "/internal/v1/delegations/check", "/internal", "/internal/",
            "/INTERNAL/v1/me", "/Internal/V1/Me",
            "/%69nternal/v1/me", "/%49nternal/v1/me", "/%2569nternal/v1/me", "/%252e%252e/internal/v1/me",
            "/internal%2Fv1%2Fme", "/internal%252Fv1/me", "/%2Finternal/v1/me", "/%5Cinternal/v1/me",
            "//internal/v1/me", "///internal//v1/me", "/internal//v1/me", "/./internal/v1/me", "/internal/./v1/me",
            "/api/../internal/v1/me", "/api/v1/me/../../../internal/v1/me", "/mcp/../internal/v1/me",
            "/api/v1/me/..;/..;/..;/internal/v1/me", "/login/..;/internal/v1/me", "/login/%2e%2e/internal/v1/me",
            "/login/%2E%2E%2Finternal/v1/me", "/login/..%2finternal/v1/me", "/login/..%5cinternal/v1/me",
            "/login/.%2e/internal/v1/me", "/login/%252e%252e%252finternal/v1/me", "/login/..\\internal/v1/me",
            "/internal;x=1/v1/me", "/;x/internal/v1/me", "/internal/v1/me;x=1", "/login;/../internal/v1/me",
            "/api/v1/me/delegations/../../../../internal/v1/me/revoke", "/api/v1/me/delegations/%2e%2e/revoke",
            "/api/v1/me/delegations/..%2f..%2finternal/revoke", "/api/v1/me/delegations/../revoke",
            "/login%00/internal/v1/me", "/%c0%ae%c0%ae/internal/v1/me", "/login%3f/../internal/v1/me",
            "http://localhost/internal/v1/me", "http://evil.example/internal/v1/me",
            "http://localhost//internal/v1/me", "http://localhost/login/../internal/v1/me", "internal/v1/me"})
    void internalPathsCannotBeReached(String target) throws Exception {
        for (var method : new String[] {"GET", "POST", "PATCH"}) {
            for (var token : new String[] {mcpToken(Map.of()), webToken(Map.of())}) {
                var response = sendRaw(method, target, "Authorization: " + bearer(token), "Content-Length: 0");

                assertThat(response).matches("(?s)HTTP/1\\.1 40[04] .*");
            }
        }
        assertNothingForwarded();
    }

    /** 위 테스트가 다른 이유로 통과하지 않는지 본다. 같은 방법으로 보낸 정상 요청은 뒷단에 간다. */
    @Test
    void rawRequestsReachPublicRoutes() throws Exception {
        assertThat(sendRaw("GET", "/login")).startsWith("HTTP/1.1 200").contains("\"auth\"");
    }

    @Test
    void queryIsForwardedUnchanged() throws Exception {
        var target = "/oauth2/authorize?response_type=code&redirect_uri=http%3A%2F%2Flocalhost%3A8765%2Fcallback"
                + "&scope=member%3Aread%20member:profile:update&state=a%2Bb%3D%252F&empty=";

        send("GET", target);

        assertThat(last(AUTH).path()).isEqualTo(target);
    }

    @Test
    void healthIsTheOnlyActuatorEndpoint() throws Exception {
        assertThat(send("GET", "/actuator/health").body()).contains("UP");
        assertThat(send("GET", "/actuator/health/readiness").statusCode()).isEqualTo(200);
        assertThat(send("GET", "/actuator/info").statusCode()).isEqualTo(404);
    }

    @Test
    void upstreamFailureIsReportedWithoutDetails() throws Exception {
        AUTH.answer(r -> Response.drop());

        var response = send("GET", "/login");

        assertThat(response.statusCode()).isEqualTo(500);
        assertThat(response.headers().firstValue("Content-Type")).hasValue("application/problem+json");
        assertThat(response.body()).contains("\"code\":\"INTERNAL_ERROR\"").doesNotContain("localhost");
    }

    private static StubServer stub(String name) {
        return switch (name) {
            case "auth" -> AUTH;
            case "member" -> MEMBER;
            default -> MCP;
        };
    }
}
