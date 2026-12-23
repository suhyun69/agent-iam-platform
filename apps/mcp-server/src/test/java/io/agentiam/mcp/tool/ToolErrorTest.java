package io.agentiam.mcp.tool;

import static org.assertj.core.api.Assertions.assertThat;

import io.agentiam.api.ErrorCode;
import io.agentiam.mcp.client.FakeBackends;
import io.agentiam.mcp.client.FakeBackends.Grant;
import io.agentiam.test.Race;
import io.agentiam.test.StubServer.Response;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.security.oauth2.jwt.Jwt;
import tools.jackson.databind.JsonNode;

/** 뒷단의 실패가 {@code contracts/README.md}의 오류로 바뀌고, 뒷단의 말은 새지 않는다. */
class ToolErrorTest extends McpServerTest {

    private static final String READ = "member:read";
    private static final String UPDATE = "member:profile:update";
    private static final List<String> ALL =
            List.of("whoami", "list_my_delegated_permissions", "get_my_profile", "update_my_display_name");

    private final Grant grant = Grant.of(READ, UPDATE);

    private JsonNode call(Jwt token, String tool) {
        return call(token, tool, tool.equals("update_my_display_name")
                ? Map.of("display_name", "이름", "idempotency_key", "key") : Map.of());
    }

    /** A1: 도구 목록은 토큰만으로 볼 수 있지만 네 도구는 모두 유효한 위임일 때만 답한다. */
    @ParameterizedTest
    @ValueSource(strings = {"whoami", "list_my_delegated_permissions", "get_my_profile", "update_my_display_name"})
    void revokedDelegationIsDeniedEverywhere(String tool) {
        assertSuccess(call(grant.token(), tool));
        grant.revoke();
        assertThat(assertError(call(grant.token(), tool), "ACCESS_DENIED")).contains("다시 연결");
    }

    @Test
    void missingScopeAsksToReconnect() {
        var readOnly = Grant.of(READ);
        assertThat(assertError(call(readOnly.token(), "update_my_display_name"), "INSUFFICIENT_SCOPE"))
                .contains("다시 연결");
        assertThat(FakeBackends.memberRequests(readOnly)).isEmpty();
    }

    @ParameterizedTest
    @CsvSource({"400,invalid_grant,ACCESS_DENIED", "400,invalid_scope,INSUFFICIENT_SCOPE",
            "400,invalid_target,INTERNAL_ERROR", "400,invalid_request,INTERNAL_ERROR",
            "400,unauthorized_client,INTERNAL_ERROR", "401,invalid_client,INTERNAL_ERROR",
            "500,server_error,POLICY_UNAVAILABLE", "500,invalid_grant,POLICY_UNAVAILABLE",
            "503,temporarily_unavailable,POLICY_UNAVAILABLE"})
    void exchangeErrors(int status, String error, String code) {
        FakeBackends.failExchangeWith(FakeBackends.oauthError(status, error));
        assertError(call(grant.token(), "get_my_profile"), code);
        assertError(call(grant.token(), "update_my_display_name"), code);
        assertThat(FakeBackends.memberRequests(grant)).isEmpty();
    }

    /** 처리하는 동안 MCP 토큰이 만료되면 위임이 끝난 것으로 알리지 않는다. 교환 전이므로 변경되지 않았다. */
    @Test
    void tokenExpiringDuringTheCallAsksToRetry() {
        FakeBackends.failExchangeWith(FakeBackends.oauthError(400, "invalid_grant"));
        var token = FakeBackends.TOKENS.mcp(grant.member(), grant.connection(), grant.delegation(),
                READ + " " + UPDATE, claims -> claims.put("exp", Instant.now().plusSeconds(4)));
        assertThat(assertError(call(token, "get_my_profile"), "UNAUTHENTICATED"))
                .contains("실행하지 않았다", "다시 부른다").doesNotContain("다시 연결");
        assertThat(assertError(call(token, "update_my_display_name"), "UNAUTHENTICATED"))
                .contains("실행하지 않았다", "같은 idempotency_key로 다시").doesNotContain("다시 연결", "알 수 없다");
        assertThat(FakeBackends.memberRequests(grant)).isEmpty();
    }

    /** 이 서버의 인증이 실패한 것을 회원의 권한 문제로 알리지 않는다. */
    @ParameterizedTest
    @CsvSource({"400,invalid_scope,INTERNAL_ERROR", "400,invalid_grant,INTERNAL_ERROR",
            "401,invalid_client,INTERNAL_ERROR", "500,server_error,POLICY_UNAVAILABLE"})
    void serviceTokenErrors(int status, String error, String code) {
        dropServiceToken();
        FakeBackends.failWith(FakeBackends.TOKEN, FakeBackends.oauthError(status, error));
        assertError(call(grant.token(), "whoami"), code);
    }

    @ParameterizedTest
    @EnumSource(ErrorCode.class)
    void lookupErrors(ErrorCode error) {
        FakeBackends.failWith(FakeBackends.LOOKUP, FakeBackends.apiError(error));
        var expected = switch (error) {
            case ACCESS_DENIED -> "ACCESS_DENIED";
            case UNAUTHENTICATED, INTERNAL_ERROR, POLICY_UNAVAILABLE, COMMIT_DEADLINE_EXCEEDED ->
                    "POLICY_UNAVAILABLE";
            default -> "INTERNAL_ERROR";
        };
        assertError(call(grant.token(), "whoami"), expected);
        assertError(call(grant.token(), "list_my_delegated_permissions"), expected);
    }

    @ParameterizedTest
    @EnumSource(ErrorCode.class)
    void memberErrors(ErrorCode error) {
        FakeBackends.failWith(FakeBackends.PROFILE, FakeBackends.apiError(error));
        FakeBackends.failWith(FakeBackends.RENAME, FakeBackends.apiError(error));
        var expected = switch (error) {
            case UNAUTHENTICATED, NOT_FOUND, RATE_LIMITED -> "INTERNAL_ERROR";
            default -> error.name();
        };
        assertError(call(grant.token(), "get_my_profile"), expected);
        var text = assertError(call(grant.token(), "update_my_display_name"), expected);
        if (expected.equals("INTERNAL_ERROR") || error.status() == 503) {
            assertThat(text).contains("같은 idempotency_key로 다시");
        }
    }

    /** 응답이 늦거나, 끊기거나, 읽을 수 없다. */
    static Stream<Arguments> brokenAnswers() {
        return Stream.of(
                Arguments.of("늦음", Response.json(200, "{}").after(Duration.ofSeconds(3))),
                Arguments.of("끊김", Response.drop()),
                Arguments.of("빈 본문", Response.json(200, "")),
                Arguments.of("JSON이 아님", new Response(200, "text/html", "<p>secret-detail</p>", Duration.ZERO, false)),
                Arguments.of("필드 없음", Response.json(200, "{\"secret-detail\": 1}")),
                Arguments.of("5xx HTML", new Response(502, "text/html", "secret-detail", Duration.ZERO, false)),
                Arguments.of("redirect", new Response(302, "text/plain", "secret-detail", Duration.ZERO, false)),
                Arguments.of("다른 2xx", Response.json(204, "")));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("brokenAnswers")
    void brokenAuthMeansNoDecision(String name, Response response) {
        call(grant.token(), "whoami"); // 서비스 토큰을 받아 둔다.
        var lookups = FakeBackends.authRequests(FakeBackends.LOOKUP).size();
        var token = grant.token();
        FakeBackends.failWith(FakeBackends.LOOKUP, response);
        FakeBackends.failExchangeWith(response);
        var results = Race.run(ALL.stream().map(tool -> (Callable<JsonNode>) () -> call(token, tool)).toList());
        for (var i = 0; i < ALL.size(); i++) {
            var tool = ALL.get(i);
            var text = assertError(results.get(i).value(), "POLICY_UNAVAILABLE");
            assertThat(text).contains(tool.startsWith("update") ? "같은 idempotency_key로 다시" : "다시 부른다");
        }
        // 도구마다 한 번만 부르고 실패해도 다시 부르지 않는다.
        assertThat(FakeBackends.authRequests(FakeBackends.LOOKUP)).hasSize(lookups + 2);
        assertThat(FakeBackends.exchanges(token)).hasSize(2);
        assertThat(FakeBackends.memberRequests(grant)).isEmpty();
        assertNothingLeaked();
    }

    /** 변경되었는지 모르므로 변경하지 않았다는 뜻의 코드를 쓰지 않는다. 스스로 다시 부르지도 않는다. */
    @ParameterizedTest(name = "{0}")
    @MethodSource("brokenAnswers")
    void brokenMemberMeansUnknownResult(String name, Response response) {
        FakeBackends.failWith(FakeBackends.PROFILE, response);
        FakeBackends.failWith(FakeBackends.RENAME, response);
        var results = Race.run(Stream.of("get_my_profile", "update_my_display_name")
                .map(tool -> (Callable<JsonNode>) () -> call(grant.token(), tool)).toList());
        assertError(results.getFirst().value(), "INTERNAL_ERROR");
        assertThat(assertError(results.getLast().value(), "INTERNAL_ERROR"))
                .contains("변경되었는지 알 수 없다", "같은 idempotency_key로 다시");
        assertThat(FakeBackends.memberRequests(grant).stream().filter(sent -> sent.method().equals("PATCH")))
                .hasSize(1);
        assertNothingLeaked();
    }

    /** Auth가 요청보다 넓은 토큰을 주면 쓰지 않는다. */
    @Test
    void tokenWithAnotherScopeIsNotUsed() {
        var wide = FakeBackends.TOKENS.internal(grant.member(), grant.connection(), grant.delegation(),
                READ + " " + UPDATE, claims -> { });
        FakeBackends.failExchangeWith(Response.json(200, """
                {"access_token": "%s", "token_type": "Bearer", "expires_in": 60, "scope": "%s %s"}"""
                .formatted(wide.getTokenValue(), READ, UPDATE)));
        assertError(call(grant.token(), "get_my_profile"), "INTERNAL_ERROR");
        assertThat(FakeBackends.memberRequests(grant)).isEmpty();
    }

    @Test
    void serviceTokenIsReusedUntilAuthRejectsIt() {
        dropServiceToken();
        var before = serviceTokenRequests();
        for (var i = 0; i < 3; i++) {
            assertSuccess(call(grant.token(), "whoami"));
        }
        assertThat(serviceTokenRequests() - before).isEqualTo(1);

        var lookups = FakeBackends.authRequests(FakeBackends.LOOKUP).size();
        dropServiceToken(); // 401 한 번. 그 자리에서 다시 부르지 않는다.
        assertThat(FakeBackends.authRequests(FakeBackends.LOOKUP)).hasSize(lookups + 1);
        assertSuccess(call(grant.token(), "whoami"));
        assertThat(serviceTokenRequests() - before).isEqualTo(2);
    }

    @Test
    void nothingSecretIsReturnedOrLogged() {
        for (var tool : ALL) {
            assertThat(call(grant.token(), tool).toString()).doesNotContain("eyJ", "localhost");
        }
        for (var path : List.of(FakeBackends.LOOKUP, FakeBackends.PROFILE, FakeBackends.RENAME)) {
            FakeBackends.failWith(path, Response.json(500, "secret-detail " + grant.token().getTokenValue()));
        }
        for (var tool : ALL) {
            assertThat(call(grant.token(), tool).toString()).doesNotContain("eyJ", "localhost", "secret-detail");
        }
        assertThat(logged()).contains("실패");
        assertNothingLeaked();
    }

    private void assertNothingLeaked() {
        assertThat(logged()).doesNotContain("eyJ", "secret-detail", "local-only-svc-mcp",
                FakeBackends.authUrl(), FakeBackends.memberUrl());
    }

    private void dropServiceToken() {
        FakeBackends.failWith(FakeBackends.LOOKUP, FakeBackends.apiError(ErrorCode.UNAUTHENTICATED));
        assertError(call(grant.token(), "whoami"), "POLICY_UNAVAILABLE");
        FakeBackends.reset();
    }

    private static long serviceTokenRequests() {
        return FakeBackends.authRequests(FakeBackends.TOKEN).stream()
                .filter(request -> request.body().contains("client_credentials")).count();
    }
}
