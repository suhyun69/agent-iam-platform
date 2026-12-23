package io.agentiam.member.config;

import io.agentiam.test.StubServer;
import io.agentiam.test.StubServer.Request;
import io.agentiam.test.StubServer.Response;
import io.agentiam.test.TestTokens;
import java.util.List;
import java.util.UUID;
import java.util.function.Function;

/** Auth를 흉내 낸다. 공개 키와 서비스 토큰은 언제나 주고, 인가 결정은 테스트가 정한다. */
public final class FakeAuth {

    public static final TestTokens TOKENS = new TestTokens();
    public static final String CHECK = "/internal/v1/delegations/check";
    public static final String TOKEN = "/oauth2/token";

    private static final StubServer SERVER = new StubServer(route(request -> allow()));

    private FakeAuth() {
    }

    public static String url() {
        return SERVER.url();
    }

    public static void decide(Function<Request, Response> decision) {
        SERVER.answer(route(decision));
    }

    public static List<Request> requests(String path) {
        return SERVER.requests().stream().filter(request -> request.path().equals(path)).toList();
    }

    /** 이 회원에 대해 받은 인가 요청. */
    public static List<Request> checks(UUID member) {
        return requests(CHECK).stream().filter(request -> request.body().contains(member.toString())).toList();
    }

    public static Response allow() {
        return decision("ALLOW", "ALLOWED");
    }

    public static Response deny(String reason) {
        return decision("DENY", reason);
    }

    public static Response decision(String decision, String reason) {
        return Response.json(200, """
                {"decisionId": "%s", "decision": "%s", "reason": "%s", "policyVersion": "1",
                 "decidedAt": "2026-01-01T00:00:00Z"}""".formatted(UUID.randomUUID(), decision, reason));
    }

    public static Response serviceToken() {
        var token = TOKENS.service("svc-member", "policy:check", claims -> { });
        return Response.json(200, """
                {"access_token": "%s", "token_type": "Bearer", "expires_in": 300, "scope": "policy:check"}"""
                .formatted(token.getTokenValue()));
    }

    private static Function<Request, Response> route(Function<Request, Response> decision) {
        return request -> switch (request.path()) {
            case "/oauth2/jwks" -> Response.json(200, TOKENS.jwks());
            case TOKEN -> serviceToken();
            case CHECK -> decision.apply(request);
            default -> Response.json(404, "{}");
        };
    }
}
