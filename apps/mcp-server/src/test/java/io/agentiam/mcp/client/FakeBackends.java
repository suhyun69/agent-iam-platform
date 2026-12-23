package io.agentiam.mcp.client;

import com.nimbusds.jose.JOSEException;
import io.agentiam.api.ApiError;
import io.agentiam.api.ErrorCode;
import io.agentiam.security.TokenKind;
import io.agentiam.test.StubServer;
import io.agentiam.test.StubServer.Request;
import io.agentiam.test.StubServer.Response;
import io.agentiam.test.TestTokens;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.interfaces.RSAPublicKey;
import java.time.Clock;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Function;
import java.util.stream.Collectors;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import tools.jackson.databind.json.JsonMapper;

/**
 * 계약대로 답하는 가짜 Auth와 Member. 토큰의 claim을 저장된 위임과 대조한다.
 * {@link #failWith}로 경로 하나의 행동을 바꾸고 {@link #reset}으로 되돌린다.
 */
public final class FakeBackends {

    /** DB의 위임 기록. */
    public record Grant(UUID member, UUID connection, UUID delegation, String client, Set<String> scopes) {

        public static Grant of(String... scopes) {
            var grant = new Grant(UUID.randomUUID(), UUID.randomUUID(), UUID.randomUUID(), TestTokens.CLIENT,
                    Set.of(scopes));
            GRANTS.put(grant.delegation, grant);
            return grant;
        }

        /** 이 위임의 정상 MCP 토큰. */
        public Jwt token() {
            return TOKENS.mcp(member, connection, delegation, "member:read member:profile:update", claims -> { });
        }

        public void revoke() {
            GRANTS.remove(delegation);
        }

        private boolean matches(Object member, Object connection, Object client) {
            return this.member.toString().equals(member) && this.connection.toString().equals(connection)
                    && this.client.equals(client);
        }
    }

    public static final TestTokens TOKENS = new TestTokens();
    public static final String JWKS = "/oauth2/jwks";
    public static final String TOKEN = "/oauth2/token";
    public static final String LOOKUP = "/internal/v1/delegations/lookup";
    public static final String PROFILE = "/internal/v1/me";
    public static final String RENAME = "/internal/v1/me/profile";

    private static final Map<UUID, Grant> GRANTS = new ConcurrentHashMap<>();
    private static final Map<String, Function<Request, Response>> OVERRIDES = new ConcurrentHashMap<>();
    private static final JsonMapper JSON = new JsonMapper();
    private static final StubServer AUTH = new StubServer(FakeBackends::answer);
    private static final StubServer MEMBER = new StubServer(FakeBackends::answer);

    private FakeBackends() {
    }

    public static String authUrl() {
        return AUTH.url();
    }

    public static String memberUrl() {
        return MEMBER.url();
    }

    public static void failWith(String path, Response response) {
        OVERRIDES.put(path, request -> response);
    }

    /** 서비스 토큰은 정상으로 주고 토큰 교환만 바꾼다. */
    public static void failExchangeWith(Response response) {
        OVERRIDES.put(TOKEN, request -> form(request).containsKey("subject_token") ? response : token(request));
    }

    public static void reset() {
        OVERRIDES.clear();
    }

    public static List<Request> authRequests(String path) {
        return requests(AUTH, path);
    }

    /** 이 토큰으로 온 교환 요청. */
    public static List<Request> exchanges(Jwt mcpToken) {
        return authRequests(TOKEN).stream()
                .filter(request -> mcpToken.getTokenValue().equals(form(request).get("subject_token"))).toList();
    }

    /** 이 회원의 내부 토큰으로 Member에 온 요청. */
    public static List<Request> memberRequests(Grant grant) {
        return MEMBER.requests().stream()
                .filter(request -> grant.member().toString().equals(claims(bearer(request)).get("sub"))).toList();
    }

    public static List<Request> memberRequests() {
        return MEMBER.requests();
    }

    public static Response oauthError(int status, String error) {
        return Response.json(status, "{\"error\": \"%s\", \"error_description\": \"secret-detail\"}".formatted(error));
    }

    public static Response apiError(ErrorCode code) {
        return Response.json(code.status(), JSON.writeValueAsString(ApiError.of(code, "secret-detail", "trace")));
    }

    public static Map<String, String> form(Request request) {
        return Arrays.stream(request.body().split("&")).map(pair -> pair.split("=", 2)).collect(
                Collectors.toMap(pair -> pair[0], pair -> URLDecoder.decode(pair[1], StandardCharsets.UTF_8)));
    }

    public static String bearer(Request request) {
        return request.header("Authorization").substring("Bearer ".length());
    }

    private static List<Request> requests(StubServer server, String path) {
        return server.requests().stream().filter(request -> request.path().equals(path)).toList();
    }

    private static Response answer(Request request) {
        var override = OVERRIDES.get(request.path());
        if (override != null) {
            return override.apply(request);
        }
        return switch (request.path()) {
            case JWKS -> Response.json(200, TOKENS.jwks());
            case TOKEN -> token(request);
            case LOOKUP -> lookup(request);
            case PROFILE, RENAME -> member(request);
            default -> apiError(ErrorCode.NOT_FOUND);
        };
    }

    private static Response token(Request request) {
        var form = form(request);
        if ("client_credentials".equals(form.get("grant_type"))) {
            return issued(TOKENS.service("svc-mcp", form.get("scope"), claims -> { }), 300, form.get("scope"));
        }
        var claims = claims(form.get("subject_token"));
        var grant = GRANTS.get(UUID.fromString((String) claims.get("delegation_id")));
        if (grant == null
                || !grant.matches(claims.get("sub"), claims.get("connection_id"), claims.get("client_id"))) {
            return oauthError(400, "invalid_grant");
        }
        if (!grant.scopes.contains(form.get("scope"))) {
            return oauthError(400, "invalid_scope");
        }
        return issued(TOKENS.internal(grant.member, grant.connection, grant.delegation, form.get("scope"),
                more -> { }), 60, form.get("scope"));
    }

    private static Response issued(Jwt token, int seconds, String scope) {
        return Response.json(200, """
                {"access_token": "%s", "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
                 "token_type": "Bearer", "expires_in": %d, "scope": "%s"}"""
                .formatted(token.getTokenValue(), seconds, scope));
    }

    private static Response lookup(Request request) {
        if (!valid(TokenKind.SERVICE, "urn:service:auth-server", request)) {
            return apiError(ErrorCode.UNAUTHENTICATED);
        }
        var body = JSON.readTree(request.body());
        var grant = GRANTS.get(UUID.fromString(body.get("delegationId").asString()));
        if (grant == null || !grant.matches(body.get("memberId").asString(), body.get("connectionId").asString(),
                body.get("clientId").asString())) {
            return apiError(ErrorCode.ACCESS_DENIED);
        }
        return Response.json(200, view(grant));
    }

    public static String view(Grant grant) {
        return """
                {"memberId": "%s", "clientId": "%s", "clientName": "Claude Code", "connectionId": "%s",
                 "delegationId": "%s", "scopes": %s, "expiresAt": "2027-01-22T00:00:00Z", "agentVerified": false}"""
                .formatted(grant.member, grant.client, grant.connection, grant.delegation,
                        JSON.writeValueAsString(grant.scopes.stream().sorted().toList()));
    }

    private static Response member(Request request) {
        if (!valid(TokenKind.INTERNAL, "urn:service:member-api", request)) {
            return apiError(ErrorCode.UNAUTHENTICATED);
        }
        var member = UUID.fromString((String) claims(bearer(request)).get("sub"));
        var renamed = request.method().equals("PATCH");
        return Response.json(200, profile(member,
                renamed ? JSON.readTree(request.body()).get("displayName").asString() : nameOf(member),
                renamed ? 2 : 1));
    }

    public static String nameOf(UUID member) {
        return "회원-" + member.toString().substring(0, 8);
    }

    public static String profile(UUID member, String name, int version) {
        return """
                {"memberId": "%s", "displayName": "%s", "version": %d, "updatedAt": "2026-12-23T01:02:03Z"}"""
                .formatted(member, name, version);
    }

    private static boolean valid(TokenKind kind, String audience, Request request) {
        try {
            var decoder = NimbusJwtDecoder.withPublicKey((RSAPublicKey) TOKENS.key().toPublicKey()).build();
            decoder.setJwtValidator(kind.validator(TestTokens.ISSUER, audience, Clock.systemUTC()));
            decoder.decode(bearer(request));
            return true;
        } catch (JwtException | JOSEException e) {
            return false;
        }
    }

    @SuppressWarnings("unchecked")
    public static Map<String, Object> claims(String token) {
        return JSON.readValue(Base64.getUrlDecoder().decode(token.split("\\.")[1]), Map.class);
    }
}
