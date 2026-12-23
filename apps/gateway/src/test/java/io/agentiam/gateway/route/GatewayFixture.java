package io.agentiam.gateway.route;

import static org.assertj.core.api.Assertions.assertThat;

import io.agentiam.test.StubServer;
import io.agentiam.test.StubServer.Request;
import io.agentiam.test.StubServer.Response;
import io.agentiam.test.TestTokens;
import java.io.IOException;
import java.net.InetAddress;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpRequest.BodyPublishers;
import java.net.http.HttpResponse;
import java.net.http.HttpResponse.BodyHandlers;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Stream;
import org.junit.jupiter.api.BeforeEach;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/** 가짜 뒷단 셋을 둔 gateway. gateway가 직접 읽는 서명 키는 따로 두어 뒷단이 받은 요청과 섞이지 않게 한다. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@ActiveProfiles("local")
public abstract class GatewayFixture {

    protected static final TestTokens TOKENS = new TestTokens();
    protected static final StubServer KEYS = new StubServer(r -> Response.json(200, TOKENS.jwks()));
    protected static final StubServer AUTH = new StubServer(r -> named("auth"));
    protected static final StubServer MEMBER = new StubServer(r -> named("member"));
    protected static final StubServer MCP = new StubServer(r -> named("mcp"));

    private static final HttpClient CLIENT = HttpClient.newHttpClient();

    @LocalServerPort
    protected int port;

    private int before;

    @DynamicPropertySource
    static void upstreams(DynamicPropertyRegistry registry) {
        registry.add("agent-iam.jwk-set-uri", () -> KEYS.url() + "/oauth2/jwks");
        registry.add("agent-iam.upstream.auth", AUTH::url);
        registry.add("agent-iam.upstream.member", MEMBER::url);
        // 하위 클래스가 같은 키를 등록해도 이 값이 이기므로, 바꿀 자리를 따로 둔다.
        registry.add("agent-iam.upstream.mcp", () -> "${test.mcp-url:" + MCP.url() + "}");
        registry.add("agent-iam.rate-limit.requests-per-minute", () -> 100_000);
    }

    @BeforeEach
    void reset() {
        KEYS.answer(r -> Response.json(200, TOKENS.jwks()));
        AUTH.answer(r -> named("auth"));
        MEMBER.answer(r -> named("member"));
        MCP.answer(r -> named("mcp"));
        before = received().size();
    }

    private static Response named(String name) {
        return Response.json(200, "\"" + name + "\"");
    }

    private static List<Request> received() {
        return Stream.of(AUTH, MEMBER, MCP).flatMap(stub -> stub.requests().stream()).toList();
    }

    protected void assertNothingForwarded() {
        assertThat(received()).hasSize(before);
    }

    protected static Request last(StubServer stub) {
        return stub.requests().getLast();
    }

    protected HttpResponse<String> send(String method, String path, String... headers) throws Exception {
        var request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + path))
                .method(method, method.equals("GET") ? BodyPublishers.noBody() : BodyPublishers.ofString("{}"));
        if (headers.length > 0) {
            request.headers(headers);
        }
        return CLIENT.send(request.build(), BodyHandlers.ofString());
    }

    /** 경로를 고치지 않고 그대로 보낸다. 응답 전체를 돌려준다. */
    protected String sendRaw(String method, String target, String... headerLines) throws IOException {
        try (var socket = new Socket(InetAddress.getLoopbackAddress(), port)) {
            socket.setSoTimeout(10_000);
            var head = method + " " + target + " HTTP/1.1\r\nHost: localhost:" + port + "\r\nConnection: close\r\n"
                    + Stream.of(headerLines).map(line -> line + "\r\n").reduce("", String::concat) + "\r\n";
            socket.getOutputStream().write(head.getBytes(StandardCharsets.ISO_8859_1));
            return new String(socket.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    protected static String bearer(String token) {
        return "Bearer " + token;
    }

    protected static String mcpToken(Map<String, Object> changes) {
        return TOKENS.mcp(UUID.randomUUID(), UUID.randomUUID(), UUID.randomUUID(), "member:read",
                claims -> claims.putAll(changes)).getTokenValue();
    }

    protected static String webToken(Map<String, Object> changes) {
        return TOKENS.web(UUID.randomUUID(), "member:read", claims -> claims.putAll(changes)).getTokenValue();
    }
}
