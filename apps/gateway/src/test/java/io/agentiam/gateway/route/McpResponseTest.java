package io.agentiam.gateway.route;

import static org.assertj.core.api.Assertions.assertThat;

import com.sun.net.httpserver.HttpServer;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.UncheckedIOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse.BodyHandlers;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/** StubServer로 만들 수 없는 응답(나눠 보내기, 응답 헤더)을 주는 뒷단을 따로 쓴다. */
class McpResponseTest extends GatewayFixture {

    private static final String CHALLENGE = "Bearer error=\"invalid_token\", error_description=\"from upstream\", "
            + "resource_metadata=\"http://localhost:8080/.well-known/oauth-protected-resource/mcp\"";
    private static final CountDownLatch FIRST_EVENT_SEEN = new CountDownLatch(1);
    private static final HttpServer STREAM = start();

    @DynamicPropertySource
    static void stream(DynamicPropertyRegistry registry) {
        registry.add("test.mcp-url", () -> "http://localhost:" + STREAM.getAddress().getPort());
    }

    @AfterAll
    static void stop() {
        STREAM.stop(0);
    }

    /** 뒷단은 client가 첫 event를 읽은 뒤에야 다음 event를 보낸다. gateway가 모았다가 보내면 끝나지 않는다. */
    @Test
    @Timeout(20)
    void eventsArriveBeforeTheStreamEnds() throws Exception {
        try (var client = HttpClient.newHttpClient()) {
            var response = client.send(HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/mcp"))
                    .header("Authorization", bearer(mcpToken(Map.of()))).build(), BodyHandlers.ofInputStream());
            assertThat(response.headers().firstValue("Content-Type")).hasValue("text/event-stream");
            try (var lines = new BufferedReader(new InputStreamReader(response.body()))) {
                assertThat(lines.readLine()).isEqualTo("data: first");
                FIRST_EVENT_SEEN.countDown();
                assertThat(lines.lines()).contains("data: second");
            }
        }
    }

    @Test
    void upstreamChallengeIsForwardedUnchanged() throws Exception {
        var response = send("POST", "/mcp", "Authorization", bearer(mcpToken(Map.of())));

        assertThat(response.statusCode()).isEqualTo(401);
        assertThat(response.headers().allValues("WWW-Authenticate")).containsExactly(CHALLENGE);
        assertThat(response.body()).isEqualTo("from mcp");
    }

    private static HttpServer start() {
        try {
            var server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
            server.createContext("/mcp", exchange -> {
                try (exchange) {
                    if (exchange.getRequestMethod().equals("POST")) {
                        exchange.getResponseHeaders().add("WWW-Authenticate", CHALLENGE);
                        exchange.sendResponseHeaders(401, 0);
                        exchange.getResponseBody().write("from mcp".getBytes());
                        return;
                    }
                    exchange.getResponseHeaders().add("Content-Type", "text/event-stream");
                    exchange.sendResponseHeaders(200, 0);
                    exchange.getResponseBody().write("data: first\n\n".getBytes());
                    exchange.getResponseBody().flush();
                    if (FIRST_EVENT_SEEN.await(10, TimeUnit.SECONDS)) {
                        exchange.getResponseBody().write("data: second\n\n".getBytes());
                    }
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            });
            server.start();
            return server;
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}
