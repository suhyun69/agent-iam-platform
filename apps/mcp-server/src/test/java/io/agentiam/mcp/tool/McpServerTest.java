package io.agentiam.mcp.tool;

import static org.assertj.core.api.Assertions.assertThat;

import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.classic.spi.ThrowableProxyUtil;
import ch.qos.logback.core.AppenderBase;
import io.agentiam.mcp.client.FakeBackends;
import io.modelcontextprotocol.client.McpClient;
import io.modelcontextprotocol.client.McpSyncClient;
import io.modelcontextprotocol.client.transport.HttpClientStreamableHttpTransport;
import io.modelcontextprotocol.common.McpTransportContext;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Supplier;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.slf4j.LoggerFactory;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** 실제 HTTP와 MCP SDK의 client로 MCP 서버를 부른다. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = "agent-iam.read-timeout=2s")
@ActiveProfiles("local")
public abstract class McpServerTest {

    protected static final JsonMapper JSON = new JsonMapper();
    private static final HttpClient HTTP = HttpClient.newHttpClient();

    /** 가리기 전의 로그. 마지막 방어선인 SecretMasker에 기대지 않는지 확인한다. */
    private static final class RawLog extends AppenderBase<ILoggingEvent> {

        private final List<String> lines = new CopyOnWriteArrayList<>();

        @Override
        protected void append(ILoggingEvent event) {
            var error = event.getThrowableProxy();
            lines.add(event.getFormattedMessage() + (error == null ? "" : ThrowableProxyUtil.asString(error)));
        }
    }

    private final RawLog log = new RawLog();

    @LocalServerPort
    int port;

    @DynamicPropertySource
    static void backends(DynamicPropertyRegistry registry) {
        registry.add("AUTH_URL", FakeBackends::authUrl);
        registry.add("MEMBER_URL", FakeBackends::memberUrl);
    }

    @BeforeEach
    void start() {
        FakeBackends.reset();
        log.start();
        ((Logger) LoggerFactory.getLogger(org.slf4j.Logger.ROOT_LOGGER_NAME)).addAppender(log);
    }

    @AfterEach
    void stop() {
        ((Logger) LoggerFactory.getLogger(org.slf4j.Logger.ROOT_LOGGER_NAME)).detachAppender(log);
        FakeBackends.reset();
    }

    protected String logged() {
        return String.join("\n", log.lines);
    }

    /** 연결 하나를 연 client. 요청마다 {@code token}이 주는 토큰을 붙인다. */
    protected McpSyncClient connect(Supplier<Jwt> token) {
        var transport = HttpClientStreamableHttpTransport.builder("http://localhost:" + port).endpoint("/mcp")
                .addHttpRequestCustomizer((request, method, uri, body, context) ->
                        request.header("Authorization", "Bearer " + context.get("token")))
                .build();
        var client = McpClient.sync(transport)
                .transportContextProvider(
                        () -> McpTransportContext.create(Map.of("token", token.get().getTokenValue())))
                .build();
        client.initialize();
        return client;
    }

    protected HttpResponse<String> send(String method, String path, String body, String... headers) {
        var request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + path))
                .method(method, body == null
                        ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(body))
                .header("Content-Type", "application/json")
                .header("Accept", "application/json, text/event-stream");
        if (headers.length > 0) {
            request.headers(headers);
        }
        try {
            return HTTP.send(request.build(), HttpResponse.BodyHandlers.ofString());
        } catch (IOException e) {
            throw new IllegalStateException(e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(e);
        }
    }

    protected static String rpc(String method, Object params) {
        return JSON.writeValueAsString(Map.of("jsonrpc", "2.0", "id", 1, "method", method, "params", params));
    }

    /** JSON-RPC 응답의 {@code result}. */
    protected JsonNode result(Jwt token, String method, Object params, String... headers) {
        var all = new ArrayList<>(List.of("Authorization", "Bearer " + token.getTokenValue()));
        all.addAll(List.of(headers));
        var response = send("POST", "/mcp", rpc(method, params), all.toArray(String[]::new));
        assertThat(response.statusCode()).as(response.body()).isEqualTo(200);
        var json = JSON.readTree(response.body());
        assertThat(json.has("error")).as(response.body()).isFalse();
        return json.get("result");
    }

    protected JsonNode call(Jwt token, String tool, Map<String, ?> arguments, String... headers) {
        return result(token, "tools/call", Map.of("name", tool, "arguments", arguments), headers);
    }

    /** 계약의 오류 형식을 확인하고 글을 돌려준다. */
    protected static String assertError(JsonNode result, String code) {
        assertThat(result.path("isError").asBoolean(false)).as("%s", result).isTrue();
        assertThat(result.has("structuredContent")).isFalse();
        assertThat(result.get("content")).hasSize(1);
        var text = result.get("content").get(0).get("text").asString();
        assertThat(text).startsWith(code + ": ").doesNotContain("\n", "secret-detail", "localhost", "eyJ");
        return text;
    }

    protected static JsonNode assertSuccess(JsonNode result) {
        assertThat(result.path("isError").asBoolean(false)).as("%s", result).isFalse();
        return result.get("structuredContent");
    }
}
