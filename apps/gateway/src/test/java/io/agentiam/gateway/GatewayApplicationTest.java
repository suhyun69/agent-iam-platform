package io.agentiam.gateway;

import static org.assertj.core.api.Assertions.assertThat;

import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse.BodyHandlers;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.cloud.gateway.route.RouteLocator;
import org.springframework.cloud.gateway.route.builder.RouteLocatorBuilder;
import org.springframework.context.annotation.Bean;
import org.springframework.core.annotation.Order;
import org.springframework.security.config.web.server.ServerHttpSecurity;
import org.springframework.security.web.server.SecurityWebFilterChain;
import org.springframework.security.web.server.util.matcher.PathPatternParserServerWebExchangeMatcher;
import org.springframework.test.context.ActiveProfiles;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@ActiveProfiles("local")
class GatewayApplicationTest {

    static HttpServer upstream;

    @LocalServerPort
    int port;

    @BeforeAll
    static void startUpstream() throws Exception {
        upstream = HttpServer.create(new InetSocketAddress("localhost", 0), 0);
        upstream.createContext("/", exchange -> {
            var h = exchange.getRequestHeaders();
            var body = (h.get("X-Forwarded-Host") + " " + h.get("X-Forwarded-Proto") + " " + h.get("X-Forwarded-For")
                    + " " + h.get("X-Forwarded-Prefix") + " " + h.get("Forwarded")).getBytes();
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        upstream.start();
    }

    @AfterAll
    static void stopUpstream() {
        upstream.stop(0);
    }

    @Test
    void healthIsUp() throws Exception {
        assertThat(get("/actuator/health")).contains("UP");
    }

    @Test
    void forgedForwardedHeadersAreReplaced() throws Exception {
        var seen = get("/echo", "X-Forwarded-Host", "evil.example", "X-Forwarded-Proto", "gopher",
                "X-Forwarded-For", "203.0.113.9", "X-Forwarded-Prefix", "/evil", "Forwarded", "host=evil.example");

        assertThat(seen).contains("[localhost:" + port + "]").contains("[http]");
        assertThat(seen).doesNotContain("evil", "gopher", "203.0.113.9");
    }

    private String get(String path, String... headers) throws Exception {
        var request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + path));
        if (headers.length > 0) {
            request.headers(headers);
        }
        try (var client = HttpClient.newHttpClient()) {
            var response = client.send(request.build(), BodyHandlers.ofString());
            assertThat(response.statusCode()).isEqualTo(200);
            return response.body();
        }
    }

    @TestConfiguration
    static class EchoRoute {

        @Bean
        RouteLocator echo(RouteLocatorBuilder routes) {
            return routes.routes()
                    .route("echo", r -> r.path("/echo").uri("http://localhost:" + upstream.getAddress().getPort()))
                    .build();
        }

        @Bean
        @Order(0)
        SecurityWebFilterChain openForTest(ServerHttpSecurity http) {
            return http.securityMatcher(new PathPatternParserServerWebExchangeMatcher("/**"))
                    .authorizeExchange(a -> a.anyExchange().permitAll()).build();
        }
    }
}
