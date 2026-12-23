package io.agentiam.gateway.ratelimit;

import static org.assertj.core.api.Assertions.assertThat;

import io.agentiam.gateway.route.GatewayFixture;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;

/** 한도는 3이다. 시계를 멈춰 1분이 바뀌는 순간에 테스트가 흔들리지 않게 하고, 테스트마다 1분을 넘긴다. */
class RateLimitTest extends GatewayFixture {

    private static final int LIMIT = 3;
    private static final AtomicLong TIME = new AtomicLong();

    @BeforeEach
    void nextWindow() {
        TIME.addAndGet(TimeUnit.MINUTES.toNanos(1));
    }

    @Test
    void requestsOverTheLimitGet429() throws Exception {
        for (var i = 0; i < LIMIT; i++) {
            assertThat(send("GET", "/login", "X-Forwarded-For", "203.0.113." + i).statusCode()).isEqualTo(200);
        }
        var forwarded = AUTH.requests().size();

        var response = send("GET", "/login", "X-Forwarded-For", "203.0.113.99", "Forwarded", "for=203.0.113.98");

        assertThat(response.statusCode()).isEqualTo(429);
        assertThat(response.headers().firstValue("Content-Type")).hasValue("application/problem+json");
        assertThat(response.headers().firstValue("Retry-After")).hasValue("60");
        assertThat(response.body()).contains("\"title\":\"RATE_LIMITED\"", "\"status\":429", "\"code\":\"RATE_LIMITED\"");
        assertThat(AUTH.requests()).hasSize(forwarded);
        assertThat(send("GET", "/actuator/health").statusCode()).isEqualTo(200);
    }

    @Test
    void membersAreCountedByTokenNotByAddress() throws Exception {
        var member = UUID.randomUUID().toString();
        for (var i = 0; i < LIMIT; i++) {
            assertThat(mcp(mcpToken(Map.of("sub", member)))).isEqualTo(200);
        }

        assertThat(mcp(mcpToken(Map.of("sub", member)))).isEqualTo(429);
        assertThat(mcp(mcpToken(Map.of()))).isEqualTo(200);
    }

    @Test
    void failedAuthenticationIsCountedByAddress() throws Exception {
        for (var i = 0; i < LIMIT; i++) {
            assertThat(mcp("bad-" + i)).isEqualTo(401);
        }

        assertThat(mcp("bad")).isEqualTo(429);
        assertThat(send("POST", "/mcp").statusCode()).isEqualTo(429);
        assertThat(mcp(mcpToken(Map.of()))).isEqualTo(200);
    }

    private int mcp(String token) throws Exception {
        return send("POST", "/mcp", "Authorization", bearer(token)).statusCode();
    }

    @TestConfiguration
    static class StoppedClock {

        @Bean
        @Primary
        RateLimiter stoppedLimiter() {
            return new RateLimiter(LIMIT, RateLimiter.MAX_KEYS, TIME::get);
        }
    }
}
