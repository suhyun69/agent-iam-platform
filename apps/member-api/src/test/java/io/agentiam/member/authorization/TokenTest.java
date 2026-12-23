package io.agentiam.member.authorization;

import static org.assertj.core.api.Assertions.assertThat;

import io.agentiam.member.config.FakeAuth;
import io.agentiam.member.config.MemberApiTest;
import io.agentiam.test.TestTokens;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.security.oauth2.jwt.Jwt;

class TokenTest extends MemberApiTest {

    static final String WEB = "/api/v1/me";
    static final String INTERNAL = "/internal/v1/me";

    static Stream<Arguments> wrongTokens() {
        var tokens = FakeAuth.TOKENS;
        var member = UUID.randomUUID();
        var connection = UUID.randomUUID();
        var delegation = UUID.randomUUID();
        return Stream.of(
                Arguments.of("웹 경로에 INTERNAL", WEB, tokens.internal(member, connection, delegation, BOTH, c -> { })),
                Arguments.of("내부 경로에 WEB", INTERNAL, tokens.web(member, BOTH, c -> { })),
                Arguments.of("내부 경로에 MCP", INTERNAL, tokens.mcp(member, connection, delegation, BOTH, c -> { })),
                Arguments.of("웹 경로에 SERVICE", WEB, tokens.service("svc-mcp", BOTH, c -> { })),
                Arguments.of("다른 audience", WEB, tokens.web(member, BOTH, c -> c.put("aud", List.of("urn:other")))),
                Arguments.of("다른 발급자", WEB, tokens.web(member, BOTH, c -> c.put("iss", "https://evil.example"))),
                Arguments.of("만료", WEB, tokens.web(member, BOTH, c -> {
                    c.put("iat", Instant.now().minusSeconds(100));
                    c.put("exp", Instant.now().minusSeconds(10));
                })),
                Arguments.of("다른 키의 서명", WEB, new TestTokens().web(member, BOTH, c -> { })),
                Arguments.of("토큰 없음", WEB, null),
                Arguments.of("토큰 없음", INTERNAL, null));
    }

    @ParameterizedTest(name = "{0} {1}")
    @MethodSource("wrongTokens")
    void onlyTheRightKindOfTokenIsAccepted(String name, String path, Jwt token) {
        var asked = FakeAuth.requests(FakeAuth.CHECK).size();

        for (var reply : List.of(
                send("GET", path, token, null, Map.of()),
                send("PATCH", path + "/profile", token, body("이름"), Map.of("Idempotency-Key", "k")))) {
            assertError(reply, 401, "UNAUTHENTICATED");
            assertThat(reply.http().headers().firstValue("WWW-Authenticate")).get().asString()
                    .matches("Bearer( error=\"invalid_token\")?");
        }
        assertThat(FakeAuth.requests(FakeAuth.CHECK)).hasSize(asked);
    }

    @Test
    void rightTokensAreAccepted() {
        assertThat(send("GET", WEB, web(member, READ), null, Map.of()).status()).isEqualTo(200);
        assertThat(send("GET", INTERNAL, internal(member, READ), null, Map.of()).status()).isEqualTo(200);
    }

    @Test
    void otherMethodsDoNotBypassTheScope() {
        assertThat(send("HEAD", WEB, web(member, UPDATE), null, Map.of()).status()).isEqualTo(403);
        assertThat(successes(member)).isZero();
        assertError(send("DELETE", WEB, web(member, BOTH), null, Map.of()), 400, "INVALID_REQUEST");
    }

    @Test
    void nothingElseIsOpen() {
        assertError(send("GET", "/api/v1/other", web(member, BOTH), null, Map.of()), 404, "NOT_FOUND");
        assertError(send("GET", "/actuator/metrics", null, null, Map.of()), 401, "UNAUTHENTICATED");
        assertError(send("GET", "/", null, null, Map.of()), 401, "UNAUTHENTICATED");
        // Spring Security의 방화벽이 controller 앞에서 거절한다.
        assertError(send("GET", "/api/v1//me", web(member, BOTH), null, Map.of()), 400, "INVALID_REQUEST");
        assertThat(send("GET", "/actuator/health", null, null, Map.of()).status()).isEqualTo(200);
    }
}
