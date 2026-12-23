package io.agentiam.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.agentiam.test.TestTokens;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.function.Consumer;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.security.oauth2.jwt.Jwt;

class TokenKindTest {

    static final TestTokens TOKENS = new TestTokens();
    static final UUID MEMBER = UUID.randomUUID();
    static final UUID CONNECTION = UUID.randomUUID();
    static final UUID DELEGATION = UUID.randomUUID();

    @ParameterizedTest
    @EnumSource
    void eachKindAcceptsOnlyItself(TokenKind kind) {
        for (var other : TokenKind.values()) {
            // audience가 같다고 해도 종류가 다르면 거절해야 한다.
            var token = token(other, claims -> claims.put("aud", List.of(audience(kind))));
            assertThat(valid(kind, token, Instant.now())).as("%s가 %s를 받는가", kind, other).isEqualTo(kind == other);
        }
    }

    @ParameterizedTest
    @EnumSource
    void otherAudienceIsRejected(TokenKind kind) {
        assertThat(valid(kind, token(kind, c -> c.put("aud", List.of("urn:other"))), Instant.now())).isFalse();
        assertThat(valid(kind, token(kind, c -> c.put("aud", List.of(audience(kind), "urn:other"))),
                Instant.now())).isFalse();
        assertThat(valid(kind, token(kind, c -> c.put("iss", "https://evil.example")), Instant.now())).isFalse();
    }

    @ParameterizedTest
    @EnumSource
    void expiryAllowsFiveSecondsOfSkew(TokenKind kind) {
        var token = token(kind, c -> { });
        assertThat(valid(kind, token, token.getExpiresAt().plusSeconds(4))).isTrue();
        assertThat(valid(kind, token, token.getExpiresAt().plusSeconds(6))).isFalse();
        assertThat(valid(kind, token(kind, c -> c.remove("exp")), Instant.now())).isFalse();
    }

    static Stream<Consumer<Map<String, Object>>> brokenInternalTokens() {
        return Stream.of(
                c -> c.put("sub", "not-a-uuid"),
                c -> c.remove("jti"),
                c -> c.remove(TokenClaims.CLIENT_ID),
                c -> c.remove(TokenClaims.ORIGIN_CLIENT_ID),
                c -> c.remove(TokenClaims.CONNECTION_ID),
                c -> c.put(TokenClaims.DELEGATION_ID, "x"),
                c -> c.remove(TokenClaims.ACT),
                c -> c.put(TokenClaims.ACT, Map.of("sub", "someone-else")),
                c -> c.put(TokenClaims.ACT, Map.of("sub", ServiceClients.MCP, "act", Map.of("sub", "agent"))),
                c -> c.put(TokenClaims.AGENT_ID, UUID.randomUUID().toString()));
    }

    @ParameterizedTest
    @MethodSource("brokenInternalTokens")
    void missingOrForgedClaimsAreRejected(Consumer<Map<String, Object>> change) {
        assertThat(valid(TokenKind.INTERNAL, token(TokenKind.INTERNAL, change), Instant.now())).isFalse();
    }

    @Test
    void actorComesFromTheOriginalClient() {
        var actor = TokenKind.INTERNAL.actor(token(TokenKind.INTERNAL, c -> { }));

        assertThat(actor.memberId()).isEqualTo(MEMBER);
        assertThat(actor.clientId()).isEqualTo(TestTokens.CLIENT);
        assertThat(actor.connectionId()).isEqualTo(CONNECTION);
        assertThat(actor.delegationId()).isEqualTo(DELEGATION);
        assertThat(actor.principalKey()).isEqualTo(CONNECTION.toString());
        assertThat(actor.verifiedAgentId()).isEmpty();
        assertThat(TokenKind.WEB.actor(token(TokenKind.WEB, c -> { })).principalKey()).isEqualTo(TestTokens.WEB_CLIENT);
    }

    @Test
    void actorIsNotMadeFromTheWrongToken() {
        assertThatThrownBy(() -> TokenKind.WEB.actor(token(TokenKind.MCP, c -> { })))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> TokenKind.SERVICE.actor(token(TokenKind.SERVICE, c -> { })))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void scopesAreSplitBySpace() {
        assertThat(TokenClaims.scopes(token(TokenKind.MCP, c -> { }))).containsExactlyInAnyOrderElementsOf(Scopes.ALL);
        assertThat(TokenClaims.scopes(token(TokenKind.MCP, c -> c.remove("scope")))).isEmpty();
    }

    private static boolean valid(TokenKind kind, Jwt token, Instant now) {
        return !kind.validator(TestTokens.ISSUER, audience(kind), Clock.fixed(now, ZoneOffset.UTC))
                .validate(token).hasErrors();
    }

    private static String audience(TokenKind kind) {
        return new EnumMap<TokenKind, String>(Map.of(
                TokenKind.MCP, TestTokens.MCP_RESOURCE,
                TokenKind.INTERNAL, Audiences.MEMBER_API,
                TokenKind.WEB, Audiences.MEMBER_API,
                TokenKind.SERVICE, Audiences.AUTH_SERVER)).get(kind);
    }

    private static Jwt token(TokenKind kind, Consumer<Map<String, Object>> change) {
        var scope = String.join(" ", Scopes.ALL);
        return switch (kind) {
            case MCP -> TOKENS.mcp(MEMBER, CONNECTION, DELEGATION, scope, change);
            case INTERNAL -> TOKENS.internal(MEMBER, CONNECTION, DELEGATION, scope, change);
            case WEB -> TOKENS.web(MEMBER, scope, change);
            case SERVICE -> TOKENS.service(ServiceClients.MEMBER, Scopes.POLICY_CHECK, change);
        };
    }
}
