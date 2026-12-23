package io.agentiam.mcp.security;

import static org.assertj.core.api.Assertions.assertThat;

import io.agentiam.mcp.client.FakeBackends;
import io.agentiam.mcp.client.FakeBackends.Grant;
import io.agentiam.mcp.tool.McpServerTest;
import io.agentiam.test.Race;
import io.agentiam.test.StubServer.Response;
import io.agentiam.tla.TlaInvariant;
import io.modelcontextprotocol.spec.McpSchema.CallToolRequest;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Callable;
import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.jwt.Jwt;

/** 도구는 언제나 그 HTTP 요청의 토큰이 가리키는 위임으로만 실행된다(R02). */
class IdentityTest extends McpServerTest {

    private static final String READ = "member:read";
    private static final String UPDATE = "member:profile:update";

    /** SDK client 하나, 곧 한 연결에서 두 회원의 요청을 섞는다. */
    @Test
    @TlaInvariant("R02.IdentityMatchesGrant")
    void twoMembersOnOneConnectionNeverMix() {
        var grants = List.of(Grant.of(READ, UPDATE), Grant.of(READ, UPDATE));
        var tokens = grants.stream().map(Grant::token).toList();
        var current = new ThreadLocal<Jwt>();
        current.set(tokens.getFirst());
        try (var client = connect(current::get)) {
            var calls = new ArrayList<Callable<Object>>();
            for (var i = 0; i < 200; i++) {
                var grant = grants.get(i % 2);
                var token = tokens.get(i % 2);
                var request = switch (i / 2 % 4) {
                    case 0 -> CallToolRequest.builder("whoami").build();
                    case 1 -> CallToolRequest.builder("get_my_profile").build();
                    case 2 -> CallToolRequest.builder("list_my_delegated_permissions").build();
                    default -> CallToolRequest.builder("update_my_display_name").arguments(
                            Map.of("display_name", FakeBackends.nameOf(grant.member()),
                                    "idempotency_key", "k" + i)).build();
                };
                calls.add(() -> {
                    current.set(token);
                    return client.callTool(request).structuredContent();
                });
            }
            var outcomes = Race.run(calls);
            for (var i = 0; i < outcomes.size(); i++) {
                var grant = grants.get(i % 2);
                assertThat(outcomes.get(i).error()).isNull();
                var result = JSON.valueToTree(outcomes.get(i).value());
                switch (i / 2 % 4) {
                    case 0 -> {
                        assertThat(result.get("member_id").asString()).isEqualTo(grant.member().toString());
                        assertThat(result.get("connection_id").asString()).isEqualTo(grant.connection().toString());
                        assertThat(result.get("delegation_id").asString()).isEqualTo(grant.delegation().toString());
                    }
                    case 2 -> assertThat(result.get("delegation_id").asString())
                            .isEqualTo(grant.delegation().toString());
                    default -> {
                        assertThat(result.get("member_id").asString()).isEqualTo(grant.member().toString());
                        assertThat(result.get("display_name").asString())
                                .isEqualTo(FakeBackends.nameOf(grant.member()));
                    }
                }
            }
        }
        assertThat(FakeBackends.memberRequests(grants.getFirst())).hasSize(50);
        assertThat(FakeBackends.memberRequests(grants.getLast())).hasSize(50);
    }

    @Test
    @TlaInvariant("R02.IdentityMatchesGrant")
    void anotherMembersSessionIdIsIgnored() {
        var a = Grant.of(READ);
        var b = Grant.of(READ);
        var session = UUID.randomUUID().toString();
        var opened = send("POST", "/mcp", rpc("initialize", Map.of("protocolVersion", "2025-11-25",
                "capabilities", Map.of(), "clientInfo", Map.of("name", "a", "version", "1"))),
                "Authorization", "Bearer " + a.token().getTokenValue(), "Mcp-Session-Id", session);
        assertThat(opened.statusCode()).isEqualTo(200);
        assertThat(opened.headers().firstValue("Mcp-Session-Id")).isEmpty();

        assertSuccess(call(a.token(), "get_my_profile", Map.of(), "Mcp-Session-Id", session));
        var who = assertSuccess(call(b.token(), "whoami", Map.of(), "Mcp-Session-Id", session));
        assertThat(who.get("member_id").asString()).isEqualTo(b.member().toString());
        var profile = assertSuccess(call(b.token(), "get_my_profile", Map.of(), "Mcp-Session-Id", session));
        assertThat(profile.get("member_id").asString()).isEqualTo(b.member().toString());

        // session ID는 토큰을 대신하지 못한다.
        assertThat(send("POST", "/mcp", rpc("tools/list", Map.of()), "Mcp-Session-Id", session).statusCode())
                .isEqualTo(401);
    }

    @Test
    void identityHeadersAreIgnored() {
        var a = Grant.of(READ);
        var b = Grant.of(READ);
        var who = assertSuccess(call(b.token(), "whoami", Map.of(), "X-Member-Id", a.member().toString(),
                "X-Delegation-Id", a.delegation().toString()));
        assertThat(who.get("member_id").asString()).isEqualTo(b.member().toString());
    }

    /** 토큰의 네 값을 모두 Auth에 보내야 DB 기록과 다른 토큰이 거절된다. */
    @Test
    @TlaInvariant("R02.IdentityMatchesGrant")
    void tokenThatDiffersFromTheGrantIsDenied() {
        var grant = Grant.of(READ);
        var other = Grant.of(READ);
        var tokens = List.of(
                FakeBackends.TOKENS.mcp(other.member(), grant.connection(), grant.delegation(), READ, c -> { }),
                FakeBackends.TOKENS.mcp(grant.member(), other.connection(), grant.delegation(), READ, c -> { }),
                FakeBackends.TOKENS.mcp(grant.member(), grant.connection(), other.delegation(), READ, c -> { }),
                FakeBackends.TOKENS.mcp(grant.member(), grant.connection(), grant.delegation(), READ,
                        claims -> claims.put("client_id", "other")));
        for (var token : tokens) {
            for (var tool : List.of("whoami", "list_my_delegated_permissions", "get_my_profile")) {
                assertError(call(token, tool, Map.of()), "ACCESS_DENIED");
            }
        }
        assertThat(FakeBackends.memberRequests(grant)).isEmpty();
        assertThat(FakeBackends.memberRequests(other)).isEmpty();
    }

    /** 뒷단이 다른 회원의 값을 잘못 주어도 내보내지 않는다. */
    @Test
    @TlaInvariant("R02.IdentityMatchesGrant")
    void answersAboutSomeoneElseAreNotReturned() {
        var grant = Grant.of(READ);
        var other = Grant.of(READ);
        FakeBackends.failWith(FakeBackends.LOOKUP,
                Response.json(200, FakeBackends.view(other)));
        FakeBackends.failWith(FakeBackends.PROFILE,
                Response.json(200, FakeBackends.profile(other.member(), "남", 1)));
        for (var tool : List.of("whoami", "list_my_delegated_permissions", "get_my_profile")) {
            assertError(call(grant.token(), tool, Map.of()), "INTERNAL_ERROR");
        }
    }
}
