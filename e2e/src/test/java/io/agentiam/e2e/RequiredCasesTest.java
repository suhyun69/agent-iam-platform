package io.agentiam.e2e;

import static io.agentiam.e2e.Stack.IAM;
import static io.agentiam.e2e.Stack.MEMBER;
import static io.agentiam.e2e.Stack.MEMBER_DB;
import static io.agentiam.e2e.TestMember.READ;
import static io.agentiam.e2e.TestMember.UPDATE;
import static io.agentiam.e2e.TestMember.token;
import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;

import io.agentiam.security.Audiences;
import io.agentiam.test.DbFaults;
import io.agentiam.test.Race;
import io.modelcontextprotocol.client.McpClient;
import io.modelcontextprotocol.client.transport.HttpClientStreamableHttpTransport;
import io.modelcontextprotocol.spec.McpSchema.CallToolRequest;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/** 설계서 §13의 통합 테스트 20개. 이름은 표의 케이스다. 앱 넷을 모두 거친다. */
class RequiredCasesTest {

    private static final Browser ANYONE = new Browser();

    static TestMember alice;
    static TestMember bob;

    @BeforeAll
    static void signUp() {
        alice = new TestMember();
        bob = new TestMember();
    }

    @Test
    @DisplayName("비인증 MCP 호출")
    void unauthenticated() {
        var reply = Connection.raw(null, "whoami", Map.of());

        assertThat(reply.status()).isEqualTo(401);
        var metadata = Browser.GATEWAY + "/.well-known/oauth-protected-resource/mcp";
        assertThat(reply.challenge()).contains("resource_metadata=\"" + metadata + "\"");
        var document = ANYONE.get(metadata).json();
        assertThat(document.get("resource").asString()).isEqualTo(TestMember.MCP);
        assertThat(document.get("authorization_servers").get(0).asString()).isEqualTo(Browser.GATEWAY);
    }

    @Test
    @DisplayName("PKCE verifier 불일치 / code replay")
    void pkceAndReplay() {
        var verifier = TestMember.verifier();
        var wrong = token(TestMember.exchange(alice.code(TestMember.request(verifier, READ)), TestMember.verifier()));
        assertThat(wrong.status()).isEqualTo(400);
        assertThat(wrong.json().get("error").asString()).isEqualTo("invalid_grant");

        var form = TestMember.exchange(alice.code(TestMember.request(verifier, READ)), verifier);
        var first = alice.connection(token(form));
        var replay = token(form);
        assertThat(replay.status()).isEqualTo(400);
        assertThat(replay.json().get("error").asString()).isEqualTo("invalid_grant");
        // 재사용은 탈취로 보고 이미 준 토큰의 위임도 끝낸다(Q5).
        first.call("whoami").assertError("ACCESS_DENIED");
    }

    @Test
    @DisplayName("잘못된 redirect/resource/client")
    void wrongRequest() {
        for (var change : Map.of("redirect_uri", "http://localhost:9999/callback", "client_id", "unknown",
                "resource", "https://evil.example/mcp").entrySet()) {
            var request = TestMember.request(TestMember.verifier(), READ);
            request.put(change.getKey(), change.getValue());
            var reply = alice.authorize(request);
            if (change.getKey().equals("resource")) {
                assertThat(reply.query("error")).isEqualTo("invalid_target");
            } else {
                // 확인하지 못한 주소로는 오류도 보내지 않는다.
                assertThat(reply.status()).as(change.getKey()).isEqualTo(400);
                assertThat(reply.location()).isNull();
            }
        }
    }

    @Test
    @DisplayName("MCP token을 Member API에 직접 사용")
    void mcpTokenAtMemberApi() {
        var token = alice.connect(READ).access();

        assertThat(ANYONE.get("/api/v1/me", "Authorization", "Bearer " + token).status()).isEqualTo(401);
        // gateway만 막는 것이 아니라 Member API도 스스로 거절한다.
        assertThat(Stack.inside("http://member-api:8082/api/v1/me", token)).isEqualTo(401);
        assertThat(Stack.inside("http://member-api:8082/internal/v1/me", token)).isEqualTo(401);
    }

    @Test
    @DisplayName("web token을 MCP에 사용")
    void webTokenAtMcp() {
        var token = alice.webToken();

        assertThat(ANYONE.get("/api/v1/me", "Authorization", "Bearer " + token).json().get("memberId").asString())
                .isEqualTo(alice.id().toString());
        assertThat(Connection.raw(token, "whoami", Map.of()).status()).isEqualTo(401);
        assertThat(Stack.inside("http://mcp-server:8083/mcp", token)).isEqualTo(401);
    }

    @Test
    @DisplayName("권한 없는 client가 token exchange")
    void exchangeByOthers() {
        var form = exchange(alice.connect(READ), READ);

        var member = token(form, "Authorization", basic("svc-member", "local-only-svc-member"));
        assertThat(member.status()).isEqualTo(400);
        assertThat(member.json().get("error").asString()).isEqualTo("unauthorized_client");
        assertThat(token(form, "Authorization", basic("svc-mcp", "wrong")).status()).isEqualTo(401);
        form.put("client_id", "claude-code");
        assertThat(token(form).status()).isBetween(400, 401);
    }

    @Test
    @DisplayName("exchange scope 확대 또는 다른 audience")
    void exchangeBeyondGrant() {
        var connection = alice.connect(READ);
        var service = basic("svc-mcp", "local-only-svc-mcp");

        assertThat(token(exchange(connection, READ), "Authorization", service).status()).isEqualTo(200);
        var wider = token(exchange(connection, READ + " " + UPDATE), "Authorization", service);
        assertThat(wider.json().get("error").asString()).isEqualTo("invalid_scope");
        var elsewhere = exchange(connection, READ);
        elsewhere.put("resource", Audiences.AUTH_SERVER);
        assertThat(token(elsewhere, "Authorization", service).json().get("error").asString())
                .isEqualTo("invalid_target");
    }

    @Test
    @DisplayName("승인된 read: 실제 MCP client로 부른다")
    void approvedRead() {
        var token = alice.connect(READ).access();
        var transport = HttpClientStreamableHttpTransport.builder(Browser.GATEWAY).endpoint("/mcp")
                .addHttpRequestCustomizer((request, method, uri, body, context) ->
                        request.header("Authorization", "Bearer " + token))
                .build();
        var before = alice.reads();

        try (var client = McpClient.sync(transport).build()) {
            client.initialize();
            assertThat(client.listTools().tools()).extracting("name").containsExactlyInAnyOrder(
                    "whoami", "get_my_profile", "list_my_delegated_permissions", "update_my_display_name");
            var result = client.callTool(CallToolRequest.builder("get_my_profile").arguments(Map.of()).build());
            assertThat(result.isError()).isNotEqualTo(true);
            assertThat(result.structuredContent()).extracting("member_id")
                    .isEqualTo(alice.id().toString());
        }
        assertThat(alice.reads()).isEqualTo(before + 1);
    }

    @Test
    @DisplayName("read-only delegation에서 update")
    void updateWithReadOnly() {
        var connection = alice.connect(READ);
        var before = alice.updates();

        connection.update("바뀌면 안 됨", UUID.randomUUID().toString()).assertError("INSUFFICIENT_SCOPE");

        assertThat(alice.updates()).isEqualTo(before);
    }

    @Test
    @DisplayName("다른 회원 대상 요청")
    void anotherMember() {
        var connection = alice.connect(READ, UPDATE);
        var victim = bob.id().toString();

        connection.call("get_my_profile", Map.of("member_id", victim)).assertError("INVALID_REQUEST");
        assertThat(connection.call("get_my_profile", Map.of(), "X-Member-Id", victim).text("member_id"))
                .isEqualTo(alice.id().toString());
        var delegation = bob.connect(READ).call("whoami").text("delegation_id");
        var csrf = alice.browser.get("/login").hidden("_csrf");
        assertThat(alice.browser.post("/api/v1/me/delegations/" + delegation + "/revoke", Map.of(),
                "X-CSRF-TOKEN", csrf).status()).isEqualTo(404);
        assertThat(status(delegation)).isEqualTo("ACTIVE");
    }

    @Test
    @DisplayName("agent_id/subject/connection_id 위조")
    void forgedIdentity() {
        var connection = alice.connect(READ);
        for (var name : List.of("agent_id", "subject", "connection_id", "delegation_id")) {
            connection.call("whoami", Map.of(name, UUID.randomUUID().toString())).assertError("INVALID_REQUEST");
        }

        // 토큰의 subject를 바꾸면 서명이 맞지 않는다.
        var parts = connection.access().split("\\.");
        var claims = new String(Base64.getUrlDecoder().decode(parts[1]), StandardCharsets.UTF_8)
                .replace(alice.id().toString(), bob.id().toString());
        var forged = parts[0] + "." + Base64.getUrlEncoder().withoutPadding()
                .encodeToString(claims.getBytes(StandardCharsets.UTF_8)) + "." + parts[2];
        assertThat(Connection.raw(forged, "whoami", Map.of()).status()).isEqualTo(401);
        assertThat(Stack.inside("http://mcp-server:8083/mcp", forged)).isEqualTo(401);
    }

    @Test
    @DisplayName("unknown agent from host")
    void unknownAgent() {
        var identity = alice.connect(READ).call("whoami");

        assertThat(identity.content().get("agent_verified").asBoolean()).isFalse();
        assertThat(identity.content().has("agent_id")).isFalse();
        assertThat(identity.text("client_id")).isEqualTo("claude-code");
        assertThat(UUID.fromString(identity.text("connection_id"))).isNotNull();
    }

    @Test
    @DisplayName("계정 정지 또는 위임 만료·철회")
    void endedGrants() {
        var member = new TestMember();
        var revoked = member.connect(READ, UPDATE);
        var expired = member.connect(READ, UPDATE);
        var disabled = member.connect(READ, UPDATE);
        assertThat(disabled.call("get_my_profile").succeeded()).isTrue();

        member.revoke(revoked.call("whoami").text("delegation_id"));
        assertDenied(revoked);
        // 주기 작업이 표시하기 전에도 만료 시각이 지나면 거절한다(R10).
        IAM.update("""
                UPDATE delegations SET created_at = now() - interval '2 days', expires_at = now() - interval '1 second'
                WHERE delegation_id = ?::uuid""", expired.call("whoami").text("delegation_id"));
        assertDenied(expired);

        var web = member.webToken();
        Stack.account("disable", member.email);
        assertDenied(disabled);
        assertThat(ANYONE.get("/api/v1/me", "Authorization", "Bearer " + web).status()).isEqualTo(403);
        Stack.account("enable", member.email);
        assertDenied(disabled);
        // 정지 전의 로그인 session은 살아나지 않는다(R13).
        assertThat(member.browser.get("/api/v1/me/delegations").status()).isEqualTo(401);
        member.login();
        assertThat(member.connect(READ).call("get_my_profile").succeeded()).isTrue();
    }

    @Test
    @DisplayName("철회된 grant refresh")
    void refreshAfterRevocation() {
        var first = alice.connect(READ);
        var second = alice.connection(TestMember.refresh(first.refresh()));
        assertThat(second.refresh()).isNotEqualTo(first.refresh());

        alice.revoke(second.call("whoami").text("delegation_id"));

        assertThat(TestMember.refresh(second.refresh()).json().get("error").asString()).isEqualTo("invalid_grant");
    }

    @Test
    @DisplayName("동일 key 2회 / 동시 재시도")
    void sameKey() {
        var connection = alice.connect(READ, UPDATE);
        var before = alice.updates();
        var key = UUID.randomUUID().toString();

        var results = Race.run(8, () -> connection.update("같은 요청", key));
        var again = connection.update("같은 요청", key);

        assertThat(again.succeeded()).as(again.error()).isTrue();
        assertThat(results).allSatisfy(each -> assertThat(each.value().content()).isEqualTo(again.content()));
        assertThat(alice.updates()).isEqualTo(before + 1);
    }

    @Test
    @DisplayName("동일 key 다른 payload")
    void sameKeyOtherPayload() {
        var connection = alice.connect(READ, UPDATE);
        var key = UUID.randomUUID().toString();
        assertThat(connection.update("처음", key).succeeded()).isTrue();

        connection.update("나중", key).assertError("IDEMPOTENCY_KEY_REUSED");

        assertThat(connection.call("get_my_profile").text("display_name")).isEqualTo("처음");
    }

    @Test
    @DisplayName("DB 변경 트랜잭션 rollback")
    void rollback() {
        var connection = alice.connect(READ, UPDATE);
        var key = UUID.randomUUID().toString();
        assertThat(connection.update("그대로", UUID.randomUUID().toString()).succeeded()).isTrue();
        var before = alice.updates();

        try (var ignored = DbFaults.failInserts(MEMBER_DB, "member_audit_events")) {
            connection.update("되돌려짐", key).assertError("INTERNAL_ERROR");
        }

        assertThat(connection.call("get_my_profile").text("display_name")).isEqualTo("그대로");
        assertThat(alice.updates()).isEqualTo(before);
        assertThat(Stack.count(MEMBER, "idempotency_requests WHERE idempotency_key = ?", key)).isZero();
        assertThat(connection.update("다시 시도", key).succeeded()).isTrue();
    }

    @Test
    @DisplayName("Auth policy timeout")
    void policyTimeout() {
        var connection = alice.connect(READ, UPDATE);
        var web = alice.webToken();
        assertThat(connection.call("get_my_profile").succeeded()).isTrue();
        assertThat(ANYONE.get("/api/v1/me", "Authorization", "Bearer " + web).status()).isEqualTo(200);
        var reads = alice.reads();
        var updates = alice.updates();

        Stack.pause("auth-server");
        try {
            // Member API가 결정을 기다리다 거절한다.
            var direct = ANYONE.get("/api/v1/me", "Authorization", "Bearer " + web);
            assertThat(direct.status()).isEqualTo(503);
            assertThat(direct.json().get("code").asString()).isEqualTo("POLICY_UNAVAILABLE");
            connection.call("get_my_profile").assertError("POLICY_UNAVAILABLE");
            connection.update("바뀌면 안 됨", UUID.randomUUID().toString()).assertError("POLICY_UNAVAILABLE");
        } finally {
            Stack.unpause("auth-server");
        }

        assertThat(alice.reads()).isEqualTo(reads);
        assertThat(alice.updates()).isEqualTo(updates);
        await().atMost(Duration.ofSeconds(20)).until(() -> connection.call("get_my_profile").succeeded());
    }

    @Test
    @DisplayName("서로 다른 사용자 MCP session 호출")
    void sessionsDoNotMix() {
        var ids = List.of(alice.id().toString(), bob.id().toString());
        var connections = List.of(alice.connect(READ), bob.connect(READ));
        // 두 회원이 같은 session ID를 내세워도 신원은 토큰에서만 온다.
        var session = UUID.randomUUID().toString();
        var calls = new ArrayList<Callable<String>>();
        for (var i = 0; i < 40; i++) {
            var connection = connections.get(i % 2);
            var tool = i % 4 < 2 ? "whoami" : "get_my_profile";
            calls.add(() -> connection.call(tool, Map.of(), "Mcp-Session-Id", session).text("member_id"));
        }

        var answers = Race.run(calls);

        for (var i = 0; i < answers.size(); i++) {
            assertThat(answers.get(i).error()).isNull();
            assertThat(answers.get(i).value()).isEqualTo(ids.get(i % 2));
        }
    }

    /** 인가를 받은 변경이 행 잠금에서 기다리는 동안 철회한다. 5초 안이면 끝나고, 넘으면 되돌린다(R18). */
    @Test
    @DisplayName("정책 검사 후 철회 race")
    void revocationRace() throws Exception {
        for (var late : List.of(false, true)) {
            var connection = alice.connect(READ, UPDATE);
            var delegation = connection.call("whoami").text("delegation_id");
            assertThat(connection.update("처음", UUID.randomUUID().toString()).succeeded()).isTrue();
            var before = alice.updates();

            CompletableFuture<Connection.Result> inFlight;
            try (var ignored = DbFaults.lockRows(MEMBER_DB,
                    "SELECT 1 FROM member_profiles WHERE member_id = ? FOR UPDATE", alice.id())) {
                inFlight = CompletableFuture.supplyAsync(
                        () -> connection.update("진행 중", UUID.randomUUID().toString()));
                await().atMost(Duration.ofSeconds(4)).pollInterval(Duration.ofMillis(20)).until(() -> Stack.count(
                        MEMBER, "pg_stat_activity WHERE usename = 'member' AND wait_event_type = 'Lock'") > 0);
                alice.revoke(delegation);
                if (late) {
                    Thread.sleep(6000);
                }
            }

            var result = inFlight.get(20, TimeUnit.SECONDS);
            assertThat(result.succeeded()).as(result.error()).isEqualTo(!late);
            assertThat(alice.updates()).isEqualTo(before + (late ? 0 : 1));
            assertDenied(connection);
        }
    }

    private static void assertDenied(Connection connection) {
        connection.call("whoami").assertError("ACCESS_DENIED");
        connection.call("get_my_profile").assertError("ACCESS_DENIED");
        connection.update("바뀌면 안 됨", UUID.randomUUID().toString()).assertError("ACCESS_DENIED");
    }

    private static String status(String delegation) {
        return IAM.queryForObject("SELECT status FROM delegations WHERE delegation_id = ?::uuid", String.class,
                delegation);
    }

    private static Map<String, Object> exchange(Connection connection, String scope) {
        var form = new LinkedHashMap<String, Object>();
        form.put("grant_type", "urn:ietf:params:oauth:grant-type:token-exchange");
        form.put("subject_token", connection.access());
        form.put("subject_token_type", "urn:ietf:params:oauth:token-type:access_token");
        form.put("resource", Audiences.MEMBER_API);
        form.put("scope", scope);
        return form;
    }

    private static String basic(String user, String password) {
        return "Basic " + Base64.getEncoder().encodeToString((user + ":" + password).getBytes(StandardCharsets.UTF_8));
    }
}
