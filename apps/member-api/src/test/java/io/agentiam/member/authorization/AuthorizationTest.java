package io.agentiam.member.authorization;

import static org.assertj.core.api.Assertions.assertThat;

import io.agentiam.member.config.FakeAuth;
import io.agentiam.member.config.MemberApiTest;
import io.agentiam.test.StubServer.Response;
import io.agentiam.tla.TlaInvariant;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Base64;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

class AuthorizationTest extends MemberApiTest {

    static Stream<Arguments> notAnAllow() {
        var allow = FakeAuth.allow();
        return Stream.of(
                Arguments.of("시간 초과", allow.after(Duration.ofSeconds(3)), 503),
                Arguments.of("끊긴 연결", Response.drop(), 503),
                Arguments.of("서버 오류", Response.json(500, "{}"), 503),
                Arguments.of("오류 상태에 담긴 ALLOW", Response.json(503, allow.body()), 503),
                Arguments.of("200이 아닌 ALLOW", Response.json(202, allow.body()), 503),
                Arguments.of("권한 없음", Response.json(403, "{}"), 503),
                Arguments.of("빈 응답", Response.json(200, ""), 503),
                Arguments.of("빈 객체", Response.json(200, "{}"), 503),
                Arguments.of("JSON이 아닌 응답", Response.json(200, "ALLOW"), 503),
                Arguments.of("모르는 결정", FakeAuth.decision("MAYBE", "ALLOWED"), 503),
                Arguments.of("이유가 어긋난 ALLOW", FakeAuth.decision("ALLOW", "DELEGATION_REVOKED"), 503),
                Arguments.of("결정 ID가 없는 ALLOW",
                        Response.json(200, "{\"decision\": \"ALLOW\", \"reason\": \"ALLOWED\"}"), 503),
                Arguments.of("DENY", FakeAuth.deny("DELEGATION_EXPIRED"), 403));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("notAnAllow")
    @TlaInvariant("R07.ExecutedHasOwnAllow")
    void nothingRunsWithoutAnAllow(String name, Response response, int status) {
        // 앞 요청이 받은 ALLOW가 있어도 다시 쓰지 않는다.
        assertThat(rename(internal(member, BOTH), "before", "그대로").status()).isEqualTo(200);
        FakeAuth.decide(request -> response);

        var code = status == 403 ? "ACCESS_DENIED" : "POLICY_UNAVAILABLE";
        assertError(read(internal(member, BOTH)), status, code);
        assertError(rename(internal(member, BOTH), "after", "바뀜"), status, code);

        assertThat(savedName(member)).isEqualTo("그대로");
        assertThat(successes(member)).isEqualTo(1);
        assertThat(audits(member, "PROFILE_READ", "DENIED")).hasSize(1);
        assertThat(audits(member, "PROFILE_UPDATE", "DENIED")).hasSize(1);
    }

    @Test
    @TlaInvariant("R07.ExecutedHasOwnAllow")
    void everyExecutionHasItsOwnDecision() {
        for (var i = 0; i < 3; i++) {
            read(web(member, READ));
        }

        assertThat(FakeAuth.checks(member)).hasSize(3);
        assertThat(audits(member, "PROFILE_READ", "SUCCESS")).extracting(audit -> audit.get("decision_id"))
                .doesNotContainNull().doesNotHaveDuplicates().hasSize(3);
    }

    @Test
    void policyRequestComesFromTheToken() {
        read(internal(member, READ));
        rename(web(member, UPDATE), "k", "이름");

        var checks = FakeAuth.checks(member);
        assertThat(checks).hasSize(2);
        assertThat(checks.getFirst().body()).contains(connection.toString(), delegation.toString(),
                "\"clientId\":\"claude-code\"", "PROFILE_READ");
        assertThat(checks.getLast().body()).contains("\"clientId\":\"web\"", "PROFILE_UPDATE")
                .doesNotContain("connectionId", "delegationId");
        // 회원의 토큰이 아니라 자기 서비스 토큰을 보낸다.
        assertThat(checks).allSatisfy(check -> assertThat(claims(check.header("Authorization")))
                .contains("\"sub\":\"svc-member\"", "policy:check").doesNotContain(member.toString()));
    }

    @Test
    @TlaInvariant("R05.NoPrivilegeEscalation")
    void bothTheTokenAndTheDelegationMustHaveTheScope() {
        for (var tokenScopes : List.of("", READ, UPDATE, BOTH)) {
            for (var delegated : List.of("", READ, UPDATE, BOTH)) {
                var id = UUID.randomUUID();
                FakeAuth.decide(request -> {
                    var need = request.body().contains("PROFILE_READ") ? READ : UPDATE;
                    return List.of(delegated.split(" ")).contains(need)
                            ? FakeAuth.allow() : FakeAuth.deny("SCOPE_NOT_GRANTED");
                });
                var token = FakeAuth.TOKENS.internal(id, connection, delegation, tokenScopes, claims -> { });

                assertThat(read(token).status()).as("조회: 토큰 [%s], 위임 [%s]", tokenScopes, delegated)
                        .isEqualTo(has(tokenScopes, READ) && has(delegated, READ) ? 200 : 403);
                assertThat(rename(token, "k", "이름").status())
                        .as("변경: 토큰 [%s], 위임 [%s]", tokenScopes, delegated)
                        .isEqualTo(has(tokenScopes, UPDATE) && has(delegated, UPDATE) ? 200 : 403);
                assertThat(changes(id)).isEqualTo(has(tokenScopes, UPDATE) && has(delegated, UPDATE) ? 1 : 0);
            }
        }
    }

    private static String claims(String authorization) {
        return new String(Base64.getUrlDecoder().decode(authorization.split("\\.")[1]), StandardCharsets.UTF_8);
    }

    private static boolean has(String scopes, String scope) {
        return List.of(scopes.split(" ")).contains(scope);
    }

    @Test
    void missingScopeIsRejectedWithoutAskingAuth() {
        assertError(read(web(member, UPDATE)), 403, "INSUFFICIENT_SCOPE");
        assertThat(FakeAuth.checks(member)).isEmpty();
    }

    @Test
    void serviceTokenIsReusedUntilAuthRejectsIt() {
        read(web(member, READ));
        var issued = FakeAuth.requests(FakeAuth.TOKEN).size();
        read(web(member, READ));
        assertThat(FakeAuth.requests(FakeAuth.TOKEN)).hasSize(issued);
        assertThat(FakeAuth.requests(FakeAuth.TOKEN).getLast()).satisfies(request -> {
            assertThat(request.header("Authorization")).startsWith("Basic ");
            assertThat(request.body()).contains("grant_type=client_credentials", "scope=policy%3Acheck");
        });

        var rejected = new AtomicBoolean();
        FakeAuth.decide(request ->
                rejected.compareAndSet(false, true) ? Response.json(401, "{}") : FakeAuth.allow());
        assertError(read(web(member, READ)), 503, "POLICY_UNAVAILABLE");
        assertThat(read(web(member, READ)).status()).isEqualTo(200);
        assertThat(FakeAuth.requests(FakeAuth.TOKEN)).hasSize(issued + 1);
    }

    @Test
    void newFieldsInTheDecisionAreIgnored() {
        FakeAuth.decide(request -> Response.json(200,
                FakeAuth.allow().body().replaceFirst("\\{", "{\"added\": 1, ")));

        assertThat(read(web(member, READ)).status()).isEqualTo(200);
    }
}
