package io.agentiam.auth.policy;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import io.agentiam.api.Action;
import io.agentiam.api.ApiError;
import io.agentiam.api.DelegationLookupRequest;
import io.agentiam.api.DelegationView;
import io.agentiam.api.ErrorCode;
import io.agentiam.api.PolicyCheckRequest;
import io.agentiam.api.PolicyDecision;
import io.agentiam.api.PolicyDecision.Decision;
import io.agentiam.api.PolicyDecision.Reason;
import io.agentiam.security.Audiences;
import io.agentiam.security.Scopes;
import io.agentiam.security.ServiceClients;
import io.agentiam.security.TokenClaims;
import io.agentiam.test.DbFaults;
import io.agentiam.test.Race;
import io.agentiam.test.TestDatabase;
import io.agentiam.test.TestTokens;
import io.agentiam.tla.TlaInvariant;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import javax.sql.DataSource;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.context.annotation.Primary;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.transaction.support.TransactionTemplate;
import tools.jackson.databind.json.JsonMapper;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("local")
@Import({TestDatabase.Iam.class, PolicyApiTest.Keys.class})
class PolicyApiTest {

    static final String CHECK = "/internal/v1/delegations/check";
    static final String LOOKUP = "/internal/v1/delegations/lookup";
    static final TestTokens TOKENS = new TestTokens();

    @TestConfiguration(proxyBeanMethods = false)
    static class Keys {

        @Bean
        @Primary
        JWKSource<SecurityContext> testKeys() {
            return new ImmutableJWKSet<>(new JWKSet(TOKENS.key()));
        }
    }

    @Autowired
    MockMvc mvc;

    @Autowired
    JdbcTemplate jdbc;

    @Autowired
    DataSource dataSource;

    @Autowired
    TransactionTemplate transaction;

    @Autowired
    JsonMapper json;

    /** 테스트마다 새로 만드는 유효한 위임. scope는 읽기뿐이다. */
    record Grant(UUID member, String client, UUID connection, UUID delegation) {

        PolicyCheckRequest check(Action action) {
            return new PolicyCheckRequest(member, client, connection, delegation, action);
        }

        PolicyCheckRequest read() {
            return check(Action.PROFILE_READ);
        }

        PolicyCheckRequest web() {
            return new PolicyCheckRequest(member, TestTokens.WEB_CLIENT, null, null, Action.PROFILE_READ);
        }

        DelegationLookupRequest lookup() {
            return new DelegationLookupRequest(member, client, connection, delegation);
        }
    }

    // 결정

    @Test
    void validDelegationIsAllowed() throws Exception {
        var grant = grant();

        var decision = decide(grant.read());

        assertThat(decision.allowed()).isTrue();
        assertThat(decision.policyVersion()).isEqualTo(DelegationPolicy.VERSION);
        assertThat(decision.decidedAt()).isBetween(Instant.now().minusSeconds(60), Instant.now().plusSeconds(60));
        assertThat(denials(grant.member())).isEmpty();
    }

    @Test
    @TlaInvariant("R02.IdentityMatchesGrant")
    void everyClaimMustMatchTheGrant() throws Exception {
        var mine = grant();
        var other = grant();

        for (var request : List.of(
                new PolicyCheckRequest(other.member(), mine.client(), mine.connection(), mine.delegation(),
                        Action.PROFILE_READ),
                new PolicyCheckRequest(mine.member(), other.client(), mine.connection(), mine.delegation(),
                        Action.PROFILE_READ),
                new PolicyCheckRequest(mine.member(), mine.client(), other.connection(), mine.delegation(),
                        Action.PROFILE_READ),
                new PolicyCheckRequest(mine.member(), mine.client(), mine.connection(), other.delegation(),
                        Action.PROFILE_READ))) {
            assertDenied(request, Reason.IDENTITY_MISMATCH);
            assertHidden(new DelegationLookupRequest(
                    request.memberId(), request.clientId(), request.connectionId(), request.delegationId()));
        }
        assertDenied(new PolicyCheckRequest(mine.member(), mine.client(), mine.connection(), UUID.randomUUID(),
                Action.PROFILE_READ), Reason.DELEGATION_NOT_FOUND);
    }

    @Test
    @TlaInvariant("R07.ExecutedHasOwnAllow")
    void everyRequestGetsItsOwnDecision() throws Exception {
        var grant = grant();

        var first = decide(grant.read());
        var second = decide(grant.read());
        jdbc.update("DELETE FROM delegation_scopes WHERE delegation_id = ?", grant.delegation());

        assertThat(first.allowed()).isTrue();
        assertThat(second.allowed()).isTrue();
        assertThat(second.decisionId()).isNotEqualTo(first.decisionId());
        assertThat(second.decidedAt()).isAfter(first.decidedAt());
        assertDenied(grant.read(), Reason.SCOPE_NOT_GRANTED);
    }

    @Test
    void scopeMustBeDelegated() throws Exception {
        var grant = grant();

        assertDenied(grant.check(Action.PROFILE_UPDATE), Reason.SCOPE_NOT_GRANTED);

        jdbc.update("INSERT INTO delegation_scopes VALUES (?, ?)", grant.delegation(), Scopes.MEMBER_PROFILE_UPDATE);
        assertThat(decide(grant.check(Action.PROFILE_UPDATE)).allowed()).isTrue();
    }

    @Test
    @Timeout(30)
    @TlaInvariant("R08.NoAuthorizationAfterRevocation")
    void decisionsStartedAfterRevocationAreDenied() throws Exception {
        var grant = grant();
        var revoked = new AtomicBoolean();
        var warmedUp = new CountDownLatch(8);
        Callable<Integer> caller = () -> {
            var after = 0;
            for (var calls = 0; after < 5; calls++) {
                var startedAfter = revoked.get();
                var decision = decide(grant.read());
                if (startedAfter) {
                    after++;
                    assertThat(decision.reason()).isEqualTo(Reason.DELEGATION_REVOKED);
                }
                if (calls == 0) {
                    assertThat(decision.allowed()).isTrue();
                    warmedUp.countDown();
                }
            }
            return after;
        };
        var tasks = new ArrayList<Callable<Integer>>();
        for (var i = 0; i < 8; i++) {
            tasks.add(caller);
        }
        tasks.add(() -> {
            // 호출이 실패해도 끝없이 기다리지 않는다. 실패는 아래에서 드러난다.
            var ready = warmedUp.await(10, TimeUnit.SECONDS);
            revoke(grant);
            revoked.set(true);
            assertThat(ready).isTrue();
            return 0;
        });

        assertThat(Race.run(tasks)).allSatisfy(outcome -> assertThat(outcome.error()).isNull());
        assertHidden(grant.lookup());
    }

    @Test
    void uncommittedRevocationNeitherBlocksNorDenies() throws Exception {
        var grant = grant();

        transaction.executeWithoutResult(status -> {
            revoke(grant);
            // 다른 스레드는 다른 DB 연결을 쓴다. 잠금을 기다리면 시간 초과로 실패한다.
            var decision = new FutureTask<>(() -> decide(grant.read()));
            Thread.startVirtualThread(decision);
            assertThat(decision).succeedsWithin(Duration.ofSeconds(5)).matches(PolicyDecision::allowed);
        });

        assertDenied(grant.read(), Reason.DELEGATION_REVOKED);
    }

    @Test
    @TlaInvariant("R10.NoAllowAfterExpiry")
    void expiryIsJudgedByTheDatabaseClock() throws Exception {
        var grant = grant();
        var expiresAt = jdbc.queryForObject("""
                UPDATE delegations SET expires_at = clock_timestamp() + interval '1 second'
                WHERE delegation_id = ? RETURNING expires_at
                """, OffsetDateTime.class, grant.delegation()).toInstant();

        PolicyDecision decision;
        var deadline = Instant.now().plus(Duration.ofSeconds(20));
        do {
            decision = decide(grant.read());
            assertThat(decision.allowed()).isEqualTo(decision.decidedAt().isBefore(expiresAt));
        } while (decision.allowed() && Instant.now().isBefore(deadline));

        // 만료 표시는 아직 없다.
        assertThat(decision.reason()).isEqualTo(Reason.DELEGATION_EXPIRED);
        assertThat(jdbc.queryForObject("SELECT status FROM delegations WHERE delegation_id = ?", String.class,
                grant.delegation())).isEqualTo("ACTIVE");
        assertHidden(grant.lookup());

        end(grant, "EXPIRED");
        assertDenied(grant.read(), Reason.DELEGATION_EXPIRED);
    }

    @Test
    void disconnectedConnectionIsDenied() throws Exception {
        var grant = grant();
        disconnect(grant);

        assertDenied(grant.read(), Reason.CONNECTION_DISCONNECTED);
        assertHidden(grant.lookup());
    }

    @Test
    @TlaInvariant("R13.DisabledMeansNothing")
    void disabledAccountIsDeniedEvenIfTheDelegationIsActive() throws Exception {
        var grant = grant();
        assertThat(decide(grant.web()).allowed()).isTrue();

        account(grant, "DISABLED");

        assertDenied(grant.read(), Reason.ACCOUNT_DISABLED);
        assertDenied(grant.web(), Reason.ACCOUNT_DISABLED);
        assertHidden(grant.lookup());

        // 정지할 때 끝난 위임은 정지가 풀려도 허용되지 않는다.
        revoke(grant);
        account(grant, "ACTIVE");
        assertDenied(grant.read(), Reason.DELEGATION_REVOKED);
        assertThat(decide(grant.web()).allowed()).isTrue();
    }

    @Test
    void unknownAccountIsDenied() throws Exception {
        assertDenied(new PolicyCheckRequest(UUID.randomUUID(), TestTokens.WEB_CLIENT, null, null, Action.PROFILE_READ),
                Reason.ACCOUNT_NOT_FOUND);
    }

    @Test
    void unreadableStateIsNotAnAllow() throws Exception {
        var grant = grant();

        jdbc.execute("ALTER TABLE delegation_scopes RENAME TO delegation_scopes_hidden");
        try {
            assertError(call(CHECK, member(), grant.read()), ErrorCode.INTERNAL_ERROR);
            assertError(call(LOOKUP, mcp(), grant.lookup()), ErrorCode.INTERNAL_ERROR);
        } finally {
            jdbc.execute("ALTER TABLE delegation_scopes_hidden RENAME TO delegation_scopes");
        }
        assertThat(decide(grant.read()).allowed()).isTrue();
    }

    // 감사

    @Test
    void denialIsAudited() throws Exception {
        var grant = grant();
        revoke(grant);

        decide(grant.read());
        call(LOOKUP, mcp(), grant.lookup());

        assertThat(denials(grant.member())).hasSize(2).allSatisfy(row -> assertThat(row)
                .containsEntry("client_id", grant.client())
                .containsEntry("connection_id", grant.connection())
                .containsEntry("delegation_id", grant.delegation())
                .containsEntry("reason_code", "DELEGATION_REVOKED"));
    }

    @Test
    void denialSurvivesAuditFailure() throws Exception {
        var grant = grant();
        revoke(grant);

        try (var ignored = DbFaults.failInserts(dataSource, "auth_audit_events")) {
            assertThat(decide(grant.read()).reason()).isEqualTo(Reason.DELEGATION_REVOKED);
            assertHidden(grant.lookup());
        }
        try (var ignored = DbFaults.crashOnInsert(dataSource, "auth_audit_events")) {
            assertThat(decide(grant.read()).reason()).isEqualTo(Reason.DELEGATION_REVOKED);
        }
        assertThat(denials(grant.member())).isEmpty();
    }

    // 조회

    @Test
    void lookupDescribesTheValidDelegation() throws Exception {
        var grant = grant();
        jdbc.update("INSERT INTO delegation_scopes VALUES (?, ?)", grant.delegation(), Scopes.MEMBER_PROFILE_UPDATE);

        var response = call(LOOKUP, mcp(), grant.lookup());

        assertThat(response.getStatus()).isEqualTo(200);
        var view = json.readValue(response.getContentAsString(), DelegationView.class);
        assertThat(view.expiresAt()).isAfter(Instant.now().plus(Duration.ofDays(29)));
        assertThat(view).isEqualTo(new DelegationView(grant.member(), grant.client(), "Test client",
                grant.connection(), grant.delegation(), List.of(Scopes.MEMBER_PROFILE_UPDATE, Scopes.MEMBER_READ),
                view.expiresAt(), false));
    }

    // 호출자

    @Test
    void onlyTheRightServiceWithTheRightScopeMayCall() throws Exception {
        var grant = grant();

        assertError(call(CHECK, mcp(), grant.read()), ErrorCode.ACCESS_DENIED);
        assertError(call(CHECK, service(ServiceClients.MCP, Scopes.POLICY_CHECK), grant.read()),
                ErrorCode.ACCESS_DENIED);
        assertError(call(CHECK, service(ServiceClients.MEMBER, Scopes.DELEGATION_READ), grant.read()),
                ErrorCode.INSUFFICIENT_SCOPE);
        assertError(call(CHECK, service(ServiceClients.MEMBER, ""), grant.read()), ErrorCode.INSUFFICIENT_SCOPE);
        assertError(call(LOOKUP, member(), grant.lookup()), ErrorCode.ACCESS_DENIED);
        assertError(call(LOOKUP, service(ServiceClients.MEMBER, Scopes.DELEGATION_READ), grant.lookup()),
                ErrorCode.ACCESS_DENIED);
        assertError(call(LOOKUP, service(ServiceClients.MCP, Scopes.POLICY_CHECK), grant.lookup()),
                ErrorCode.INSUFFICIENT_SCOPE);
    }

    @Test
    void otherTokensAreUnauthenticated() throws Exception {
        var grant = grant();
        var scope = Scopes.POLICY_CHECK;
        var tokens = List.of(
                TOKENS.mcp(grant.member(), grant.connection(), grant.delegation(), scope, claims -> { }),
                TOKENS.internal(grant.member(), grant.connection(), grant.delegation(), scope, claims -> { }),
                TOKENS.web(grant.member(), scope, claims -> { }),
                // audience만 맞춘 다른 종류
                TOKENS.web(grant.member(), scope, claims -> {
                    claims.put("aud", List.of(Audiences.AUTH_SERVER));
                    claims.put(TokenClaims.CLIENT_ID, ServiceClients.MEMBER);
                }),
                TOKENS.service(ServiceClients.MEMBER, scope, claims -> claims.put("aud", List.of(Audiences.MEMBER_API))),
                TOKENS.service(ServiceClients.MEMBER, scope, claims -> claims.put("iss", "http://other.test")),
                TOKENS.service(ServiceClients.MEMBER, scope, claims -> {
                    claims.put("iat", Instant.now().minusSeconds(300));
                    claims.put("exp", Instant.now().minusSeconds(10));
                }),
                new TestTokens().service(ServiceClients.MEMBER, scope, claims -> { }));

        for (var token : tokens) {
            assertError(call(CHECK, token, grant.read()), ErrorCode.UNAUTHENTICATED);
        }
        var anonymous = mvc.perform(post(CHECK).contentType(MediaType.APPLICATION_JSON)
                .content(json.writeValueAsString(grant.read()))).andReturn().getResponse();
        assertError(anonymous, ErrorCode.UNAUTHENTICATED);
        assertThat(anonymous.getHeader("WWW-Authenticate")).isEqualTo("Bearer");
        assertThat(denials(grant.member())).isEmpty();
    }

    @Test
    void otherInternalPathsAreClosed() throws Exception {
        assertError(call("/internal/v1/other", member(), Map.of()), ErrorCode.ACCESS_DENIED);
        assertError(mvc.perform(get(CHECK).header("Authorization", "Bearer " + member().getTokenValue()))
                .andReturn().getResponse(), ErrorCode.ACCESS_DENIED);
        assertError(mvc.perform(get("/internal/v1/other")).andReturn().getResponse(), ErrorCode.UNAUTHENTICATED);
    }

    // 요청 형식

    @Test
    void malformedCheckIsRejected() throws Exception {
        var grant = grant();
        var member = "\"memberId\":\"" + grant.member() + "\"";
        var valid = member + ",\"clientId\":\"web\",\"action\":\"PROFILE_READ\"";

        for (var body : List.of(
                "", "null", "[]", "{", "{}",
                "{" + member + ",\"clientId\":\" \",\"action\":\"PROFILE_READ\"}",
                "{" + member + ",\"clientId\":\"web\",\"action\":\"DELETE\"}",
                "{" + valid + ",\"connectionId\":\"" + grant.connection() + "\"}",
                "{" + valid + ",\"delegationId\":\"" + grant.delegation() + "\"}",
                // 버리면 회원이 직접 부른 요청으로 바뀐다.
                "{" + valid + ",\"connectionId\":\"\",\"delegationId\":\"\"}",
                "{" + valid + ",\"connection_id\":\"" + grant.connection() + "\",\"delegation_id\":\""
                        + grant.delegation() + "\"}")) {
            assertError(callRaw(CHECK, member(), body), ErrorCode.INVALID_REQUEST);
        }
        assertThat(callRaw(CHECK, member(), "{" + valid + "}").getStatus()).isEqualTo(200);
        assertError(callRaw(LOOKUP, mcp(), "{" + member + ",\"clientId\":\"web\"}"), ErrorCode.INVALID_REQUEST);
    }

    private PolicyDecision decide(PolicyCheckRequest request) throws Exception {
        var response = call(CHECK, member(), request);
        assertThat(response.getStatus()).isEqualTo(200);
        var decision = json.readValue(response.getContentAsString(), PolicyDecision.class);
        assertThat(decision.decisionId()).isNotNull();
        assertThat(decision.decision() == Decision.ALLOW).isEqualTo(decision.reason() == Reason.ALLOWED);
        return decision;
    }

    private void assertDenied(PolicyCheckRequest request, Reason reason) throws Exception {
        assertThat(decide(request).reason()).isEqualTo(reason);
    }

    private void assertHidden(DelegationLookupRequest request) throws Exception {
        assertError(call(LOOKUP, mcp(), request), ErrorCode.ACCESS_DENIED);
    }

    private void assertError(MockHttpServletResponse response, ErrorCode code) throws Exception {
        assertThat(response.getStatus()).isEqualTo(code.status());
        assertThat(response.getContentType()).startsWith(ApiError.MEDIA_TYPE);
        var error = json.readValue(response.getContentAsByteArray(), ApiError.class);
        assertThat(error.code()).isEqualTo(code);
        assertThat(error.status()).isEqualTo(code.status());
    }

    private MockHttpServletResponse call(String path, Jwt token, Object body) throws Exception {
        return callRaw(path, token, json.writeValueAsString(body));
    }

    private MockHttpServletResponse callRaw(String path, Jwt token, String body) throws Exception {
        return mvc.perform(post(path).header("Authorization", "Bearer " + token.getTokenValue())
                .contentType(MediaType.APPLICATION_JSON).content(body)).andReturn().getResponse();
    }

    private static Jwt member() {
        return service(ServiceClients.MEMBER, Scopes.POLICY_CHECK);
    }

    private static Jwt mcp() {
        return service(ServiceClients.MCP, Scopes.DELEGATION_READ);
    }

    private static Jwt service(String client, String scope) {
        return TOKENS.service(client, scope, claims -> { });
    }

    private Grant grant() {
        var grant = new Grant(UUID.randomUUID(), "client-" + UUID.randomUUID(), UUID.randomUUID(), UUID.randomUUID());
        // DB 안의 ID와 공개 client_id를 다르게 두어 섞이면 드러나게 한다.
        var registeredId = UUID.randomUUID().toString();
        jdbc.update("INSERT INTO accounts (member_id, email, password_hash) VALUES (?, ?, 'x')",
                grant.member(), grant.member() + "@example.test");
        jdbc.update("""
                INSERT INTO oauth2_registered_client (id, client_id, client_name, client_authentication_methods,
                    authorization_grant_types, scopes, client_settings, token_settings)
                VALUES (?, ?, 'Test client', 'none', 'authorization_code', 'member:read', '{}', '{}')
                """, registeredId, grant.client());
        jdbc.update("INSERT INTO connections (connection_id, member_id, registered_client_id) VALUES (?, ?, ?)",
                grant.connection(), grant.member(), registeredId);
        jdbc.update("INSERT INTO delegations (delegation_id, connection_id, expires_at) "
                + "VALUES (?, ?, now() + interval '30 days')", grant.delegation(), grant.connection());
        jdbc.update("INSERT INTO delegation_scopes VALUES (?, ?)", grant.delegation(), Scopes.MEMBER_READ);
        return grant;
    }

    private void revoke(Grant grant) {
        transaction.executeWithoutResult(status -> {
            disconnect(grant);
            end(grant, "REVOKED");
        });
    }

    private void end(Grant grant, String status) {
        jdbc.update("UPDATE delegations SET status = ?, ended_at = now(), end_reason = 'TEST' WHERE delegation_id = ?",
                status, grant.delegation());
    }

    private void disconnect(Grant grant) {
        jdbc.update("UPDATE connections SET status = 'DISCONNECTED', disconnected_at = now() WHERE connection_id = ?",
                grant.connection());
    }

    private void account(Grant grant, String status) {
        jdbc.update("UPDATE accounts SET status = ? WHERE member_id = ?", status, grant.member());
    }

    private List<Map<String, Object>> denials(UUID member) {
        return jdbc.queryForList("SELECT * FROM auth_audit_events WHERE member_id = ? AND type = 'POLICY_DENIED'",
                member);
    }
}
