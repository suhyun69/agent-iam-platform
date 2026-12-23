package io.agentiam.auth.management;

import static io.agentiam.auth.account.MemberBrowser.CSRF_HEADER;
import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import io.agentiam.api.ApiError;
import io.agentiam.api.ErrorCode;
import io.agentiam.auth.account.MemberBrowser;
import io.agentiam.auth.contract.DelegationLifecycle;
import io.agentiam.auth.contract.DelegationLifecycle.Created;
import io.agentiam.auth.contract.LoginSessions;
import io.agentiam.auth.delegation.DelegationFixture;
import io.agentiam.security.Scopes;
import io.agentiam.security.ServiceClients;
import io.agentiam.test.Race;
import io.agentiam.test.TestDatabase;
import io.agentiam.test.TestTokens;
import io.agentiam.tla.TlaInvariant;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.Callable;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.context.annotation.Primary;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.core.context.SecurityContextImpl;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.transaction.support.TransactionTemplate;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("local")
@Import({TestDatabase.Iam.class, ManagementApiTest.Keys.class})
class ManagementApiTest {

    static final String CONNECTIONS = "/api/v1/me/connections";
    static final String DELEGATIONS = "/api/v1/me/delegations";
    static final TestTokens TOKENS = new TestTokens();

    /** 서명까지 유효한 토큰으로 확인한다. */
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
    TransactionTemplate transaction;

    @Autowired
    DelegationLifecycle lifecycle;

    @Autowired
    JsonMapper json;

    DelegationFixture fixture;
    MemberBrowser me;

    @BeforeEach
    void setUp() throws Exception {
        fixture = new DelegationFixture(jdbc, transaction, lifecycle);
        me = MemberBrowser.loggedIn(mvc);
    }

    // 조회

    @Test
    void listsOnlyMyGrantsNewestFirst() throws Exception {
        var old = fixture.consent(me.member());
        var recent = fixture.consent(me.member());
        fixture.consent(fixture.member());
        assertThat(end(me, revoke(old)).getStatus()).isEqualTo(204);

        var connections = read(me, CONNECTIONS);
        var delegations = read(me, DELEGATIONS);

        assertThat(connections).hasSize(1);
        var connection = connections.get(0);
        assertThat(connection.propertyNames()).containsExactlyInAnyOrder(
                "connectionId", "clientId", "clientName", "status", "createdAt");
        assertThat(connection.get("connectionId").asString()).isEqualTo(recent.connectionId().toString());
        assertThat(connection.get("clientId").asString()).isEqualTo(fixture.publicClientId());
        assertThat(connection.get("status").asString()).isEqualTo("ACTIVE");
        assertThat(Instant.parse(connection.get("createdAt").asString())).isBefore(Instant.now().plusSeconds(60));

        assertThat(delegations).extracting(each -> each.get("delegationId").asString())
                .containsExactly(recent.delegationId().toString(), old.delegationId().toString());
        assertThat(delegations.get(0).propertyNames()).containsExactlyInAnyOrder(
                "delegationId", "connectionId", "clientName", "status", "scopes", "createdAt", "expiresAt");
        assertThat(delegations.get(0).get("scopes").valueStream().map(JsonNode::asString))
                .containsExactlyInAnyOrderElementsOf(Scopes.ALL);
        assertThat(delegations.get(1).get("status").asString()).isEqualTo("REVOKED");
        assertThat(delegations.get(1).get("endReason").asString()).isEqualTo("MEMBER_REVOKED");
        assertThat(delegations.get(1).has("endedAt")).isTrue();
    }

    @Test
    void newMemberHasNothing() throws Exception {
        assertThat(read(me, CONNECTIONS)).isEmpty();
        assertThat(read(me, DELEGATIONS)).isEmpty();
    }

    @Test
    void expiredDelegationIsShownAsExpiredBeforeItIsMarked() throws Exception {
        var grant = fixture.consent(me.member());
        fixture.expireDelegation(grant);

        assertThat(read(me, DELEGATIONS).get(0).get("status").asString()).isEqualTo("EXPIRED");
        assertThat(read(me, CONNECTIONS)).isEmpty();
        assertThat(fixture.state(grant).delegation()).as("조회는 상태를 바꾸지 않는다").isEqualTo("ACTIVE");
    }

    @Test
    void delegationListStopsAt100() throws Exception {
        for (var i = 0; i < 101; i++) {
            fixture.consent(me.member());
        }
        assertThat(read(me, DELEGATIONS)).hasSize(100);
    }

    // 철회와 해제

    @Test
    void revokeAndDisconnectEndBothSidesOnce() throws Exception {
        var revoked = fixture.consent(me.member());
        var disconnected = fixture.consent(me.member());

        for (var i = 0; i < 2; i++) {
            assertThat(end(me, revoke(revoked)).getStatus()).isEqualTo(204);
            assertThat(end(me, disconnect(disconnected)).getStatus()).isEqualTo(204);
        }

        fixture.assertEnded(revoked, "REVOKED", "MEMBER_REVOKED");
        fixture.assertEnded(disconnected, "REVOKED", "CONNECTION_DISCONNECTED");
    }

    @Test
    void concurrentRevokesAllSucceedWithOneAudit() throws Exception {
        var grant = fixture.consent(me.member());
        var csrf = me.csrf();

        var outcomes = Race.run(10, () -> me.send(post(revoke(grant)).header(CSRF_HEADER, csrf)).getStatus());

        assertThat(outcomes).allSatisfy(outcome -> assertThat(outcome.value()).isEqualTo(204));
        fixture.assertEnded(grant, "REVOKED", "MEMBER_REVOKED");
    }

    @Test
    void anothersGrantLooksExactlyLikeAMissingOne() throws Exception {
        var others = fixture.consent(fixture.member());
        var missing = new Created(UUID.randomUUID(), UUID.randomUUID());

        for (var path : List.of(revoke(others), disconnect(others), revoke(missing), disconnect(missing),
                DELEGATIONS + "/not-a-uuid/revoke",
                // 종류가 다른 ID
                DELEGATIONS + "/" + others.connectionId() + "/revoke")) {
            var error = error(end(me, path), 404);
            assertThat(error).isEqualTo(ApiError.of(ErrorCode.NOT_FOUND, "없는 대상이다", error.traceId()));
        }
        fixture.assertActive(others);
    }

    @Test
    void ownerCannotBeChosenByTheCaller() throws Exception {
        var other = fixture.member();
        var others = fixture.consent(other);

        var response = me.send(get(DELEGATIONS).param("member_id", other.toString()).param("memberId", other.toString())
                .header("X-Member-Id", other.toString()));

        assertThat(json.readTree(response.getContentAsString())).isEmpty();
        fixture.assertActive(others);
    }

    // 인증

    @Test
    void withoutSessionIs401NotRedirect() throws Exception {
        var grant = fixture.consent(me.member());
        var stranger = new MemberBrowser(mvc);

        assertThat(error(stranger.send(get(CONNECTIONS)), 401).code()).isEqualTo(ErrorCode.UNAUTHENTICATED);
        assertThat(error(stranger.send(get(DELEGATIONS)), 401).code()).isEqualTo(ErrorCode.UNAUTHENTICATED);
        assertThat(error(stranger.send(post(revoke(grant))), 401).code()).isEqualTo(ErrorCode.UNAUTHENTICATED);
        assertThat(error(end(stranger, revoke(grant)), 401).code()).isEqualTo(ErrorCode.UNAUTHENTICATED);
        fixture.assertActive(grant);
    }

    @Test
    void noBearerTokenIsAccepted() throws Exception {
        var member = me.member();
        var grant = fixture.consent(member);
        var scope = String.join(" ", Scopes.ALL);

        for (var token : List.of(
                TOKENS.mcp(member, grant.connectionId(), grant.delegationId(), scope, claims -> { }),
                TOKENS.internal(member, grant.connectionId(), grant.delegationId(), scope, claims -> { }),
                TOKENS.web(member, scope, claims -> { }),
                TOKENS.service(ServiceClients.MCP, Scopes.DELEGATION_READ, claims -> { }))) {
            var bearer = "Bearer " + token.getTokenValue();
            for (var request : List.of(get(CONNECTIONS), get(DELEGATIONS), post(revoke(grant)), post(disconnect(grant)))) {
                var browser = new MemberBrowser(mvc);
                var csrf = browser.csrf();
                error(browser.send(request.header("Authorization", bearer).header(CSRF_HEADER, csrf)), 401);
            }
        }
        fixture.assertActive(grant);
    }

    @Test
    void withoutCsrfTokenIs403() throws Exception {
        var grant = fixture.consent(me.member());

        assertThat(error(me.send(post(revoke(grant))), 403).code()).isEqualTo(ErrorCode.ACCESS_DENIED);
        assertThat(error(me.send(post(disconnect(grant)).header(CSRF_HEADER, "wrong")), 403).code())
                .isEqualTo(ErrorCode.ACCESS_DENIED);
        assertThat(error(me.send(post(revoke(grant)).header(CSRF_HEADER, new MemberBrowser(mvc).csrf())), 403).code())
                .isEqualTo(ErrorCode.ACCESS_DENIED);
        fixture.assertActive(grant);
    }

    @Test
    void disabledAccountLosesItsSessionForGood() throws Exception {
        var member = me.member();
        var csrf = me.csrf();
        var grant = fixture.consent(member);
        lifecycle.disableAccount(member);

        error(me.send(post(revoke(grant)).header(CSRF_HEADER, csrf)), 401);

        assertThat(me.session.isInvalid()).isTrue();
        fixture.assertEnded(grant, "REVOKED", "ACCOUNT_DISABLED");
    }

    /** 정지 전의 session은 정지가 풀려도 살아나지 않고, 다시 로그인하면 된다. */
    @Test
    @TlaInvariant("R13.OldLoginNeverUsed")
    void sessionFromBeforeDisablingStaysDeadAfterEnabling() throws Exception {
        var browser = new MemberBrowser(mvc);
        var email = MemberBrowser.newEmail();
        browser.signup(email, MemberBrowser.PASSWORD);
        browser.login(email, MemberBrowser.PASSWORD);
        assertThat(browser.send(get(CONNECTIONS)).getStatus()).isEqualTo(200);
        lifecycle.disableAccount(browser.member());
        lifecycle.enableAccount(browser.member());

        error(browser.send(get(CONNECTIONS)), 401);

        assertThat(browser.session.isInvalid()).isTrue();
        var again = new MemberBrowser(mvc);
        again.login(email, MemberBrowser.PASSWORD);
        assertThat(again.send(get(CONNECTIONS)).getStatus()).isEqualTo(200);
    }

    /** 비밀번호를 확인하는 사이에 정지했다 푼다. 정지 전에 읽은 계정으로 로그인했다면 그 session은 쓸 수 없다. */
    @Test
    @TlaInvariant("R13.OldLoginNeverUsed")
    void loginRacingWithDisablingIsUsableOnlyIfItCameLater() throws Exception {
        for (var round = 0; round < 10; round++) {
            var email = MemberBrowser.newEmail();
            var browser = new MemberBrowser(mvc);
            browser.signup(email, MemberBrowser.PASSWORD);
            var member = jdbc.queryForObject("SELECT member_id FROM accounts WHERE email = ?", UUID.class, email);
            var delay = round * 10;

            var outcomes = Race.run(List.<Callable<Object>>of(
                    () -> browser.login(email, MemberBrowser.PASSWORD),
                    () -> {
                        Thread.sleep(delay);
                        return lifecycle.disableAccount(member) && lifecycle.enableAccount(member);
                    }));

            assertThat(outcomes).allMatch(Race.Outcome::succeeded);
            var context = (SecurityContextImpl) browser.session.getAttribute("SPRING_SECURITY_CONTEXT");
            var after = context != null && LoginSessions.generationOf(context.getAuthentication())
                    .equals(List.of(LoginSessions.generation(1)));
            assertThat(browser.send(get(CONNECTIONS)).getStatus()).isEqualTo(after ? 200 : 401);
        }
    }

    @Test
    void disabledAccountCannotRead() throws Exception {
        lifecycle.disableAccount(me.member());
        error(me.send(get(CONNECTIONS)), 401);
    }

    @Test
    void unknownPathsAndMethodsAre404() throws Exception {
        error(me.send(get("/api/v1/me")), 404);
        error(me.send(get("/api/v1/me/other")), 404);
        error(me.send(delete(CONNECTIONS).header(CSRF_HEADER, me.csrf())), 404);
    }

    private static String revoke(Created grant) {
        return DELEGATIONS + "/" + grant.delegationId() + "/revoke";
    }

    private static String disconnect(Created grant) {
        return CONNECTIONS + "/" + grant.connectionId() + "/disconnect";
    }

    private MockHttpServletResponse end(MemberBrowser browser, String path) throws Exception {
        return browser.send(post(path).header(CSRF_HEADER, browser.csrf()));
    }

    private JsonNode read(MemberBrowser browser, String path) throws Exception {
        var response = browser.send(get(path));
        assertThat(response.getStatus()).isEqualTo(200);
        return json.readTree(response.getContentAsString());
    }

    private ApiError error(MockHttpServletResponse response, int status) throws Exception {
        assertThat(response.getStatus()).isEqualTo(status);
        assertThat(response.getContentType()).startsWith(ApiError.MEDIA_TYPE);
        assertThat(response.getRedirectedUrl()).isNull();
        return json.readValue(response.getContentAsString(), ApiError.class);
    }
}
