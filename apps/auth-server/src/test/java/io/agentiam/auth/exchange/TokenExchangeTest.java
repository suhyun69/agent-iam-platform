package io.agentiam.auth.exchange;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.verifyNoInteractions;

import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSelector;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import io.agentiam.auth.contract.DelegationLifecycle;
import io.agentiam.auth.contract.DelegationLifecycle.Created;
import io.agentiam.auth.contract.EndReason;
import io.agentiam.auth.contract.TokenGrantExtension;
import io.agentiam.auth.delegation.DelegationFixture;
import io.agentiam.security.Audiences;
import io.agentiam.security.Scopes;
import io.agentiam.security.ServiceClients;
import io.agentiam.security.TokenClaims;
import io.agentiam.security.TokenKind;
import io.agentiam.test.DbFaults;
import io.agentiam.test.Race;
import io.agentiam.test.TestDatabase;
import io.agentiam.test.TestTokens;
import io.agentiam.tla.TlaInvariant;
import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import javax.sql.DataSource;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.boot.context.TypeExcludeFilter;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.SpringBootTest.WebEnvironment;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.ApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.ComponentScan;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.FilterType;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.oauth2.server.authorization.OAuth2AuthorizationServerConfigurer;
import org.springframework.security.core.Authentication;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import org.springframework.transaction.support.TransactionTemplate;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.json.JsonMapper;

/** 이 확장만 끼운 토큰 endpoint를 띄워 HTTP로 확인한다. */
@SpringBootTest(classes = TokenExchangeTest.App.class, webEnvironment = WebEnvironment.RANDOM_PORT)
@ActiveProfiles("local")
@Import(TestDatabase.Iam.class)
@ExtendWith(OutputCaptureExtension.class)
class TokenExchangeTest {

    static final TestTokens TOKENS = new TestTokens();
    static final String SECRET = "test-secret";
    static final String PUBLIC_CLIENT = "public-client";
    static final Set<String> SERVICE_SCOPES =
            Set.of(Scopes.MEMBER_READ, Scopes.MEMBER_PROFILE_UPDATE, Scopes.DELEGATION_READ);

    /**
     * OAuth 설정 전체가 아니라 필요한 패키지만 읽는다. 앱의 다른 보안 체인이나 등록된 client와 섞이지 않는다.
     * 테스트 클래스 안에 있으므로 앱을 통째로 띄우는 다른 테스트에도 끼어들지 않는다.
     */
    @Configuration(proxyBeanMethods = false)
    @EnableAutoConfiguration
    @ComponentScan(basePackages = {"io.agentiam.auth.exchange", "io.agentiam.auth.delegation", "io.agentiam.auth.audit"},
            excludeFilters = @ComponentScan.Filter(type = FilterType.CUSTOM, classes = TypeExcludeFilter.class))
    static class App {

        @Bean
        SecurityFilterChain tokenEndpoint(HttpSecurity http, TokenGrantExtension extension) throws Exception {
            var server = new OAuth2AuthorizationServerConfigurer();
            return http.securityMatcher(server.getEndpointsMatcher())
                    .with(server, configurer -> configurer.tokenEndpoint(endpoint -> endpoint
                            .accessTokenRequestConverters(converters -> {
                                converters.clear();
                                converters.add(extension.converter());
                            })
                            .authenticationProviders(providers -> {
                                providers.clear();
                                providers.add(extension.provider());
                            })))
                    .authorizeHttpRequests(requests -> requests.anyRequest().authenticated())
                    .csrf(csrf -> csrf.ignoringRequestMatchers(server.getEndpointsMatcher()))
                    .build();
        }

        @Bean
        Clients clients() {
            return new Clients();
        }

        @Bean
        Keys keys() {
            return new Keys();
        }

        /** 요청마다 bcrypt를 돌리지 않는다. */
        @Bean
        PasswordEncoder plainText() {
            return new PasswordEncoder() {
                @Override
                public String encode(CharSequence raw) {
                    return raw.toString();
                }

                @Override
                public boolean matches(CharSequence raw, String encoded) {
                    return encoded.contentEquals(raw);
                }
            };
        }
    }

    /** {@code svc-mcp}에 등록된 scope를 바꿀 수 있다. */
    static class Clients implements RegisteredClientRepository {

        volatile Set<String> mcpScopes = SERVICE_SCOPES;

        @Override
        public void save(RegisteredClient client) {
            throw new UnsupportedOperationException();
        }

        @Override
        public RegisteredClient findById(String id) {
            return findByClientId(id);
        }

        @Override
        public RegisteredClient findByClientId(String clientId) {
            return switch (clientId) {
                case ServiceClients.MCP -> client(clientId, ClientAuthenticationMethod.CLIENT_SECRET_BASIC, mcpScopes);
                case ServiceClients.MEMBER ->
                        client(clientId, ClientAuthenticationMethod.CLIENT_SECRET_BASIC, SERVICE_SCOPES);
                case PUBLIC_CLIENT -> client(clientId, ClientAuthenticationMethod.NONE, SERVICE_SCOPES);
                default -> null;
            };
        }
    }

    /** 서명하는 순간에 끼어들 수 있는 키. 검증은 트랜잭션 밖에서 하므로 구별된다. */
    static class Keys implements JWKSource<SecurityContext> {

        volatile Runnable onSigning = () -> { };

        @Override
        public List<JWK> get(JWKSelector selector, SecurityContext context) {
            if (TransactionSynchronizationManager.isActualTransactionActive()) {
                onSigning.run();
            }
            return selector.select(new JWKSet(TOKENS.key()));
        }
    }

    record Reply(int status, Map<String, Object> body, Map<String, List<String>> headers) {
    }

    @LocalServerPort
    int port;

    @Autowired
    JdbcTemplate jdbc;

    @Autowired
    DataSource dataSource;

    @Autowired
    TransactionTemplate transaction;

    @Autowired
    DelegationLifecycle lifecycle;

    @Autowired
    TokenGrantExtension extension;

    @Autowired
    Clients clients;

    @Autowired
    Keys keys;

    @Autowired
    JsonMapper json;

    @Autowired
    ApplicationContext context;

    @MockitoBean
    OAuth2AuthorizationService authorizations;

    final HttpClient http = HttpClient.newHttpClient();

    DelegationFixture fixture;
    UUID member;
    Created created;

    @BeforeEach
    void setUp() {
        fixture = new DelegationFixture(jdbc, transaction, lifecycle);
        member = fixture.member();
        created = fixture.consent(member);
    }

    @AfterEach
    void restore() {
        clients.mcpScopes = SERVICE_SCOPES;
        keys.onSigning = () -> { };
    }

    // 발급

    @Test
    void issuesAnInternalToken() {
        var saved = jdbc.queryForObject("SELECT count(*) FROM oauth2_authorization", Integer.class);

        var reply = exchange(mcp(), Scopes.MEMBER_READ);

        var token = issued(reply);
        assertThat(reply.body().keySet()).containsExactlyInAnyOrder(
                "access_token", "issued_token_type", "token_type", "expires_in", "scope");
        assertThat(reply.body()).containsEntry("issued_token_type", "urn:ietf:params:oauth:token-type:access_token")
                .containsEntry("token_type", "Bearer").containsEntry("scope", Scopes.MEMBER_READ);
        assertThat(reply.headers().get("cache-control").toString()).contains("no-store");

        var actor = TokenKind.INTERNAL.actor(token);
        assertThat(actor.memberId()).isEqualTo(member);
        assertThat(actor.clientId()).isEqualTo(fixture.publicClientId());
        assertThat(actor.connectionId()).isEqualTo(created.connectionId());
        assertThat(actor.delegationId()).isEqualTo(created.delegationId());
        assertThat(token.getClaims()).containsEntry(TokenClaims.CLIENT_ID, ServiceClients.MCP)
                .containsEntry(TokenClaims.ACT, Map.of("sub", ServiceClients.MCP))
                .containsEntry(TokenClaims.SCOPE, Scopes.MEMBER_READ)
                .doesNotContainKey(TokenClaims.AGENT_ID);

        verifyNoInteractions(authorizations);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM oauth2_authorization", Integer.class)).isEqualTo(saved);
        assertThat(denials()).isEmpty();
        assertThat(issued(exchange(mcp(), Scopes.MEMBER_READ)).getId()).isNotEqualTo(token.getId());
    }

    // scope

    @Test
    @TlaInvariant("R05.NoPrivilegeEscalation")
    void everyScopeCombinationGivesOnlyTheIntersection() {
        var subsets = List.<Set<String>>of(Set.of(), Set.of(Scopes.MEMBER_READ), Set.of(Scopes.MEMBER_PROFILE_UPDATE),
                Scopes.ALL);
        var issued = 0;
        for (var delegated : subsets) {
            delegate(delegated);
            for (var external : subsets) {
                var token = mcp(claims -> claims.put(TokenClaims.SCOPE, String.join(" ", external)));
                for (var caller : subsets) {
                    clients.mcpScopes = caller;
                    for (var requested : subsets) {
                        var allowed = new HashSet<>(external);
                        allowed.retainAll(delegated);
                        allowed.retainAll(caller);
                        allowed.retainAll(requested);

                        var reply = exchange(token, String.join(" ", requested));

                        if (!requested.isEmpty() && allowed.equals(requested)) {
                            assertThat(TokenClaims.scopes(issued(reply))).isEqualTo(allowed);
                            issued++;
                        } else {
                            assertRefused(reply, 400, "invalid_scope");
                        }
                    }
                }
            }
        }
        // 요청이 하나짜리면 나머지 셋이 그것을 포함하는 8가지씩, 둘 다면 1가지다.
        assertThat(issued).isEqualTo(8 + 8 + 1);
    }

    /** 서비스 scope는 네 곳에 모두 있어도 내부 토큰에 들어가지 않는다. */
    @ParameterizedTest
    @ValueSource(strings = {Scopes.DELEGATION_READ, Scopes.POLICY_CHECK, "unknown",
        Scopes.MEMBER_READ + " " + Scopes.DELEGATION_READ})
    void onlyDelegableScopesAreIssued(String requested) {
        var everywhere = Set.of(
                Scopes.MEMBER_READ, Scopes.DELEGATION_READ, Scopes.POLICY_CHECK, "unknown");
        delegate(everywhere);
        clients.mcpScopes = everywhere;
        var token = mcp(claims -> claims.put(TokenClaims.SCOPE, String.join(" ", everywhere)));

        assertRefused(exchange(token, requested), 400, "invalid_scope");
        issued(exchange(token, Scopes.MEMBER_READ));
    }

    // 만료

    @Test
    @TlaInvariant("R06.InternalNotLongerThanSource")
    void sixtySecondsIsTheEarliest() {
        var before = databaseTime();
        var reply = exchange(mcp(), Scopes.MEMBER_READ);
        var after = databaseTime();

        assertThat(issued(reply).getExpiresAt())
                .isBetween(before.plusSeconds(60).truncatedTo(ChronoUnit.SECONDS), after.plusSeconds(60));
        assertThat((Integer) reply.body().get("expires_in")).isBetween(58, 60);
    }

    @Test
    @TlaInvariant("R06.InternalNotLongerThanSource")
    void mcpTokenIsTheEarliest() {
        delegationExpiresIn("25 seconds");
        var token = mcp(claims -> claims.put("exp", Instant.now().plusSeconds(15)));

        assertThat(issued(exchange(token, Scopes.MEMBER_READ)).getExpiresAt()).isEqualTo(token.getExpiresAt().truncatedTo(ChronoUnit.SECONDS));
    }

    /** 위임의 만료는 초보다 잘게 저장된다. 올리면 위임보다 오래 산다. */
    @Test
    @TlaInvariant("R06.InternalNotLongerThanSource")
    void delegationIsTheEarliest() {
        var token = mcp(claims -> claims.put("exp", Instant.now().plusSeconds(25)));
        var expiresAt = jdbc.queryForObject("""
                UPDATE delegations SET expires_at = date_trunc('second', clock_timestamp()) + interval '15.9 seconds'
                WHERE delegation_id = ? RETURNING expires_at
                """, OffsetDateTime.class, created.delegationId()).toInstant();

        assertThat(issued(exchange(token, Scopes.MEMBER_READ)).getExpiresAt())
                .isEqualTo(expiresAt.truncatedTo(ChronoUnit.SECONDS)).isBefore(expiresAt);
    }

    /** 다른 서비스는 만료 뒤 5초까지 받아 주지만, 그 틈에 새 토큰이 나오면 안 된다. */
    @Test
    @TlaInvariant("R06.InternalNotLongerThanSource")
    void clockSkewDoesNotExtendAnExpiredToken() {
        var token = mcp(claims -> {
            claims.put("iat", Instant.now().minusSeconds(300));
            claims.put("exp", Instant.now().minusSeconds(1));
        });
        assertThat(TokenKind.MCP.validator(TestTokens.ISSUER, TestTokens.MCP_RESOURCE, Clock.systemUTC())
                .validate(token).hasErrors()).isFalse();

        assertRefused(exchange(token, Scopes.MEMBER_READ), 400, "invalid_grant");
        assertThat(denials()).isEmpty();
    }

    /** 잠금을 기다리는 동안 MCP 토큰이 만료된다. */
    @Test
    @TlaInvariant("R06.InternalNotLongerThanSource")
    void timeSpentWaitingForTheLockCounts() throws Exception {
        var token = mcp(claims -> claims.put("exp", Instant.now().plusSeconds(2)));
        CompletableFuture<Reply> waiting;
        try (var ignored = DbFaults.lockRows(dataSource,
                "SELECT 1 FROM delegations WHERE delegation_id = ? FOR UPDATE", created.delegationId())) {
            waiting = CompletableFuture.supplyAsync(() -> exchange(token, Scopes.MEMBER_READ));
            fixture.awaitLockWait();
            jdbc.execute("SELECT pg_sleep(2.1)");
        }

        assertRefused(waiting.get(10, TimeUnit.SECONDS), 400, "invalid_grant");
    }

    // 위임의 상태

    @Test
    void expiredDelegationIsRefusedBeforeItIsMarked() {
        fixture.expireDelegation(created);

        assertRefused(exchange(mcp(), Scopes.MEMBER_READ), 400, "invalid_grant");
        assertThat(denials()).containsExactly("DELEGATION_EXPIRED");
    }

    @Test
    @TlaInvariant("R11.NoRefreshAfterInvalid")
    void invalidGrantIsRefused() {
        lifecycle.end(created.delegationId(), EndReason.MEMBER_REVOKED);
        assertRefused(exchange(mcp(), Scopes.MEMBER_READ), 400, "invalid_grant");
        assertThat(denials()).containsExactly("DELEGATION_REVOKED");

        // 정상 경로로는 연결만 끊기거나 계정만 정지되지 않지만, 생기더라도 발급하지 않는다.
        created = fixture.consent(member);
        jdbc.update("UPDATE connections SET status = 'DISCONNECTED', disconnected_at = now() WHERE connection_id = ?",
                created.connectionId());
        assertRefused(exchange(mcp(), Scopes.MEMBER_READ), 400, "invalid_grant");
        assertThat(denials()).containsExactly("CONNECTION_DISCONNECTED");

        created = fixture.consent(member);
        jdbc.update("UPDATE accounts SET status = 'DISABLED' WHERE member_id = ?", member);
        assertRefused(exchange(mcp(), Scopes.MEMBER_READ), 400, "invalid_grant");
        assertThat(denials()).containsExactly("ACCOUNT_DISABLED");
    }

    @Test
    void disablingTheAccountStopsExchange() {
        lifecycle.disableAccount(member);
        assertRefused(exchange(mcp(), Scopes.MEMBER_READ), 400, "invalid_grant");

        lifecycle.enableAccount(member);
        assertRefused(exchange(mcp(), Scopes.MEMBER_READ), 400, "invalid_grant");
    }

    @Test
    void everyClaimMustMatchTheGrant() {
        var other = fixture.consent(fixture.member());
        var changes = Map.<String, Object>of(
                "sub", fixture.member().toString(),
                TokenClaims.CLIENT_ID, "another-client",
                TokenClaims.CONNECTION_ID, other.connectionId().toString());

        changes.forEach((claim, value) -> assertRefused(
                exchange(mcp(claims -> claims.put(claim, value)), Scopes.MEMBER_READ), 400, "invalid_grant"));

        assertThat(denials()).containsOnly("IDENTITY_MISMATCH").hasSize(3);
        assertRefused(exchange(mcp(claims -> claims.put(TokenClaims.DELEGATION_ID, UUID.randomUUID().toString())),
                Scopes.MEMBER_READ), 400, "invalid_grant");
    }

    // 철회와 겹칠 때

    /** 서명하는 동안 온 철회는 발급이 커밋될 때까지 기다린다. */
    @Test
    @TlaInvariant("R11.NoRefreshAfterInvalid")
    void revocationWaitsForTheSignature() throws Exception {
        var ending = new CompletableFuture<Boolean>();
        keys.onSigning = () -> {
            ending.completeAsync(() -> lifecycle.end(created.delegationId(), EndReason.MEMBER_REVOKED));
            fixture.awaitLockWait();
            assertThat(committedStatus()).isEqualTo("ACTIVE");
        };

        issued(exchange(mcp(), Scopes.MEMBER_READ));

        assertThat(ending.get(10, TimeUnit.SECONDS)).isTrue();
        assertRefused(exchange(mcp(), Scopes.MEMBER_READ), 400, "invalid_grant");
    }

    /** 철회가 먼저 잠갔으면 교환은 그 결과를 보고 거절한다. */
    @Test
    @TlaInvariant("R11.NoRefreshAfterInvalid")
    void exchangeWaitsForTheRevocation() throws Exception {
        var waiting = new ArrayList<CompletableFuture<Reply>>();

        transaction.executeWithoutResult(status -> {
            lifecycle.end(created.delegationId(), EndReason.MEMBER_REVOKED);
            waiting.add(CompletableFuture.supplyAsync(() -> exchange(mcp(), Scopes.MEMBER_READ)));
            fixture.awaitLockWait();
        });

        assertRefused(waiting.getFirst().get(10, TimeUnit.SECONDS), 400, "invalid_grant");
    }

    @Test
    @Timeout(60)
    @TlaInvariant("R11.NoRefreshAfterInvalid")
    void nothingIsSignedAfterTheRevocationCommits() {
        // 서명하는 순간 다른 DB 연결로 커밋된 상태를 읽는다.
        keys.onSigning = () -> assertThat(CompletableFuture.supplyAsync(this::committedStatus).join())
                .isEqualTo("ACTIVE");
        for (var round = 0; round < 5; round++) {
            created = fixture.consent(member);
            var revoked = new AtomicBoolean();
            var warmedUp = new CountDownLatch(4);
            Callable<Integer> caller = () -> {
                var refused = 0;
                for (var calls = 0; refused < 3; calls++) {
                    var startedAfter = revoked.get();
                    var reply = exchange(mcp(), Scopes.MEMBER_READ);
                    if (reply.status() == 200) {
                        assertThat(startedAfter).as("철회 뒤에 시작한 교환이 성공했다").isFalse();
                    } else {
                        assertRefused(reply, 400, "invalid_grant");
                        refused++;
                    }
                    if (calls == 0) {
                        warmedUp.countDown();
                    }
                }
                return refused;
            };
            var tasks = new ArrayList<Callable<Integer>>(List.of(caller, caller, caller, caller));
            tasks.add(() -> {
                var ready = warmedUp.await(10, TimeUnit.SECONDS);
                lifecycle.end(created.delegationId(), EndReason.MEMBER_REVOKED);
                revoked.set(true);
                assertThat(ready).isTrue();
                return 0;
            });

            assertThat(Race.run(tasks)).allSatisfy(outcome -> assertThat(outcome.error()).isNull());
        }
    }

    // 호출자

    @Test
    void onlyTheMcpServiceMayExchange() {
        var form = form(mcp(), Scopes.MEMBER_READ);

        assertRefused(post(basic(ServiceClients.MEMBER, SECRET), form), 400, "unauthorized_client");
        assertRefused(post(basic(ServiceClients.MCP, "wrong"), form), 401, "invalid_client");
        assertRefused(post(basic("nobody", SECRET), form), 401, "invalid_client");
    }

    @Test
    void unauthenticatedCallersGetNothing() {
        var token = mcp();
        var form = form(token, Scopes.MEMBER_READ);

        assertNoToken(post(null, form));
        assertNoToken(post("Bearer " + token.getTokenValue(), form));
        for (var client : List.of(PUBLIC_CLIENT, ServiceClients.MCP)) {
            form.put("client_id", client);
            assertNoToken(post(null, form));
            form.put("code_verifier", "x".repeat(43));
            assertNoToken(post(null, form));
        }
    }

    /** OAuth 설정이 client를 어떻게 인증하든, client_id만 밝힌 호출은 여기서 막힌다. */
    @Test
    void clientsWithoutASecretAreRefusedByTheProvider() {
        var service = clients.findByClientId(ServiceClients.MCP);
        var unregistered = RegisteredClient.from(service).authorizationGrantTypes(types -> {
            types.clear();
            types.add(AuthorizationGrantType.CLIENT_CREDENTIALS);
        }).build();

        assertProviderRefuses(new OAuth2ClientAuthenticationToken(service, ClientAuthenticationMethod.NONE, null),
                "unauthorized_client");
        assertProviderRefuses(new OAuth2ClientAuthenticationToken(clients.findByClientId(PUBLIC_CLIENT),
                ClientAuthenticationMethod.NONE, null), "unauthorized_client");
        assertProviderRefuses(new OAuth2ClientAuthenticationToken(unregistered,
                ClientAuthenticationMethod.CLIENT_SECRET_BASIC, SECRET), "unauthorized_client");
        assertProviderRefuses(new OAuth2ClientAuthenticationToken(ServiceClients.MCP,
                ClientAuthenticationMethod.CLIENT_SECRET_BASIC, SECRET, null), "invalid_client");
        assertProviderRefuses(new TestingAuthenticationToken(ServiceClients.MCP, SECRET, "any"), "invalid_client");

        var anonymous = new MockHttpServletRequest("POST", "/oauth2/token");
        form(mcp(), Scopes.MEMBER_READ).forEach((name, value) -> anonymous.addParameter(name, value.toString()));
        assertThatThrownBy(() -> extension.converter().convert(anonymous))
                .isInstanceOfSatisfying(OAuth2AuthenticationException.class,
                        e -> assertThat(e.getError().getErrorCode()).isEqualTo("invalid_client"));
    }

    /** bean이면 전역 인증에도 들어가 로그인 설정을 바꾼다. */
    @Test
    void providerIsNotABean() {
        assertThat(context.getBeansOfType(AuthenticationProvider.class)).isEmpty();
    }

    // subject_token

    @Test
    void onlyMcpTokensAreAccepted(CapturedOutput output) {
        var forged = new TestTokens().mcp(member, created.connectionId(), created.delegationId(), Scopes.MEMBER_READ,
                claims -> claims.put(TokenClaims.CLIENT_ID, fixture.publicClientId()));
        var unsigned = encode("{\"alg\":\"none\"}") + "." + mcp().getTokenValue().split("\\.")[1] + ".";
        var bad = Stream.concat(Stream.of("not-a-token", unsigned), Stream.of(
                forged,
                TOKENS.internal(member, created.connectionId(), created.delegationId(), Scopes.MEMBER_READ, c -> { }),
                TOKENS.web(member, Scopes.MEMBER_READ, c -> { }),
                TOKENS.service(ServiceClients.MCP, Scopes.DELEGATION_READ, c -> { }),
                mcp(claims -> claims.put("aud", List.of(Audiences.MEMBER_API))),
                mcp(claims -> claims.put("aud", List.of(TestTokens.MCP_RESOURCE, Audiences.MEMBER_API))),
                mcp(claims -> claims.put("iss", "https://evil.example")),
                mcp(claims -> claims.put(TokenClaims.AGENT_ID, UUID.randomUUID().toString())),
                mcp(claims -> claims.remove(TokenClaims.DELEGATION_ID)),
                mcp(claims -> {
                    claims.put("iat", Instant.now().minusSeconds(300));
                    claims.put("exp", Instant.now().minusSeconds(10));
                })).map(Jwt::getTokenValue)).toList();

        for (var token : bad) {
            var form = form(mcp(), Scopes.MEMBER_READ);
            form.put("subject_token", token);
            assertRefused(post(basic(ServiceClients.MCP, SECRET), form), 400, "invalid_grant");
        }
        assertThat(output.getAll()).doesNotContain(bad);
    }

    // 요청 매개변수

    static Stream<Map.Entry<Consumer<Map<String, Object>>, String>> badRequests() {
        return Stream.of(
                Map.entry(form -> form.put("resource", "urn:service:auth-server"), "invalid_target"),
                Map.entry(form -> form.put("resource", TestTokens.MCP_RESOURCE), "invalid_target"),
                Map.entry(form -> form.put("resource", List.of(Audiences.MEMBER_API, "urn:other")), "invalid_target"),
                Map.entry(form -> form.put("audience", "urn:other"), "invalid_target"),
                Map.entry(form -> form.put("audience", List.of(Audiences.MEMBER_API, "urn:other")), "invalid_target"),
                Map.entry(form -> form.remove("resource"), "invalid_request"),
                Map.entry(form -> form.put("resource", ""), "invalid_request"),
                Map.entry(form -> form.put("resource", List.of(Audiences.MEMBER_API, Audiences.MEMBER_API)),
                        "invalid_request"),
                Map.entry(form -> form.put("scope", List.of(Scopes.MEMBER_READ, Scopes.MEMBER_PROFILE_UPDATE)),
                        "invalid_request"),
                Map.entry(form -> form.put("subject_token", List.of(form.get("subject_token"), "other")),
                        "invalid_request"),
                Map.entry(form -> form.remove("subject_token"), "invalid_request"),
                Map.entry(form -> form.remove("subject_token_type"), "invalid_request"),
                Map.entry(form -> form.put("subject_token_type", "urn:ietf:params:oauth:token-type:jwt"),
                        "invalid_request"),
                Map.entry(form -> form.put("requested_token_type", "urn:ietf:params:oauth:token-type:refresh_token"),
                        "invalid_request"),
                Map.entry(form -> form.put("actor_token", form.get("subject_token")), "invalid_request"),
                Map.entry(form -> form.put("actor_token_type", "urn:ietf:params:oauth:token-type:access_token"),
                        "invalid_request"),
                Map.entry(form -> form.put("unknown", List.of("a", "b")), "invalid_request"),
                Map.entry(form -> form.remove("scope"), "invalid_scope"),
                Map.entry(form -> form.put("scope", " "), "invalid_scope"));
    }

    @ParameterizedTest
    @MethodSource("badRequests")
    void badRequestsAreRefused(Map.Entry<Consumer<Map<String, Object>>, String> bad) {
        var form = form(mcp(), Scopes.MEMBER_READ);
        bad.getKey().accept(form);

        assertRefused(post(basic(ServiceClients.MCP, SECRET), form), 400, bad.getValue());
    }

    @Test
    void harmlessParametersAreAccepted() {
        var form = form(mcp(), Scopes.MEMBER_READ);
        form.put("audience", Audiences.MEMBER_API);
        form.put("requested_token_type", "urn:ietf:params:oauth:token-type:access_token");
        form.put("actor_token", "");
        form.put("unknown", "ignored");

        issued(post(basic(ServiceClients.MCP, SECRET), form));
    }

    @Test
    void queryParametersAreRefused() {
        var form = form(mcp(), Scopes.MEMBER_READ);
        var token = form.remove("subject_token");

        assertRefused(post("?subject_token=" + token, basic(ServiceClients.MCP, SECRET), form), 400,
                "invalid_request");
    }

    // 장애

    @Test
    void refusalSurvivesAnAuditFailure() {
        lifecycle.end(created.delegationId(), EndReason.MEMBER_REVOKED);

        try (var ignored = DbFaults.failInserts(dataSource, "auth_audit_events")) {
            assertRefused(exchange(mcp(), Scopes.MEMBER_READ), 400, "invalid_grant");
        }
        assertThat(denials()).isEmpty();
    }

    @Test
    void unreadableStateGivesNoToken() {
        jdbc.execute("ALTER TABLE delegation_scopes RENAME TO delegation_scopes_hidden");
        try {
            assertNoToken(exchange(mcp(), Scopes.MEMBER_READ));
        } finally {
            jdbc.execute("ALTER TABLE delegation_scopes_hidden RENAME TO delegation_scopes");
        }
        issued(exchange(mcp(), Scopes.MEMBER_READ));
    }

    // 도구

    private Jwt mcp() {
        return mcp(claims -> { });
    }

    private Jwt mcp(Consumer<Map<String, Object>> change) {
        return TOKENS.mcp(member, created.connectionId(), created.delegationId(), String.join(" ", Scopes.ALL),
                claims -> {
                    claims.put(TokenClaims.CLIENT_ID, fixture.publicClientId());
                    change.accept(claims);
                });
    }

    private void delegate(Set<String> scopes) {
        jdbc.update("DELETE FROM delegation_scopes WHERE delegation_id = ?", created.delegationId());
        scopes.forEach(scope ->
                jdbc.update("INSERT INTO delegation_scopes VALUES (?, ?)", created.delegationId(), scope));
    }

    private void delegationExpiresIn(String interval) {
        jdbc.update("UPDATE delegations SET expires_at = clock_timestamp() + CAST(? AS interval) "
                + "WHERE delegation_id = ?", interval, created.delegationId());
    }

    private Instant databaseTime() {
        return jdbc.queryForObject("SELECT clock_timestamp()", OffsetDateTime.class).toInstant();
    }

    private String committedStatus() {
        return jdbc.queryForObject("SELECT status FROM delegations WHERE delegation_id = ?", String.class,
                created.delegationId());
    }

    private List<String> denials() {
        return jdbc.queryForList(
                "SELECT reason_code FROM auth_audit_events WHERE delegation_id = ? AND type = 'POLICY_DENIED'",
                String.class, created.delegationId());
    }

    private Reply exchange(Jwt token, String scope) {
        return post(basic(ServiceClients.MCP, SECRET), form(token, scope));
    }

    private static Map<String, Object> form(Jwt token, String scope) {
        return new LinkedHashMap<>(Map.of(
                "grant_type", "urn:ietf:params:oauth:grant-type:token-exchange",
                "subject_token", token.getTokenValue(),
                "subject_token_type", "urn:ietf:params:oauth:token-type:access_token",
                "resource", Audiences.MEMBER_API,
                "scope", scope));
    }

    private Reply post(String authorization, Map<String, Object> form) {
        return post("", authorization, form);
    }

    /** @param form 값이 목록이면 매개변수를 여러 번 보낸다 */
    private Reply post(String query, String authorization, Map<String, Object> form) {
        var body = form.entrySet().stream()
                .flatMap(entry -> (entry.getValue() instanceof List<?> values ? values : List.of(entry.getValue()))
                        .stream().map(value -> entry.getKey() + "="
                                + URLEncoder.encode(value.toString(), StandardCharsets.UTF_8)))
                .collect(Collectors.joining("&"));
        var request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/oauth2/token" + query))
                .timeout(Duration.ofSeconds(20))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .header("Accept", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body));
        if (authorization != null) {
            request.header("Authorization", authorization);
        }
        try {
            var response = http.send(request.build(), HttpResponse.BodyHandlers.ofString());
            var parsed = response.body().startsWith("{")
                    ? json.readValue(response.body(), new TypeReference<Map<String, Object>>() { })
                    : Map.<String, Object>of();
            return new Reply(response.statusCode(), parsed, response.headers().map());
        } catch (IOException e) {
            throw new IllegalStateException(e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(e);
        }
    }

    private static String basic(String client, String secret) {
        return "Basic " + Base64.getEncoder().encodeToString((client + ":" + secret).getBytes(StandardCharsets.UTF_8));
    }

    private static String encode(String text) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(text.getBytes(StandardCharsets.UTF_8));
    }

    /** 성공한 모든 발급에서 INTERNAL 계약과 두 만료를 확인한다. */
    private Jwt issued(Reply reply) {
        assertThat(reply.status()).as("%s", reply.body()).isEqualTo(200);
        assertThat(reply.body()).doesNotContainKey("refresh_token");
        assertThat((Integer) reply.body().get("expires_in")).isBetween(1, 60);
        var decoder = NimbusJwtDecoder.withJwkSource(new ImmutableJWKSet<>(
                new JWKSet(TOKENS.key().toPublicJWK()))).build();
        decoder.setJwtValidator(
                TokenKind.INTERNAL.validator(TestTokens.ISSUER, Audiences.MEMBER_API, Clock.systemUTC()));
        var token = decoder.decode((String) reply.body().get("access_token"));
        assertThat(token.getExpiresAt()).isBeforeOrEqualTo(jdbc.queryForObject(
                "SELECT expires_at FROM delegations WHERE delegation_id = ?", OffsetDateTime.class,
                created.delegationId()).toInstant());
        return token;
    }

    private static void assertRefused(Reply reply, int status, String error) {
        assertThat(reply.body()).containsEntry("error", error);
        assertThat(reply.status()).isEqualTo(status);
        assertNoToken(reply);
    }

    private static void assertNoToken(Reply reply) {
        assertThat(reply.status()).isGreaterThanOrEqualTo(300);
        assertThat(reply.body()).doesNotContainKey("access_token");
    }

    private void assertProviderRefuses(Authentication client, String error) {
        assertThatThrownBy(() -> extension.provider().authenticate(
                new TokenExchangeRequest(client, mcp().getTokenValue(), Set.of(Scopes.MEMBER_READ))))
                .isInstanceOfSatisfying(OAuth2AuthenticationException.class,
                        e -> assertThat(e.getError().getErrorCode()).isEqualTo(error));
    }

    private static RegisteredClient client(String clientId, ClientAuthenticationMethod method, Set<String> scopes) {
        return RegisteredClient.withId(clientId).clientId(clientId).clientSecret(SECRET)
                .clientAuthenticationMethod(method)
                .authorizationGrantType(AuthorizationGrantType.TOKEN_EXCHANGE)
                .scopes(registered -> registered.addAll(scopes))
                .build();
    }
}
