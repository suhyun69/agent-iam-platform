package io.agentiam.auth.oauth;

import static io.agentiam.auth.oauth.OAuthDriver.login;
import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jwt.SignedJWT;
import io.agentiam.auth.oauth.OAuthProperties.Clients;
import io.agentiam.auth.oauth.OAuthProperties.PublicClient;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.oauth2.server.authorization.client.JdbcRegisteredClientRepository;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.transaction.support.TransactionTemplate;
import tools.jackson.databind.json.JsonMapper;

/** 메타데이터, 공개 키, 등록된 client, 닫힌 경로. */
@OAuthTest
class OAuthEndpointsTest {

    @Autowired
    MockMvc mvc;

    @Autowired
    OAuthDriver oauth;

    @Autowired
    JsonMapper json;

    @Autowired
    OAuthClients clients;

    @Autowired
    OAuthProperties properties;

    @Autowired
    JdbcRegisteredClientRepository repository;

    @Autowired
    JdbcClient jdbc;

    @Autowired
    TransactionTemplate transaction;

    private String body(String path) throws Exception {
        var response = mvc.perform(get(path)).andReturn().getResponse();
        assertThat(response.getStatus()).isEqualTo(200);
        return response.getContentAsString();
    }

    @Test
    void 메타데이터에는_실제로_되는_것만_적는다() throws Exception {
        var metadata = json.readTree(body("/.well-known/oauth-authorization-server"));

        assertThat(metadata.get("issuer").asString()).isEqualTo(OAuthDriver.ISSUER);
        assertThat(metadata.get("token_endpoint").asString()).isEqualTo(OAuthDriver.ISSUER + "/oauth2/token");
        assertThat(metadata.get("code_challenge_methods_supported").toString()).isEqualTo("[\"S256\"]");
        assertThat(metadata.get("grant_types_supported").toString())
                .isEqualTo("[\"authorization_code\",\"refresh_token\",\"client_credentials\","
                        + "\"urn:ietf:params:oauth:grant-type:token-exchange\"]");
        assertThat(metadata.get("token_endpoint_auth_methods_supported").toString())
                .isEqualTo("[\"none\",\"client_secret_basic\",\"private_key_jwt\"]");
        assertThat(metadata.get("scopes_supported").toString())
                .isEqualTo("[\"member:profile:update\",\"member:read\"]");
        for (var unsupported : List.of("introspection_endpoint", "registration_endpoint",
                "device_authorization_endpoint", "pushed_authorization_request_endpoint",
                "tls_client_certificate_bound_access_tokens", "dpop_signing_alg_values_supported")) {
            assertThat(metadata.has(unsupported)).as(unsupported).isFalse();
        }
    }

    @Test
    void 공개_키만_내보내고_key_ID는_thumbprint다() throws Exception {
        var keys = JWKSet.parse(body("/oauth2/jwks")).getKeys();

        assertThat(keys).hasSize(1);
        var key = keys.getFirst();
        assertThat(key.isPrivate()).isFalse();
        assertThat(key.getKeyID()).isEqualTo(key.computeThumbprint().toString());
        var token = SignedJWT.parse(oauth.connect(oauth.grants.member()).access());
        assertThat(token.getHeader().getKeyID()).isEqualTo(key.getKeyID());
        assertThat(token.getHeader().getAlgorithm().getName()).isEqualTo("RS256");
    }

    @ParameterizedTest
    @ValueSource(strings = {"/actuator/metrics", "/actuator/info", "/actuator", "/oauth2/introspect", "/oauth2/par",
            "/oauth2/device_authorization", "/oauth2/register", "/connect/register", "/error", "/anything"})
    void 맡지_않은_경로는_로그인했어도_닫혀_있다(String path) throws Exception {
        var session = login(oauth.grants.member());

        assertThat(mvc.perform(get(path).session(session)).andReturn().getResponse().getStatus()).isEqualTo(403);
        assertThat(mvc.perform(post(path).session(session)).andReturn().getResponse().getStatus()).isEqualTo(403);
    }

    @Test
    void health는_열려_있다() throws Exception {
        assertThat(body("/actuator/health")).contains("UP");
        assertThat(body("/actuator/health/readiness")).contains("UP");
    }

    @Test
    void 브라우저_session은_client_인증을_대신하지_못한다() throws Exception {
        var session = login(oauth.grants.member());

        for (var path : List.of("/oauth2/token", "/oauth2/revoke")) {
            var response = mvc.perform(post(path).session(session).param("grant_type", "client_credentials")
                    .param("scope", "policy:check").param("token", "any")).andReturn().getResponse();
            assertThat(response.getStatus()).isBetween(400, 401);
            assertThat(response.getContentAsString()).doesNotContain("access_token");
        }
        assertThat(mvc.perform(post("/oauth2/token")).andReturn().getResponse().getStatus()).isEqualTo(401);
    }

    @Test
    void 다시_뜨면_바뀐_설정이_같은_행에_반영된다() throws Exception {
        var member = oauth.grants.member();
        var delegation = oauth.delegationOf(oauth.connect(member));
        var id = repository.findByClientId("claude-code").getId();
        var moved = "http://localhost:9999/moved";
        try {
            start(new Clients(new PublicClient(List.of(moved)), new PublicClient(List.of()),
                    properties.clients().svcMcp(), properties.clients().svcMember()));

            assertThat(repository.findByClientId("claude-code").getId()).isEqualTo(id);
            assertThat(repository.findByClientId("claude-code").getRedirectUris()).containsExactly(moved);
            assertThat(repository.findByClientId("web")).isNull();
            assertThat(jdbc.sql("SELECT count(*) FROM oauth2_registered_client WHERE client_id IN "
                    + "('claude-code', 'web', 'svc-mcp', 'svc-member')").query(Integer.class).single()).isEqualTo(3);
            assertThat(oauth.authorize(login(member), OAuthDriver.request()).getStatus()).isEqualTo(400);
            oauth.grants.assertActive(delegation);
        } finally {
            clients.afterSingletonsInstantiated();
        }
        assertThat(repository.findByClientId("web")).isNotNull();
    }

    private void start(Clients changed) {
        new OAuthClients(new OAuthProperties(properties.issuer(), properties.mcpResource(),
                properties.memberResource(), properties.clockSkew(), properties.ttl(), properties.signingKey(),
                changed), repository, jdbc, transaction).afterSingletonsInstantiated();
    }
}
