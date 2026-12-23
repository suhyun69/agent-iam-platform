package io.agentiam.mcp.client;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jwt.SignedJWT;
import com.sun.net.httpserver.HttpServer;
import io.agentiam.api.ErrorCode;
import io.agentiam.mcp.client.FakeBackends.Grant;
import io.agentiam.mcp.client.McpProperties.ServiceClient;
import io.agentiam.test.TestTokens;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.http.HttpMethod;
import org.springframework.web.client.RestClient;
import tools.jackson.databind.json.JsonMapper;

class AuthTokensTest {

    private static final String READ = "member:read";

    @TempDir
    Path dir;

    @Test
    void exchangeSendsExactlyTheContract() {
        var token = Grant.of(READ).token();
        var internal = tokens(new ServiceClient("svc-mcp", "secret", "")).exchange(token, READ);

        assertThat(FakeBackends.claims(internal)).containsEntry("scope", READ);
        var request = FakeBackends.exchanges(token).getFirst();
        assertThat(request.header("Authorization")).isEqualTo(
                "Basic " + Base64.getEncoder().encodeToString("svc-mcp:secret".getBytes(StandardCharsets.UTF_8)));
        assertThat(FakeBackends.form(request)).containsOnly(
                Map.entry("grant_type", "urn:ietf:params:oauth:grant-type:token-exchange"),
                Map.entry("subject_token", token.getTokenValue()),
                Map.entry("subject_token_type", "urn:ietf:params:oauth:token-type:access_token"),
                Map.entry("resource", "urn:service:member-api"),
                Map.entry("scope", READ));
    }

    /** 운영 방식(A4). 두 grant 모두 같은 키로 인증한다. */
    @Test
    void privateKeyJwtIsSignedForTheIssuer() throws Exception {
        var key = new TestTokens().key();
        var pem = dir.resolve("key.pem");
        Files.writeString(pem, "-----BEGIN PRIVATE KEY-----\n"
                + Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII))
                        .encodeToString(key.toPrivateKey().getEncoded())
                + "\n-----END PRIVATE KEY-----\n");
        var tokens = tokens(new ServiceClient("svc-mcp", "", pem.toString()));
        var token = Grant.of(READ).token();

        tokens.exchange(token, READ);
        tokens.service();

        var service = FakeBackends.authRequests(FakeBackends.TOKEN).getLast();
        assertThat(FakeBackends.form(service)).containsEntry("grant_type", "client_credentials")
                .containsEntry("scope", "delegation:read");
        for (var request : List.of(FakeBackends.exchanges(token).getFirst(), service)) {
            assertThat(request.header("Authorization")).isNull();
            var form = FakeBackends.form(request);
            assertThat(form).doesNotContainKey("client_secret")
                    .containsEntry("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer");
            var assertion = SignedJWT.parse(form.get("client_assertion"));
            assertThat(assertion.verify(new RSASSAVerifier(key.toRSAPublicKey()))).isTrue();
            assertThat(assertion.getJWTClaimsSet().getAudience()).containsExactly(TestTokens.ISSUER);
            assertThat(assertion.getJWTClaimsSet().getIssuer()).isEqualTo("svc-mcp");
            assertThat(assertion.getJWTClaimsSet().getSubject()).isEqualTo("svc-mcp");
            assertThat(assertion.getJWTClaimsSet().getExpirationTime()).isNotNull();
        }
    }

    /** 따라가면 토큰이 다른 곳으로 간다. */
    @Test
    void redirectsAreNotFollowed() throws Exception {
        var redirect = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        redirect.createContext("/", exchange -> {
            exchange.getResponseHeaders().add("Location", FakeBackends.memberUrl() + "/stolen");
            exchange.sendResponseHeaders(307, -1);
            exchange.close();
        });
        redirect.start();
        try {
            var url = "http://localhost:" + redirect.getAddress().getPort();
            var properties = properties(url, new ServiceClient("svc-mcp", "secret", ""));
            var factory = new ClientConfiguration().backendRequestFactory(properties);
            var token = Grant.of(READ).token();

            assertThatThrownBy(() -> new AuthTokens(properties, RestClient.builder(), factory).exchange(token, READ))
                    .isInstanceOfSatisfying(BackendException.class,
                            e -> assertThat(e.code()).isEqualTo(ErrorCode.POLICY_UNAVAILABLE));
            var reply = new BackendHttp(RestClient.builder(), factory, new JsonMapper())
                    .send(HttpMethod.GET, url, "token", null, more -> { });
            assertThat(reply.status()).isEqualTo(307);
            assertThat(FakeBackends.memberRequests()).noneMatch(request -> request.path().equals("/stolen"));
        } finally {
            redirect.stop(0);
        }
    }

    @Test
    void exactlyOneCredentialIsRequired() {
        assertThatThrownBy(() -> new ServiceClient("svc-mcp", "", "")).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new ServiceClient("svc-mcp", "secret", "key.pem"))
                .isInstanceOf(IllegalArgumentException.class);
        assertThat(new ServiceClient("svc-mcp", "hidden", "").toString()).doesNotContain("hidden");
    }

    private static AuthTokens tokens(ServiceClient client) {
        var properties = properties(FakeBackends.authUrl(), client);
        return new AuthTokens(properties, RestClient.builder(),
                new ClientConfiguration().backendRequestFactory(properties));
    }

    private static McpProperties properties(String auth, ServiceClient client) {
        var timeout = Duration.ofSeconds(2);
        return new McpProperties(TestTokens.ISSUER, TestTokens.MCP_RESOURCE, "urn:service:member-api",
                auth + "/oauth2/jwks", auth, FakeBackends.memberUrl(), timeout, timeout, client);
    }
}
