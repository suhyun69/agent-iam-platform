package io.agentiam.member.authorization;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jwt.SignedJWT;
import io.agentiam.member.config.FakeAuth;
import io.agentiam.member.config.MemberProperties;
import io.agentiam.member.config.MemberProperties.Policy;
import io.agentiam.member.config.MemberProperties.ServiceClient;
import io.agentiam.test.StubServer;
import io.agentiam.test.TestTokens;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Arrays;
import java.util.Base64;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class ServiceTokensTest {

    @TempDir
    Path dir;

    /** 운영 방식(A4). */
    @Test
    void privateKeyJwtIsSignedForTheIssuer() throws Exception {
        var key = new TestTokens().key();
        var pem = dir.resolve("key.pem");
        Files.writeString(pem, "-----BEGIN PRIVATE KEY-----\n"
                + Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII))
                        .encodeToString(key.toPrivateKey().getEncoded())
                + "\n-----END PRIVATE KEY-----\n");

        try (var auth = new StubServer(request -> FakeAuth.serviceToken())) {
            var properties = properties(auth.url(), new ServiceClient("svc-member", "", pem.toString()));
            assertThat(new ServiceTokens(properties, new AuthHttp(properties)).get()).isNotBlank();

            var request = auth.requests().getFirst();
            assertThat(request.path()).isEqualTo("/oauth2/token");
            assertThat(request.header("Authorization")).isNull();
            var form = Arrays.stream(request.body().split("&")).map(pair -> pair.split("=", 2)).collect(
                    Collectors.toMap(pair -> pair[0], pair -> URLDecoder.decode(pair[1], StandardCharsets.UTF_8)));
            assertThat(form).containsEntry("grant_type", "client_credentials").containsEntry("scope", "policy:check")
                    .containsEntry("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
                    .doesNotContainKey("client_secret");
            var assertion = SignedJWT.parse(form.get("client_assertion"));
            assertThat(assertion.verify(new RSASSAVerifier(key.toRSAPublicKey()))).isTrue();
            assertThat(assertion.getJWTClaimsSet().getAudience()).containsExactly(TestTokens.ISSUER);
            assertThat(assertion.getJWTClaimsSet().getIssuer()).isEqualTo("svc-member");
            assertThat(assertion.getJWTClaimsSet().getSubject()).isEqualTo("svc-member");
            assertThat(assertion.getJWTClaimsSet().getExpirationTime()).isNotNull();
        }
    }

    @Test
    void exactlyOneCredentialIsRequired() {
        assertThatThrownBy(() -> new ServiceClient("svc-member", "", "")).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new ServiceClient("svc-member", "secret", "key.pem"))
                .isInstanceOf(IllegalArgumentException.class);
        assertThat(new ServiceClient("svc-member", "hidden", "").toString()).doesNotContain("hidden");
    }

    private static MemberProperties properties(String url, ServiceClient client) {
        var second = Duration.ofSeconds(1);
        return new MemberProperties(TestTokens.ISSUER, "urn:service:member-api", url + "/oauth2/jwks",
                new Policy(url, second, second, second), client);
    }
}
