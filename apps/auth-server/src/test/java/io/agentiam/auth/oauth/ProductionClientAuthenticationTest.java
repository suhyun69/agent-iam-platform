package io.agentiam.auth.oauth;

import static io.agentiam.auth.oauth.WebAndServiceTokenTest.service;
import static org.assertj.core.api.Assertions.assertThat;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import io.agentiam.auth.contract.TokenGrantExtension;
import io.agentiam.auth.oauth.OAuthProperties.Clients;
import io.agentiam.auth.oauth.OAuthProperties.ServiceClient;
import io.agentiam.security.Audiences;
import io.agentiam.security.TokenKind;
import io.agentiam.test.TestTokens;
import java.nio.file.Files;
import java.time.Instant;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.server.authorization.client.JdbcRegisteredClientRepository;
import org.springframework.security.web.authentication.AuthenticationConverter;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.transaction.support.TransactionTemplate;

/** 운영처럼 서비스를 개인 키로 인증하고(A4), 토큰 교환 확장을 끼운다. */
@OAuthTest
@Import(ProductionClientAuthenticationTest.Exchange.class)
class ProductionClientAuthenticationTest {

    static final RSAKey KEY = new TestTokens().key();

    @DynamicPropertySource
    static void keyFile(DynamicPropertyRegistry registry) throws Exception {
        var file = Files.createTempFile("svc-mcp", ".json");
        file.toFile().deleteOnExit();
        Files.writeString(file, new JWKSet(KEY).toString());
        registry.add("agent-iam.clients.svc-mcp.jwk-set-file", file::toString);
        registry.add("agent-iam.clients.svc-mcp.secret", () -> "");
    }

    /** 불렸다는 것만 알리는 확장. */
    @TestConfiguration(proxyBeanMethods = false)
    static class Exchange {

        @Bean
        TokenGrantExtension exchange() {
            return new TokenGrantExtension() {

                @Override
                public AuthorizationGrantType grantType() {
                    return AuthorizationGrantType.TOKEN_EXCHANGE;
                }

                @Override
                public AuthenticationConverter converter() {
                    return request -> grantType().getValue().equals(request.getParameter("grant_type"))
                            ? new TestingAuthenticationToken("exchange", null) : null;
                }

                @Override
                public AuthenticationProvider provider() {
                    return new AuthenticationProvider() {

                        @Override
                        public Authentication authenticate(Authentication authentication) {
                            throw new OAuth2AuthenticationException("extension_called");
                        }

                        @Override
                        public boolean supports(Class<?> type) {
                            return TestingAuthenticationToken.class.isAssignableFrom(type);
                        }
                    };
                }
            };
        }
    }

    @Autowired
    OAuthDriver oauth;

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

    @BeforeEach
    void 이_앱의_설정으로_맞춘다() {
        clients.afterSingletonsInstantiated();
    }

    /** 다른 테스트가 같은 DB의 client를 쓴다. */
    @AfterEach
    void 로컬_설정으로_되돌린다() {
        var local = new Clients(properties.clients().claudeCode(), properties.clients().web(),
                new ServiceClient("local-only-svc-mcp", ""), properties.clients().svcMember());
        new OAuthClients(new OAuthProperties(properties.issuer(), properties.mcpResource(),
                properties.memberResource(), properties.clockSkew(), properties.ttl(), properties.signingKey(),
                local), repository, jdbc, transaction).afterSingletonsInstantiated();
    }

    private static Map<String, String> signed(Map<String, String> form, RSAKey key, String subject, String audience,
            Instant expiresAt) throws Exception {
        var jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(KEY.getKeyID()).build(),
                new JWTClaimsSet.Builder().issuer(subject).subject(subject).audience(audience)
                        .jwtID(UUID.randomUUID().toString()).expirationTime(Date.from(expiresAt)).build());
        jwt.sign(new RSASSASigner(key));
        var result = new HashMap<>(form);
        result.put("client_id", subject);
        result.put("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer");
        result.put("client_assertion", jwt.serialize());
        return result;
    }

    private static Map<String, String> signed(Map<String, String> form) throws Exception {
        return signed(form, KEY, "svc-mcp", OAuthDriver.ISSUER, Instant.now().plusSeconds(60));
    }

    @Test
    void 개인_키로_서명한_서비스에_토큰을_준다() throws Exception {
        var reply = oauth.token(signed(service("delegation:read")));

        assertThat(oauth.verify(reply.access(), TokenKind.SERVICE, Audiences.AUTH_SERVER).getSubject())
                .isEqualTo("svc-mcp");
    }

    @Test
    void 키나_이름이나_대상이나_기한이_틀린_assertion은_거절한다() throws Exception {
        var form = service("delegation:read");
        var later = Instant.now().plusSeconds(60);
        var otherKey = new TestTokens().key();

        oauth.token(signed(form, otherKey, "svc-mcp", OAuthDriver.ISSUER, later)).assertRejected("invalid_client");
        oauth.token(signed(form, KEY, "svc-member", OAuthDriver.ISSUER, later)).assertRejected("invalid_client");
        oauth.token(signed(form, KEY, "svc-mcp", "http://other.test", later)).assertRejected("invalid_client");
        oauth.token(signed(form, KEY, "svc-mcp", OAuthDriver.ISSUER, Instant.now().minusSeconds(60)))
                .assertRejected("invalid_client");
        oauth.token(form, "svc-mcp", "local-only-svc-mcp").assertRejected("invalid_client");
    }

    @Test
    void 토큰_교환은_확장이_맡는다() throws Exception {
        oauth.token(signed(Map.of("grant_type", "urn:ietf:params:oauth:grant-type:token-exchange")))
                .assertRejected("extension_called");
    }
}
