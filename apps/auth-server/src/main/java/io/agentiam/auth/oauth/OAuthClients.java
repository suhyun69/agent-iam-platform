package io.agentiam.auth.oauth;

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import io.agentiam.security.Audiences;
import io.agentiam.security.Scopes;
import io.agentiam.security.ServiceClients;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.text.ParseException;
import java.time.Duration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;
import org.springframework.beans.factory.SmartInitializingSingleton;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.crypto.factory.PasswordEncoderFactories;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwtClaimNames;
import org.springframework.security.oauth2.jwt.JwtClaimValidator;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtTimestampValidator;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.server.authorization.client.JdbcRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings;
import org.springframework.stereotype.Component;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * 등록된 OAuth client. 설정이 원본이고, 뜰 때마다 DB의 행을 설정에 맞춘다.
 *
 * <p>client 이름은 우리가 등록한 이름일 뿐이다. 그 client를 쓰는 agent의 신원이 아니다.
 */
@Component
class OAuthClients implements SmartInitializingSingleton {

    static final String CLAUDE_CODE = "claude-code";
    static final String WEB = "web";

    /** 서비스가 자기 이름으로 받는 scope. 등록된 나머지는 토큰 교환에만 쓴다. */
    private static final Set<String> SERVICE_SCOPES = Set.of(Scopes.POLICY_CHECK, Scopes.DELEGATION_READ);

    private final OAuthProperties properties;
    private final JdbcRegisteredClientRepository repository;
    private final JdbcClient jdbc;
    private final TransactionTemplate transaction;
    /** 회원의 비밀번호를 다루는 bean과 섞이지 않게 따로 둔다. */
    private final PasswordEncoder secrets = PasswordEncoderFactories.createDelegatingPasswordEncoder();
    private final Map<String, JwtDecoder> assertions = new HashMap<>();

    OAuthClients(OAuthProperties properties, JdbcRegisteredClientRepository repository, JdbcClient jdbc,
            TransactionTemplate transaction) {
        this.properties = properties;
        this.repository = repository;
        this.jdbc = jdbc;
        this.transaction = transaction;
        if (properties.clients().claudeCode().redirectUris().isEmpty()) {
            throw new IllegalStateException("claude-code의 redirect URI가 없다. CLAUDE_CODE_REDIRECT_URIS를 설정한다");
        }
        readKeys(ServiceClients.MCP, properties.clients().svcMcp());
        readKeys(ServiceClients.MEMBER, properties.clients().svcMember());
    }

    PasswordEncoder secrets() {
        return secrets;
    }

    /** 웹 client에는 연결과 위임을 만들지 않는다. 나머지 public client는 모두 위임이 있어야 한다. */
    static boolean isWeb(RegisteredClient client) {
        return client.getClientId().equals(WEB);
    }

    static boolean isPublic(RegisteredClient client) {
        return client.getClientAuthenticationMethods().contains(ClientAuthenticationMethod.NONE);
    }

    static Set<String> serviceScopes(RegisteredClient client) {
        return client.getScopes().stream().filter(SERVICE_SCOPES::contains)
                .collect(Collectors.toUnmodifiableSet());
    }

    /** 이 client의 토큰을 받는 서버. client마다 하나뿐이라, 다른 {@code resource}를 요청하면 거절한다. */
    String resource(RegisteredClient client) {
        if (!isPublic(client)) {
            return Audiences.AUTH_SERVER;
        }
        return isWeb(client) ? properties.memberResource() : properties.mcpResource();
    }

    /** 서비스가 개인 키로 서명한 client assertion을 확인한다. */
    JwtDecoder assertionDecoder(RegisteredClient client) {
        var decoder = assertions.get(client.getClientId());
        if (decoder == null) {
            throw new OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_CLIENT);
        }
        return decoder;
    }

    /** 요청을 받기 전에 끝난다. 여러 대가 함께 떠도 한 번에 하나씩 맞춘다. */
    @Override
    public void afterSingletonsInstantiated() {
        transaction.executeWithoutResult(status -> {
            jdbc.sql("LOCK TABLE oauth2_registered_client IN SHARE ROW EXCLUSIVE MODE").update();
            var clients = properties.clients();
            var ttl = properties.ttl();
            save(delegated(CLAUDE_CODE, "Claude Code", clients.claudeCode().redirectUris()));
            if (clients.web().redirectUris().isEmpty()) {
                jdbc.sql("DELETE FROM oauth2_registered_client WHERE client_id = ?").param(WEB).update();
            } else {
                save(publicClient(WEB, "회원 웹", clients.web().redirectUris(), ttl.webToken()));
            }
            save(service(ServiceClients.MCP, clients.svcMcp())
                    .authorizationGrantType(AuthorizationGrantType.TOKEN_EXCHANGE)
                    .scopes(scopes -> scopes.addAll(Scopes.ALL))
                    .scope(Scopes.DELEGATION_READ));
            save(service(ServiceClients.MEMBER, clients.svcMember()).scope(Scopes.POLICY_CHECK));
        });
    }

    private RegisteredClient.Builder delegated(String clientId, String name, List<String> redirectUris) {
        return publicClient(clientId, name, redirectUris, properties.ttl().mcpToken())
                .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN);
    }

    private RegisteredClient.Builder publicClient(
            String clientId, String name, List<String> redirectUris, Duration tokenTtl) {
        return client(clientId, name, tokenTtl)
                .clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUris(uris -> uris.addAll(redirectUris))
                .scopes(scopes -> scopes.addAll(Scopes.ALL))
                .clientSettings(ClientSettings.builder().requireProofKey(true).requireAuthorizationConsent(true)
                        .build());
    }

    private RegisteredClient.Builder service(String clientId, OAuthProperties.ServiceClient settings) {
        var client = client(clientId, clientId, properties.ttl().serviceToken())
                .authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS);
        return settings.usesSecret()
                ? client.clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                        .clientSecret(secrets.encode(settings.secret()))
                : client.clientAuthenticationMethod(ClientAuthenticationMethod.PRIVATE_KEY_JWT)
                        .clientSettings(ClientSettings.builder()
                                .tokenEndpointAuthenticationSigningAlgorithm(SignatureAlgorithm.RS256).build());
    }

    /** 연결이 이 ID를 가리키므로 이미 등록된 client의 ID는 바꾸지 않는다. */
    private RegisteredClient.Builder client(String clientId, String name, Duration tokenTtl) {
        var id = jdbc.sql("SELECT id FROM oauth2_registered_client WHERE client_id = ?")
                .param(clientId).query(String.class).optional()
                .orElseGet(() -> UUID.nameUUIDFromBytes(clientId.getBytes(StandardCharsets.UTF_8)).toString());
        return RegisteredClient.withId(id).clientId(clientId).clientName(name)
                .tokenSettings(TokenSettings.builder()
                        .accessTokenTimeToLive(tokenTtl)
                        .authorizationCodeTimeToLive(properties.ttl().authorizationCode())
                        .refreshTokenTimeToLive(properties.ttl().delegation())
                        .reuseRefreshTokens(false).build());
    }

    private void save(RegisteredClient.Builder client) {
        repository.save(client.build());
    }

    private void readKeys(String clientId, OAuthProperties.ServiceClient settings) {
        if (!settings.hasOneCredential()) {
            throw new IllegalStateException(clientId + "에는 secret과 jwk-set-file 중 하나만 설정한다");
        }
        if (settings.usesSecret()) {
            return;
        }
        try {
            var keys = JWKSet.load(settings.keys().toFile()).toPublicJWKSet();
            if (keys.isEmpty()) {
                throw new IllegalStateException(clientId + "의 공개 키가 없다: " + settings.keys());
            }
            var decoder = NimbusJwtDecoder.withJwkSource(new ImmutableJWKSet<>(keys))
                    .jwsAlgorithm(SignatureAlgorithm.RS256).build();
            decoder.setJwtValidator(new DelegatingOAuth2TokenValidator<>(
                    new JwtTimestampValidator(properties.clockSkew()),
                    new JwtClaimValidator<>(JwtClaimNames.EXP, exp -> exp != null),
                    new JwtClaimValidator<>(JwtClaimNames.ISS, clientId::equals),
                    new JwtClaimValidator<>(JwtClaimNames.SUB, clientId::equals),
                    new JwtClaimValidator<>(JwtClaimNames.AUD, List.of(properties.issuer())::equals)));
            assertions.put(clientId, decoder);
        } catch (IOException | ParseException e) {
            throw new IllegalStateException(clientId + "의 공개 키를 읽을 수 없다: " + settings.keys(), e);
        }
    }
}
