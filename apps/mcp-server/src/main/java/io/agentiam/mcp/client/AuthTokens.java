package io.agentiam.mcp.client;

import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.RSAKey;
import io.agentiam.api.ErrorCode;
import io.agentiam.security.Scopes;
import io.agentiam.security.TokenKind;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.RSAPublicKeySpec;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Set;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.client.ClientHttpRequestFactory;
import org.springframework.http.converter.FormHttpMessageConverter;
import org.springframework.security.converter.RsaKeyConverters;
import org.springframework.security.oauth2.client.AuthorizedClientServiceOAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.ClientCredentialsOAuth2AuthorizedClientProvider;
import org.springframework.security.oauth2.client.InMemoryOAuth2AuthorizedClientService;
import org.springframework.security.oauth2.client.OAuth2AuthorizeRequest;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientService;
import org.springframework.security.oauth2.client.endpoint.AbstractOAuth2AuthorizationGrantRequest;
import org.springframework.security.oauth2.client.endpoint.AbstractRestClientOAuth2AccessTokenResponseClient;
import org.springframework.security.oauth2.client.endpoint.NimbusJwtClientAuthenticationParametersConverter;
import org.springframework.security.oauth2.client.endpoint.RestClientClientCredentialsTokenResponseClient;
import org.springframework.security.oauth2.client.endpoint.RestClientTokenExchangeTokenResponseClient;
import org.springframework.security.oauth2.client.endpoint.TokenExchangeGrantRequest;
import org.springframework.security.oauth2.client.http.OAuth2ErrorResponseErrorHandler;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.InMemoryClientRegistrationRepository;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.core.OAuth2AuthorizationException;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.security.oauth2.core.http.converter.OAuth2AccessTokenResponseHttpMessageConverter;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.stereotype.Component;
import org.springframework.web.client.HttpClientErrorException;
import org.springframework.web.client.RestClient;

/**
 * Auth의 {@code /oauth2/token}에서 받는 두 토큰. {@code svc-mcp}로 인증하며, 개발은 secret, 운영은
 * {@code private_key_jwt}를 쓴다(A4).
 *
 * <ul>
 * <li>SERVICE 토큰: 회원의 신원이 아니므로 만료 직전까지 다시 쓴다.
 * <li>INTERNAL 토큰: 한 요청에만 쓴다. 저장하지 않는다.
 * </ul>
 */
@Component
class AuthTokens {

    private static final String REGISTRATION = "auth-server";
    /** 두 서버의 시계 오차와, 교환에 필요한 최소 수명 1초. */
    private static final Duration EXPIRY_MARGIN = TokenKind.CLOCK_SKEW.plusSeconds(1);

    private final McpProperties properties;
    private final RestClientTokenExchangeTokenResponseClient exchangeClient;
    private final AuthorizedClientServiceOAuth2AuthorizedClientManager serviceTokens;
    private final OAuth2AuthorizedClientService savedServiceToken;

    AuthTokens(McpProperties properties, RestClient.Builder builder, ClientHttpRequestFactory backendRequestFactory) {
        this.properties = properties;
        var client = properties.serviceClient();
        var key = client.usesPrivateKey() ? readKey(client.privateKeyPath()) : null;
        var errors = new OAuth2ErrorResponseErrorHandler();
        var http = builder.clone()
                .requestFactory(backendRequestFactory)
                .configureMessageConverters(converters -> converters
                        .addCustomConverter(new FormHttpMessageConverter())
                        .addCustomConverter(new OAuth2AccessTokenResponseHttpMessageConverter()))
                .defaultStatusHandler(HttpStatusCode::isError, (request, response) ->
                        errors.handleError(request.getURI(), request.getMethod(), response))
                .build();

        exchangeClient = configure(new RestClientTokenExchangeTokenResponseClient(), http, key);
        exchangeClient.setParametersCustomizer(parameters -> {
            parameters.set(OAuth2ParameterNames.RESOURCE, properties.memberResource());
            parameters.remove(OAuth2ParameterNames.REQUESTED_TOKEN_TYPE); // 계약에 없다. 언제나 access token을 받는다.
        });

        var provider = new ClientCredentialsOAuth2AuthorizedClientProvider();
        provider.setAccessTokenResponseClient(
                configure(new RestClientClientCredentialsTokenResponseClient(), http, key));
        var registrations = new InMemoryClientRegistrationRepository(
                registration(AuthorizationGrantType.CLIENT_CREDENTIALS, Scopes.DELEGATION_READ));
        savedServiceToken = new InMemoryOAuth2AuthorizedClientService(registrations);
        serviceTokens = new AuthorizedClientServiceOAuth2AuthorizedClientManager(registrations, savedServiceToken);
        serviceTokens.setAuthorizedClientProvider(provider);
    }

    /** MCP 토큰을 이 scope 하나만 가진 INTERNAL 토큰으로 바꾼다. 부를 때마다 새로 받는다. */
    String exchange(Jwt mcpToken, String scope) {
        // Jwt를 그대로 넘기면 subject_token_type이 계약과 다른 jwt가 된다.
        var subject = new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, mcpToken.getTokenValue(),
                mcpToken.getIssuedAt(), mcpToken.getExpiresAt());
        try {
            var issued = exchangeClient.getTokenResponse(new TokenExchangeGrantRequest(
                    registration(AuthorizationGrantType.TOKEN_EXCHANGE, scope), subject, null)).getAccessToken();
            if (!issued.getScopes().equals(Set.of(scope))) {
                throw new BackendException(ErrorCode.INTERNAL_ERROR, "토큰 교환: 요청과 다른 scope를 받았다");
            }
            return issued.getTokenValue();
        } catch (OAuth2AuthorizationException e) {
            throw switch (e.getError().getErrorCode()) {
                case OAuth2ErrorCodes.INVALID_GRANT -> new BackendException(
                        nearExpiry(mcpToken) ? ErrorCode.UNAUTHENTICATED : ErrorCode.ACCESS_DENIED,
                        "토큰 교환: invalid_grant");
                case OAuth2ErrorCodes.INVALID_SCOPE ->
                        new BackendException(ErrorCode.INSUFFICIENT_SCOPE, "토큰 교환: invalid_scope");
                default -> failure("토큰 교환", e);
            };
        }
    }

    /**
     * Auth는 만료된 토큰과 끝난 위임에 같은 오류를 준다. 만료에 가까우면 위임이 끝났다고 단정하지 않는다. 위임이 실제로
     * 끝났어도 이 토큰은 곧 401을 받는다.
     */
    private static boolean nearExpiry(Jwt mcpToken) {
        return !Instant.now().plus(EXPIRY_MARGIN).isBefore(mcpToken.getExpiresAt());
    }

    /** {@code svc-mcp} 자신의 토큰. */
    String service() {
        try {
            var client = serviceTokens.authorize(OAuth2AuthorizeRequest.withClientRegistrationId(REGISTRATION)
                    .principal(properties.serviceClient().id()).build());
            if (client == null) {
                throw new BackendException(ErrorCode.POLICY_UNAVAILABLE, "서비스 토큰: 받지 못했다");
            }
            return client.getAccessToken().getTokenValue();
        } catch (OAuth2AuthorizationException e) {
            throw failure("서비스 토큰", e);
        }
    }

    void discardService() {
        savedServiceToken.removeAuthorizedClient(REGISTRATION, properties.serviceClient().id());
    }

    /** Auth가 우리 요청을 거절했으면 설정이 잘못된 것이고, 나머지는 결정을 받지 못한 것이다. */
    private static BackendException failure(String what, OAuth2AuthorizationException e) {
        var code = e.getError().getErrorCode();
        return switch (code) {
            case OAuth2ErrorCodes.INVALID_REQUEST, OAuth2ErrorCodes.INVALID_CLIENT, OAuth2ErrorCodes.INVALID_GRANT,
                    OAuth2ErrorCodes.INVALID_SCOPE, OAuth2ErrorCodes.UNAUTHORIZED_CLIENT,
                    OAuth2ErrorCodes.UNSUPPORTED_GRANT_TYPE, "invalid_target" ->
                    new BackendException(ErrorCode.INTERNAL_ERROR, what + ": " + code);
            default -> new BackendException(rejected(e) ? ErrorCode.INTERNAL_ERROR : ErrorCode.POLICY_UNAVAILABLE,
                    what + ": " + BackendException.kinds(e));
        };
    }

    private static boolean rejected(Throwable e) {
        for (var cause = e; cause != null; cause = cause.getCause()) {
            if (cause instanceof HttpClientErrorException) {
                return true;
            }
        }
        return false;
    }

    private ClientRegistration registration(AuthorizationGrantType grantType, String scope) {
        var client = properties.serviceClient();
        return ClientRegistration.withRegistrationId(REGISTRATION)
                .clientId(client.id())
                .clientSecret(client.secret())
                .clientAuthenticationMethod(client.usesPrivateKey()
                        ? ClientAuthenticationMethod.PRIVATE_KEY_JWT : ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .authorizationGrantType(grantType)
                .tokenUri(properties.authUrl() + "/oauth2/token")
                .scope(scope)
                .build();
    }

    private <R extends AbstractOAuth2AuthorizationGrantRequest,
            C extends AbstractRestClientOAuth2AccessTokenResponseClient<R>> C configure(
                    C client, RestClient http, JWK key) {
        client.setRestClient(http);
        if (key != null) {
            var assertion = new NimbusJwtClientAuthenticationParametersConverter<R>(ignored -> key);
            // 부르는 주소는 내부 주소라서 Auth가 아는 자기 이름과 다르다. 언제나 같은 issuer를 쓴다.
            assertion.setJwtClientAssertionCustomizer(
                    context -> context.getClaims().audience(List.of(properties.issuer())));
            client.addParametersConverter(assertion);
        }
        return client;
    }

    private static JWK readKey(Path file) {
        try (var pem = Files.newInputStream(file)) {
            if (!(RsaKeyConverters.pkcs8().convert(pem) instanceof RSAPrivateCrtKey key)) {
                throw new IllegalArgumentException("RSA 개인 키가 아니다: " + file);
            }
            var publicKey = (RSAPublicKey) KeyFactory.getInstance("RSA")
                    .generatePublic(new RSAPublicKeySpec(key.getModulus(), key.getPublicExponent()));
            return new RSAKey.Builder(publicKey).privateKey(key).build();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        } catch (GeneralSecurityException e) {
            throw new IllegalArgumentException("읽을 수 없는 개인 키: " + file, e);
        }
    }
}
