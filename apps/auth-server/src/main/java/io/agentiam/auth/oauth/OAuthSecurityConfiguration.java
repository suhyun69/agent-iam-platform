package io.agentiam.auth.oauth;

import io.agentiam.auth.contract.LoginSessions;
import io.agentiam.auth.contract.TokenGrantExtension;
import io.agentiam.security.Scopes;
import jakarta.servlet.DispatcherType;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;
import java.util.function.UnaryOperator;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpMethod;
import org.springframework.jdbc.core.JdbcOperations;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.config.ObjectPostProcessor;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsent;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationServerMetadata;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationServerMetadataClaimNames;
import org.springframework.security.oauth2.server.authorization.authentication.ClientSecretAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.authentication.JwtClientAssertionAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationConsentAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationConsentAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientCredentialsAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientCredentialsAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2RefreshTokenAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2TokenRevocationAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.client.JdbcRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.security.oauth2.server.authorization.web.authentication.ClientSecretBasicAuthenticationConverter;
import org.springframework.security.oauth2.server.authorization.web.authentication.JwtClientAssertionAuthenticationConverter;
import org.springframework.security.oauth2.server.authorization.web.authentication.OAuth2AuthorizationCodeAuthenticationConverter;
import org.springframework.security.oauth2.server.authorization.web.authentication.OAuth2ClientCredentialsAuthenticationConverter;
import org.springframework.security.oauth2.server.authorization.web.authentication.OAuth2RefreshTokenAuthenticationConverter;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.AuthenticationConverter;
import org.springframework.security.web.authentication.LoginUrlAuthenticationEntryPoint;
import org.springframework.security.web.context.SecurityContextHolderFilter;
import org.springframework.security.web.csrf.CsrfFilter;
import org.springframework.security.web.header.writers.ReferrerPolicyHeaderWriter.ReferrerPolicy;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.matcher.OrRequestMatcher;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * OAuth endpoint와 나머지 경로의 보안.
 *
 * <p>라이브러리는 우리가 쓰지 않는 grant와 인증 방식도 기본으로 켠다. 더하지 않고 목록을 통째로 바꿔, 여기 적은 것만
 * 남긴다. 기본 provider가 남아 있으면 우리가 거절한 요청을 다시 처리한다.
 */
@Configuration(proxyBeanMethods = false)
@EnableConfigurationProperties(OAuthProperties.class)
class OAuthSecurityConfiguration {

    static final String AUTHORIZE = "/oauth2/authorize";
    static final String TOKEN = "/oauth2/token";
    static final String REVOKE = "/oauth2/revoke";
    static final String JWKS = "/oauth2/jwks";
    static final String METADATA = "/.well-known/oauth-authorization-server";
    private static final String LOGIN = "/login"; // 2-3이 만든다

    /** grant 하나를 처리하는 변환기와 provider. */
    private record Grant(AuthenticationConverter converter, AuthenticationProvider provider) {
    }

    @Bean
    JdbcRegisteredClientRepository registeredClientRepository(JdbcOperations jdbc) {
        return new JdbcRegisteredClientRepository(jdbc);
    }

    @Bean
    AuthorizationStore authorizationStore(JdbcOperations jdbc, JdbcRegisteredClientRepository clients,
            TransactionTemplate transaction) {
        return new AuthorizationStore(jdbc, clients, transaction);
    }

    @Bean
    AuthorizationServerSettings authorizationServerSettings(OAuthProperties properties) {
        return AuthorizationServerSettings.builder().issuer(properties.issuer())
                .authorizationEndpoint(AUTHORIZE).tokenEndpoint(TOKEN)
                .tokenRevocationEndpoint(REVOKE).jwkSetEndpoint(JWKS).build();
    }

    /** 이전 동의를 저장하지 않는다. 언제나 없다고 답하므로 연결할 때마다 다시 묻는다. */
    @Bean
    OAuth2AuthorizationConsentService noRememberedConsent() {
        return new OAuth2AuthorizationConsentService() {

            @Override
            public void save(OAuth2AuthorizationConsent consent) {
            }

            @Override
            public void remove(OAuth2AuthorizationConsent consent) {
            }

            @Override
            public OAuth2AuthorizationConsent findById(String registeredClientId, String principalName) {
                return null;
            }
        };
    }

    /** 여기 없는 라이브러리 endpoint(introspection, PAR, device 등)는 마지막 체인이 거절한다. */
    @Bean
    @Order(2)
    SecurityFilterChain oauthSecurity(HttpSecurity http, OAuthClients clients, AuthorizationStore store,
            JdbcRegisteredClientRepository repository, PublicClientAuthentication publicClients,
            ConsentDecision consent, AuthorizationCodeGrant codes, RefreshTokenGrant refreshTokens,
            TokenIssuer issuer, TokenRevocation revocation, Grants checks, LoginSessions logins,
            List<TokenGrantExtension> extensions) throws Exception {
        var grants = grants(codes, refreshTokens, clientCredentials(store, issuer, checks), extensions);
        var rules = new AuthorizationRequestRules(clients);
        var paths = PathPatternRequestMatcher.withDefaults();
        var browser = new OrRequestMatcher(paths.matcher(AUTHORIZE), paths.matcher(ConsentController.PATH));
        var pages = new OrRequestMatcher(
                paths.matcher(HttpMethod.GET, AUTHORIZE), paths.matcher(HttpMethod.GET, ConsentController.PATH));
        return http
                .addFilterAfter(new StaleLoginFilter(logins, pages), SecurityContextHolderFilter.class)
                .securityMatcher(AUTHORIZE, ConsentController.PATH, TOKEN, REVOKE, JWKS, METADATA)
                .oauth2AuthorizationServer(server -> server
                        .clientAuthentication(authentication -> authentication
                                .authenticationConverters(list -> replace(list, List.of(
                                        new JwtClientAssertionAuthenticationConverter(),
                                        new ClientSecretBasicAuthenticationConverter(),
                                        publicClients::convert)))
                                .authenticationProviders(list -> replace(list, List.of(
                                        assertions(repository, store, clients),
                                        secrets(repository, store, clients),
                                        provider(OAuth2ClientAuthenticationToken.class,
                                                publicClients::authenticate)))))
                        .authorizationEndpoint(endpoint -> endpoint
                                .consentPage(ConsentController.PATH)
                                .authorizationRequestConverter(rules)
                                .authorizationCodeRequestAuthenticationValidator(rules)
                                .authenticationProviders(list -> list.replaceAll(provider ->
                                        provider instanceof OAuth2AuthorizationConsentAuthenticationProvider
                                                ? provider(OAuth2AuthorizationConsentAuthenticationToken.class,
                                                        consent::authenticate)
                                                : provider)))
                        .tokenEndpoint(endpoint -> endpoint
                                .accessTokenRequestConverters(list -> replace(list,
                                        grants.values().stream().map(Grant::converter).toList()))
                                .authenticationProviders(list -> replace(list,
                                        grants.values().stream().map(Grant::provider).toList())))
                        .tokenRevocationEndpoint(endpoint -> endpoint
                                .authenticationProviders(list -> replace(list, List.of(
                                        provider(OAuth2TokenRevocationAuthenticationToken.class,
                                                revocation::authenticate)))))
                        .authorizationServerMetadataEndpoint(endpoint -> endpoint
                                .authorizationServerMetadataCustomizer(metadata ->
                                        describe(metadata, grants.keySet().stream()
                                                .map(AuthorizationGrantType::getValue).toList()))))
                // 라이브러리는 자기 endpoint의 CSRF 검사를 모두 끈다. 동의는 session으로 하므로 다시 켠다.
                .csrf(csrf -> csrf.withObjectPostProcessor(new ObjectPostProcessor<CsrfFilter>() {
                    @Override
                    public <O extends CsrfFilter> O postProcess(O filter) {
                        filter.setRequireCsrfProtectionMatcher(paths.matcher(HttpMethod.POST, AUTHORIZE));
                        return filter;
                    }
                }))
                .headers(headers -> headers
                        .contentSecurityPolicy(csp -> csp.policyDirectives("default-src 'none'; "
                                + "style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'"))
                        .referrerPolicy(referrer -> referrer.policy(ReferrerPolicy.NO_REFERRER)))
                .exceptionHandling(errors -> errors
                        .defaultAuthenticationEntryPointFor(new LoginUrlAuthenticationEntryPoint(LOGIN), browser))
                .authorizeHttpRequests(requests -> requests.anyRequest().authenticated())
                .build();
    }

    /** 앞의 체인이 맡지 않은 모든 경로. health만 연다. */
    @Bean
    @Order(4)
    SecurityFilterChain everythingElse(HttpSecurity http) throws Exception {
        return http
                .csrf(AbstractHttpConfigurer::disable) // session을 쓰지 않는다
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .authorizeHttpRequests(requests -> requests
                        .dispatcherTypeMatchers(DispatcherType.ERROR).permitAll() // 다른 체인의 오류 응답
                        .requestMatchers(HttpMethod.GET, "/actuator/health/**").permitAll()
                        .anyRequest().denyAll())
                .build();
    }

    /** 토큰 교환은 확장이 있을 때만 된다. 라이브러리의 기본 구현은 쓰지 않는다. */
    private static Map<AuthorizationGrantType, Grant> grants(AuthorizationCodeGrant codes,
            RefreshTokenGrant refreshTokens, AuthenticationProvider clientCredentials,
            List<TokenGrantExtension> extensions) {
        var grants = new LinkedHashMap<AuthorizationGrantType, Grant>();
        grants.put(AuthorizationGrantType.AUTHORIZATION_CODE,
                new Grant(new OAuth2AuthorizationCodeAuthenticationConverter(),
                        provider(OAuth2AuthorizationCodeAuthenticationToken.class, codes::authenticate)));
        grants.put(AuthorizationGrantType.REFRESH_TOKEN,
                new Grant(new OAuth2RefreshTokenAuthenticationConverter(),
                        provider(OAuth2RefreshTokenAuthenticationToken.class, refreshTokens::authenticate)));
        grants.put(AuthorizationGrantType.CLIENT_CREDENTIALS,
                new Grant(new OAuth2ClientCredentialsAuthenticationConverter(), clientCredentials));
        extensions.forEach(extension ->
                grants.put(extension.grantType(), new Grant(extension.converter(), extension.provider())));
        return grants;
    }

    private static AuthenticationProvider clientCredentials(
            AuthorizationStore store, TokenIssuer issuer, Grants checks) {
        var provider = new OAuth2ClientCredentialsAuthenticationProvider(store, issuer.generator());
        // 라이브러리의 기본 검사는 토큰 교환에만 쓰는 scope도 허락한다. scope는 TokenIssuer가 확인한다.
        provider.setAuthenticationValidator(context -> {
            OAuth2ClientCredentialsAuthenticationToken request = context.getAuthentication();
            checks.requireSameResource(request.getAdditionalParameters(), context.getRegisteredClient());
        });
        return provider;
    }

    private static AuthenticationProvider assertions(
            JdbcRegisteredClientRepository repository, AuthorizationStore store, OAuthClients clients) {
        var provider = new JwtClientAssertionAuthenticationProvider(repository, store);
        provider.setJwtDecoderFactory(clients::assertionDecoder);
        return provider;
    }

    private static AuthenticationProvider secrets(
            JdbcRegisteredClientRepository repository, AuthorizationStore store, OAuthClients clients) {
        var provider = new ClientSecretAuthenticationProvider(repository, store);
        provider.setPasswordEncoder(clients.secrets());
        return provider;
    }

    /** 실제로 되는 것만 알린다. 라이브러리는 introspection, mTLS, DPoP, 토큰 교환도 된다고 적는다. */
    private static void describe(OAuth2AuthorizationServerMetadata.Builder metadata, List<String> grantTypes) {
        var methods = List.of(ClientAuthenticationMethod.NONE.getValue(),
                ClientAuthenticationMethod.CLIENT_SECRET_BASIC.getValue(),
                ClientAuthenticationMethod.PRIVATE_KEY_JWT.getValue());
        metadata.claims(claims -> {
            claims.remove(OAuth2AuthorizationServerMetadataClaimNames.INTROSPECTION_ENDPOINT);
            claims.remove(OAuth2AuthorizationServerMetadataClaimNames.INTROSPECTION_ENDPOINT_AUTH_METHODS_SUPPORTED);
            claims.remove(OAuth2AuthorizationServerMetadataClaimNames.TLS_CLIENT_CERTIFICATE_BOUND_ACCESS_TOKENS);
            claims.remove(OAuth2AuthorizationServerMetadataClaimNames.DPOP_SIGNING_ALG_VALUES_SUPPORTED);
            claims.put(OAuth2AuthorizationServerMetadataClaimNames.GRANT_TYPES_SUPPORTED, grantTypes);
            claims.put(OAuth2AuthorizationServerMetadataClaimNames.TOKEN_ENDPOINT_AUTH_METHODS_SUPPORTED, methods);
            claims.put(OAuth2AuthorizationServerMetadataClaimNames.REVOCATION_ENDPOINT_AUTH_METHODS_SUPPORTED, methods);
            claims.put(OAuth2AuthorizationServerMetadataClaimNames.SCOPES_SUPPORTED,
                    new ArrayList<>(new TreeSet<>(Scopes.ALL)));
        });
    }

    /**
     * bean으로 만들지 않고 여기서만 감싼다. provider bean이 있으면 로그인에 쓰는 AuthenticationManager의 구성이 달라진다.
     */
    private static AuthenticationProvider provider(
            Class<? extends Authentication> type, UnaryOperator<Authentication> handler) {
        return new AuthenticationProvider() {

            @Override
            public Authentication authenticate(Authentication authentication) {
                return handler.apply(authentication);
            }

            @Override
            public boolean supports(Class<?> authentication) {
                return type.isAssignableFrom(authentication);
            }
        };
    }

    private static <T> void replace(List<T> defaults, List<? extends T> ours) {
        defaults.clear();
        defaults.addAll(ours);
    }
}
