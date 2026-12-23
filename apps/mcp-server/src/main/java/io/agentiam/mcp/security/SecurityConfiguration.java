package io.agentiam.mcp.security;

import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.jwk.source.JWKSourceBuilder;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jose.util.DefaultResourceRetriever;
import io.agentiam.mcp.client.McpProperties;
import io.agentiam.security.Scopes;
import io.agentiam.security.TokenKind;
import io.agentiam.tla.TlaConstant;
import jakarta.servlet.DispatcherType;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.net.MalformedURLException;
import java.net.URI;
import java.time.Clock;
import java.time.Instant;
import java.util.List;
import org.springframework.ai.mcp.customizer.McpServerCustomizer;
import org.springframework.ai.mcp.server.webmvc.transport.WebMvcStatelessServerTransport;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.security.authentication.AuthenticationServiceException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.config.ObjectPostProcessor;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.jwt.JwtClaimNames;
import org.springframework.security.oauth2.jwt.JwtClaimValidator;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.server.resource.web.authentication.BearerTokenAuthenticationFilter;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.web.servlet.function.RouterFunction;
import org.springframework.web.servlet.function.RouterFunctions;
import org.springframework.web.servlet.function.ServerResponse;

/** {@code /mcp}는 HTTP 요청마다 MCP 토큰을 검증한다. 그 밖에는 metadata와 health만 연다. */
@Configuration(proxyBeanMethods = false)
class SecurityConfiguration {

    private static final String ENDPOINT = "/mcp";

    private final McpProperties properties;
    private final URI metadata;

    SecurityConfiguration(McpProperties properties) {
        this.properties = properties;
        // RFC 9728: well-known 경로는 자원 주소의 host와 path 사이에 들어간다.
        var resource = URI.create(properties.mcpResource());
        this.metadata = resource.resolve("/.well-known/oauth-protected-resource" + resource.getRawPath());
    }

    @Bean
    @Order(1)
    SecurityFilterChain mcp(HttpSecurity http) throws Exception {
        return stateless(http.securityMatcher(ENDPOINT, metadata.getRawPath()))
                .authorizeHttpRequests(requests -> requests.anyRequest().authenticated())
                .exceptionHandling(handling -> handling.authenticationEntryPoint(this::unauthenticated))
                .oauth2ResourceServer(server -> server
                        .authenticationEntryPoint(this::unauthenticated)
                        // metadata는 인증보다 앞에서 답한다.
                        .protectedResourceMetadata(resource -> resource.protectedResourceMetadataCustomizer(
                                claims -> claims
                                        .resource(properties.mcpResource())
                                        .authorizationServer(properties.issuer())
                                        .scopes(scopes -> scopes.addAll(Scopes.ALL.stream().sorted().toList()))
                                        .tlsClientCertificateBoundAccessTokens(false)))
                        .withObjectPostProcessor(new ObjectPostProcessor<BearerTokenAuthenticationFilter>() {
                            @Override
                            public <T extends BearerTokenAuthenticationFilter> T postProcess(T filter) {
                                // 기본 처리기는 공개 키를 못 받은 오류를 다시 던져 500으로 만든다.
                                filter.setAuthenticationFailureHandler(SecurityConfiguration.this::unauthenticated);
                                return filter;
                            }
                        })
                        .jwt(jwt -> jwt.decoder(decoder()).jwtAuthenticationConverter(token ->
                                UsernamePasswordAuthenticationToken.authenticated(
                                        McpCaller.of(token), null, List.of()))))
                .build();
    }

    @Bean
    @Order(2)
    SecurityFilterChain everythingElse(HttpSecurity http) throws Exception {
        return stateless(http)
                .authorizeHttpRequests(requests -> requests
                        .dispatcherTypeMatchers(DispatcherType.ERROR).permitAll()
                        .requestMatchers("/actuator/health", "/actuator/health/**").permitAll()
                        .anyRequest().denyAll())
                .exceptionHandling(handling -> handling
                        .authenticationEntryPoint((request, response, e) -> notFound(response))
                        .accessDeniedHandler((request, response, e) -> notFound(response)))
                .build();
    }

    /** 도구가 쓸 신원은 언제나 이 HTTP 요청의 토큰에서 나온다. {@code Mcp-Session-Id}는 읽지 않는다. */
    @Bean
    @TlaConstant("R02.IdentityFrom")
    McpServerCustomizer<WebMvcStatelessServerTransport.Builder> identityFromToken() {
        return transport -> transport.contextExtractor(request -> request.principal()
                .map(Authentication.class::cast)
                .map(Authentication::getPrincipal)
                .map(McpCaller.class::cast)
                .orElseThrow(() -> new IllegalStateException("인증하지 않은 요청이 도구에 닿았다"))
                .toContext());
    }

    /** session도 server가 먼저 보내는 stream도 없으므로 POST만 받는다. */
    @Bean
    @Order(Ordered.HIGHEST_PRECEDENCE)
    RouterFunction<ServerResponse> onlyPost() {
        return RouterFunctions.route()
                .route(request -> request.path().equals(ENDPOINT) && !request.method().equals(HttpMethod.POST),
                        request -> ServerResponse.status(HttpStatus.METHOD_NOT_ALLOWED).allow(HttpMethod.POST).build())
                .build();
    }

    private static HttpSecurity stateless(HttpSecurity http) throws Exception {
        return http
                .csrf(AbstractHttpConfigurer::disable) // 쿠키를 쓰지 않는다.
                .logout(AbstractHttpConfigurer::disable)
                .requestCache(AbstractHttpConfigurer::disable)
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS));
    }

    private JwtDecoder decoder() {
        var decoder = NimbusJwtDecoder.withJwkSource(authKeys())
                // 종류는 typ 헤더가 아니라 TokenKind가 claim으로 확인한다.
                .jwtProcessorCustomizer(processor -> processor.setJWSTypeVerifier((type, context) -> { }))
                .build();
        decoder.setJwtValidator(new DelegatingOAuth2TokenValidator<>(
                TokenKind.MCP.validator(properties.issuer(), properties.mcpResource(), Clock.systemUTC()),
                // 만료된 토큰은 교환할 수 없다(R06). 도구 오류 대신 401을 주어 client가 갱신하게 한다. nbf의 오차는 그대로 둔다.
                new JwtClaimValidator<Instant>(JwtClaimNames.EXP, exp -> exp != null && Instant.now().isBefore(exp))));
        return decoder;
    }

    /** Auth의 공개 키. 메모리에 두었다가 모르는 키가 오면 다시 받는다. */
    private JWKSource<SecurityContext> authKeys() {
        try {
            var http = new DefaultResourceRetriever((int) properties.connectTimeout().toMillis(),
                    (int) properties.readTimeout().toMillis(), JWKSourceBuilder.DEFAULT_HTTP_SIZE_LIMIT);
            return JWKSourceBuilder.create(URI.create(properties.jwkSetUri()).toURL(), http)
                    // 켜면 Auth가 잠깐 내려갔다 올라온 뒤에도 30초 동안 키를 받지 못한다. 앞단의 gateway가 먼저 거른다.
                    .rateLimited(false)
                    .build();
        } catch (MalformedURLException e) {
            throw new IllegalArgumentException("agent-iam.jwk-set-uri가 잘못되었다", e);
        }
    }

    private void unauthenticated(
            HttpServletRequest request, HttpServletResponse response, AuthenticationException e) {
        if (e instanceof AuthenticationServiceException) {
            // 토큰이 잘못된 것이 아니라 공개 키를 받지 못했다. 401을 주면 client가 다시 로그인하려 한다.
            response.setStatus(HttpStatus.SERVICE_UNAVAILABLE.value());
            return;
        }
        var invalid = request.getHeader(HttpHeaders.AUTHORIZATION) != null ? "error=\"invalid_token\", " : "";
        response.setHeader(HttpHeaders.WWW_AUTHENTICATE,
                "Bearer " + invalid + "resource_metadata=\"" + metadata + '"');
        response.setStatus(HttpStatus.UNAUTHORIZED.value());
    }

    private static void notFound(HttpServletResponse response) {
        response.setStatus(HttpStatus.NOT_FOUND.value());
    }
}
