package io.agentiam.member.authorization;

import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.jwk.source.JWKSourceBuilder;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jose.util.DefaultResourceRetriever;
import io.agentiam.api.Action;
import io.agentiam.api.ErrorCode;
import io.agentiam.member.audit.MemberAudit;
import io.agentiam.member.config.ApiErrors;
import io.agentiam.member.config.MemberProperties;
import io.agentiam.security.ActorContext;
import io.agentiam.security.TokenClaims;
import io.agentiam.security.TokenKind;
import jakarta.servlet.DispatcherType;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.net.MalformedURLException;
import java.net.URI;
import java.time.Clock;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpHeaders;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.AuthenticationServiceException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.authorization.AuthorizationDeniedException;
import org.springframework.security.config.ObjectPostProcessor;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.server.resource.web.authentication.BearerTokenAuthenticationFilter;
import org.springframework.security.web.SecurityFilterChain;

/**
 * 토큰 검증과 scope 확인. 웹 경로는 WEB 토큰만, 내부 경로는 INTERNAL 토큰만 받는다.
 * controller가 받는 {@link ActorContext}는 여기서 검증한 토큰에서만 나온다(R01).
 */
@Configuration(proxyBeanMethods = false)
class SecurityConfiguration {

    private final MemberProperties properties;
    private final JWKSource<SecurityContext> authKeys;
    private final Clock clock;
    private final ApiErrors errors;
    private final MemberAudit audit;

    SecurityConfiguration(
            MemberProperties properties, Clock clock, ApiErrors errors, MemberAudit audit) {
        this.properties = properties;
        this.authKeys = authKeys(properties);
        this.clock = clock;
        this.errors = errors;
        this.audit = audit;
    }

    @Bean
    @Order(1)
    SecurityFilterChain webApi(HttpSecurity http) throws Exception {
        return api(http, "/api/v1", TokenKind.WEB);
    }

    @Bean
    @Order(2)
    SecurityFilterChain internalApi(HttpSecurity http) throws Exception {
        return api(http, "/internal/v1", TokenKind.INTERNAL);
    }

    /** health와 오류 응답 말고는 아무것도 열지 않는다. */
    @Bean
    @Order(3)
    SecurityFilterChain everythingElse(HttpSecurity http) throws Exception {
        return stateless(http)
                .authorizeHttpRequests(requests -> requests
                        .dispatcherTypeMatchers(DispatcherType.ERROR).permitAll()
                        .requestMatchers("/actuator/health", "/actuator/health/**").permitAll()
                        .anyRequest().denyAll())
                .build();
    }

    private SecurityFilterChain api(HttpSecurity http, String base, TokenKind kind) throws Exception {
        return stateless(http.securityMatcher(base + "/**"))
                // HTTP method로 나누지 않는다. HEAD도 조회를 실행하므로 경로만 보고 같은 scope를 요구한다.
                .authorizeHttpRequests(requests -> requests
                        .requestMatchers(base + "/me").access(new RequiredScope(Action.PROFILE_READ))
                        .requestMatchers(base + "/me/profile").access(new RequiredScope(Action.PROFILE_UPDATE))
                        .anyRequest().denyAll())
                .oauth2ResourceServer(server -> server
                        .authenticationEntryPoint(this::unauthenticated)
                        .accessDeniedHandler(this::forbidden)
                        .withObjectPostProcessor(new ObjectPostProcessor<BearerTokenAuthenticationFilter>() {
                            @Override
                            public <T extends BearerTokenAuthenticationFilter> T postProcess(T filter) {
                                // 기본 처리기는 공개 키를 못 받은 오류를 다시 던져 500으로 만든다.
                                filter.setAuthenticationFailureHandler(SecurityConfiguration.this::unauthenticated);
                                return filter;
                            }
                        })
                        .jwt(jwt -> jwt.decoder(decoder(kind)).jwtAuthenticationConverter(token ->
                                UsernamePasswordAuthenticationToken.authenticated(kind.actor(token), null,
                                        AuthorityUtils.createAuthorityList(TokenClaims.scopes(token))))))
                .build();
    }

    private HttpSecurity stateless(HttpSecurity http) throws Exception {
        return http
                .csrf(AbstractHttpConfigurer::disable) // 쿠키를 쓰지 않는다.
                .logout(AbstractHttpConfigurer::disable)
                .requestCache(AbstractHttpConfigurer::disable)
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .exceptionHandling(handling -> handling
                        .authenticationEntryPoint(this::unauthenticated)
                        .accessDeniedHandler(this::forbidden));
    }

    private JwtDecoder decoder(TokenKind kind) {
        var decoder = NimbusJwtDecoder.withJwkSource(authKeys)
                // 종류는 typ 헤더가 아니라 TokenKind가 claim으로 확인한다.
                .jwtProcessorCustomizer(processor -> processor.setJWSTypeVerifier((type, context) -> { }))
                .build();
        decoder.setJwtValidator(kind.validator(properties.issuer(), properties.memberResource(), clock));
        return decoder;
    }

    /** Auth의 공개 키. 메모리에 두었다가 모르는 키가 오면 다시 받는다. */
    private static JWKSource<SecurityContext> authKeys(MemberProperties properties) {
        try {
            var policy = properties.policy();
            var http = new DefaultResourceRetriever((int) policy.connectTimeout().toMillis(),
                    (int) policy.readTimeout().toMillis(), JWKSourceBuilder.DEFAULT_HTTP_SIZE_LIMIT);
            return JWKSourceBuilder.create(URI.create(properties.jwkSetUri()).toURL(), http)
                    // 켜면 Auth가 잠깐 내려갔다 올라온 뒤에도 30초 동안 키를 받지 못한다. 앞단의 gateway가 먼저 거른다.
                    .rateLimited(false)
                    .build();
        } catch (MalformedURLException e) {
            throw new IllegalArgumentException("agent-iam.jwk-set-uri가 잘못되었다", e);
        }
    }

    private void unauthenticated(HttpServletRequest request, HttpServletResponse response, AuthenticationException e)
            throws IOException {
        if (e instanceof AuthenticationServiceException) {
            errors.write(response, ErrorCode.POLICY_UNAVAILABLE, "토큰을 확인할 수 없다. 잠시 뒤 다시 시도한다");
            return;
        }
        var hasToken = request.getHeader(HttpHeaders.AUTHORIZATION) != null;
        response.setHeader(HttpHeaders.WWW_AUTHENTICATE, hasToken ? "Bearer error=\"invalid_token\"" : "Bearer");
        errors.write(response, ErrorCode.UNAUTHENTICATED, "이 경로에 쓸 수 있는 토큰이 필요하다");
    }

    private void forbidden(HttpServletRequest request, HttpServletResponse response, AccessDeniedException e)
            throws IOException {
        var caller = SecurityContextHolder.getContext().getAuthentication();
        if (e instanceof AuthorizationDeniedException denied
                && denied.getAuthorizationResult() instanceof RequiredScope.Result required
                && caller != null && caller.getPrincipal() instanceof ActorContext actor) {
            audit.denied(actor, required.action(), ErrorCode.INSUFFICIENT_SCOPE.name(), null);
            errors.write(response, ErrorCode.INSUFFICIENT_SCOPE, "토큰에 필요한 scope가 없다");
        } else {
            errors.write(response, ErrorCode.NOT_FOUND, null); // 계약에 없는 경로
        }
    }
}
