package io.agentiam.auth.policy;

import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import io.agentiam.api.ApiError;
import io.agentiam.api.ErrorCode;
import io.agentiam.observability.TraceIds;
import io.agentiam.security.Audiences;
import io.agentiam.security.Scopes;
import io.agentiam.security.ServiceClients;
import io.agentiam.security.TokenClaims;
import io.agentiam.security.TokenKind;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.time.Clock;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authorization.AuthorityAuthorizationDecision;
import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.authorization.AuthorizationDeniedException;
import org.springframework.security.authorization.AuthorizationManager;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.intercept.RequestAuthorizationContext;
import tools.jackson.databind.json.JsonMapper;

/** {@code /internal/**}의 보안. 서비스마다 부를 수 있는 경로가 하나뿐이고 나머지는 모두 거절한다(A4). */
@Configuration(proxyBeanMethods = false)
class InternalSecurityConfiguration {

    private final JsonMapper json;
    private final TraceIds traceIds;

    InternalSecurityConfiguration(JsonMapper json, TraceIds traceIds) {
        this.json = json;
        this.traceIds = traceIds;
    }

    /** 다른 경로까지 맡는 체인보다 먼저 와야 한다. */
    @Bean
    @Order(1)
    SecurityFilterChain internalSecurity(HttpSecurity http, JWKSource<SecurityContext> keys,
            @Value("${agent-iam.issuer}") String issuer) throws Exception {
        return http.securityMatcher("/internal/**")
                .csrf(AbstractHttpConfigurer::disable) // cookie를 쓰지 않는다
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .authorizeHttpRequests(requests -> requests
                        .requestMatchers(HttpMethod.POST, PolicyController.CHECK)
                        .access(only(ServiceClients.MEMBER, Scopes.POLICY_CHECK))
                        .requestMatchers(HttpMethod.POST, PolicyController.LOOKUP)
                        .access(only(ServiceClients.MCP, Scopes.DELEGATION_READ))
                        .anyRequest().denyAll())
                .oauth2ResourceServer(server -> server
                        .jwt(jwt -> jwt.decoder(serviceTokens(keys, issuer)))
                        .authenticationEntryPoint((request, response, e) -> unauthenticated(response))
                        .accessDeniedHandler((request, response, e) -> denied(response, e)))
                .exceptionHandling(errors -> errors
                        .authenticationEntryPoint((request, response, e) -> unauthenticated(response))
                        .accessDeniedHandler((request, response, e) -> denied(response, e)))
                .build();
    }

    /** bean으로 만들지 않는다. 다른 종류의 토큰을 받는 곳에서 잘못 쓰지 않게 한다. */
    private static JwtDecoder serviceTokens(JWKSource<SecurityContext> keys, String issuer) {
        var decoder = NimbusJwtDecoder.withJwkSource(keys).build();
        decoder.setJwtValidator(TokenKind.SERVICE.validator(issuer, Audiences.AUTH_SERVER, Clock.systemUTC()));
        return decoder;
    }

    private static AuthorizationManager<RequestAuthorizationContext> only(String client, String scope) {
        return (authentication, context) -> {
            if (!(authentication.get() instanceof JwtAuthenticationToken caller)
                    || !client.equals(caller.getToken().getClaimAsString(TokenClaims.CLIENT_ID))) {
                return new AuthorizationDecision(false);
            }
            return new AuthorityAuthorizationDecision(TokenClaims.scopes(caller.getToken()).contains(scope),
                    AuthorityUtils.createAuthorityList(scope));
        };
    }

    private void unauthenticated(HttpServletResponse response) throws IOException {
        response.setHeader(HttpHeaders.WWW_AUTHENTICATE, "Bearer");
        write(response, ErrorCode.UNAUTHENTICATED, "유효한 서비스 토큰이 필요하다");
    }

    private void denied(HttpServletResponse response, AccessDeniedException e) throws IOException {
        var missingScope = e instanceof AuthorizationDeniedException denied
                && denied.getAuthorizationResult() instanceof AuthorityAuthorizationDecision;
        write(response, missingScope ? ErrorCode.INSUFFICIENT_SCOPE : ErrorCode.ACCESS_DENIED, "부를 수 없는 경로다");
    }

    private void write(HttpServletResponse response, ErrorCode code, String detail) throws IOException {
        response.setStatus(code.status());
        response.setContentType(ApiError.MEDIA_TYPE);
        json.writeValue(response.getOutputStream(), ApiError.of(code, detail, traceIds.current().orElse(null)));
    }
}
