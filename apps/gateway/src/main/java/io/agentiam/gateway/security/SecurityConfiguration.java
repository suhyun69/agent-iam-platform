package io.agentiam.gateway.security;

import io.agentiam.gateway.ratelimit.RateLimiter;
import io.agentiam.gateway.route.PublicRoute;
import io.agentiam.security.TokenKind;
import io.netty.channel.ChannelOption;
import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.util.Arrays;
import java.util.Objects;
import java.util.stream.Stream;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.client.reactive.ReactorClientHttpConnector;
import org.springframework.security.config.annotation.web.reactive.EnableWebFluxSecurity;
import org.springframework.security.config.web.server.ServerHttpSecurity;
import org.springframework.security.config.web.server.ServerHttpSecurity.CsrfSpec;
import org.springframework.security.config.web.server.ServerHttpSecurity.FormLoginSpec;
import org.springframework.security.config.web.server.ServerHttpSecurity.HttpBasicSpec;
import org.springframework.security.config.web.server.ServerHttpSecurity.LogoutSpec;
import org.springframework.security.config.web.server.ServerHttpSecurity.RequestCacheSpec;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.jwt.NimbusReactiveJwtDecoder;
import org.springframework.security.oauth2.jwt.ReactiveJwtDecoder;
import org.springframework.security.web.server.SecurityWebFilterChain;
import org.springframework.security.web.server.ServerAuthenticationEntryPoint;
import org.springframework.security.web.server.util.matcher.ServerWebExchangeMatcher;
import org.springframework.security.web.server.util.matcher.ServerWebExchangeMatcher.MatchResult;
import org.springframework.web.reactive.function.client.ClientResponse;
import org.springframework.web.reactive.function.client.WebClient;
import org.springframework.web.server.ResponseStatusException;
import reactor.core.publisher.Mono;
import reactor.netty.http.client.HttpClient;

/**
 * 경로마다 정해진 종류의 토큰만 통과시킨다. 뒷단도 같은 검증을 다시 하므로 유일한 방어가 아니다.
 *
 * <p>CSRF와 로그인 session은 Auth가 맡으므로 여기서는 끈다.
 */
@Configuration(proxyBeanMethods = false)
@EnableWebFluxSecurity
class SecurityConfiguration {

    /** Auth에 공개 키를 다시 묻는 최소 간격. */
    private static final Duration KEY_INTERVAL = Duration.ofSeconds(1);

    private final String issuer;
    private final String jwkSetUri;
    private final WebClient keyClient;
    private final RateLimiter limiter;

    SecurityConfiguration(@Value("${agent-iam.issuer}") String issuer,
            @Value("${agent-iam.jwk-set-uri}") String jwkSetUri, RateLimiter limiter) {
        this.issuer = issuer;
        this.jwkSetUri = jwkSetUri;
        this.keyClient = sharedKeyClient(jwkSetUri);
        this.limiter = limiter;
    }

    @Bean
    @Order(1)
    SecurityWebFilterChain mcpSecurity(ServerHttpSecurity http, @Value("${agent-iam.mcp-resource}") String resource) {
        return tokenRequired(http, TokenKind.MCP, resource, "resource_metadata=\"" + metadataUri(resource) + '"');
    }

    @Bean
    @Order(2)
    SecurityWebFilterChain webSecurity(
            ServerHttpSecurity http, @Value("${agent-iam.member-resource}") String resource) {
        return tokenRequired(http, TokenKind.WEB, resource, null);
    }

    /** 나머지 경로. 뒷단이 인증하거나 공개된 경로이고, {@link PublicRoute}에 없으면 라우팅되지 않아 404다. */
    @Bean
    @Order(3)
    SecurityWebFilterChain noTokenSecurity(ServerHttpSecurity http) {
        return stateless(http).authorizeExchange(a -> a.anyExchange().permitAll()).build();
    }

    private SecurityWebFilterChain tokenRequired(
            ServerHttpSecurity http, TokenKind kind, String audience, String challenge) {
        var entryPoint = unauthenticated(challenge);
        return stateless(http)
                .securityMatcher(requires(kind))
                .authorizeExchange(a -> a.anyExchange().authenticated())
                .exceptionHandling(e -> e.authenticationEntryPoint(entryPoint))
                .oauth2ResourceServer(o -> o.authenticationEntryPoint(entryPoint)
                        .jwt(jwt -> jwt.jwtDecoder(decoder(kind, audience))))
                .build();
    }

    private static ServerHttpSecurity stateless(ServerHttpSecurity http) {
        return http.csrf(CsrfSpec::disable).httpBasic(HttpBasicSpec::disable).formLogin(FormLoginSpec::disable)
                .logout(LogoutSpec::disable).requestCache(RequestCacheSpec::disable);
    }

    private static ServerWebExchangeMatcher requires(TokenKind kind) {
        var routes = Arrays.stream(PublicRoute.values())
                .filter(route -> route.token().filter(kind::equals).isPresent()).toList();
        return exchange -> routes.stream().anyMatch(route -> route.matches(exchange))
                ? MatchResult.match() : MatchResult.notMatch();
    }

    private ReactiveJwtDecoder decoder(TokenKind kind, String audience) {
        var decoder = NimbusReactiveJwtDecoder.withJwkSetUri(jwkSetUri).webClient(keyClient).build();
        decoder.setJwtValidator(kind.validator(issuer, audience, Clock.systemUTC()));
        return decoder;
    }

    /**
     * 공개 키 조회 하나를 {@link #KEY_INTERVAL} 동안 함께 쓰는 client. decoder는 모르는 {@code kid}를 볼 때마다 키를 다시
     * 묻고 요청 한도는 그 뒤에 세므로, 묶지 않으면 로그인하지 않은 사람이 Auth에 얼마든지 요청을 보낼 수 있다.
     *
     * <p>실패도 함께 쓴다. 옛 키를 받은 직후에 키가 바뀌면 간격이 지날 때까지 새 키의 토큰을 거절하지만, Auth는
     * 하나이고(A2) 다시 켜야 키가 바뀌므로 그 전에 간격이 지난다.
     */
    private static WebClient sharedKeyClient(String jwkSetUri) {
        // 기본 client에는 시간 제한이 없어 Auth가 답하지 않으면 요청이 계속 쌓인다.
        var http = HttpClient.create().option(ChannelOption.CONNECT_TIMEOUT_MILLIS, 1000)
                .responseTimeout(Duration.ofSeconds(5));
        var keys = WebClient.builder().clientConnector(new ReactorClientHttpConnector(http)).build()
                .get().uri(jwkSetUri).retrieve().bodyToMono(String.class)
                .cache(body -> KEY_INTERVAL, error -> KEY_INTERVAL, () -> KEY_INTERVAL);
        return WebClient.builder()
                .exchangeFunction(request -> keys.map(body -> ClientResponse.create(HttpStatus.OK)
                        .header(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_JSON_VALUE).body(body).build()))
                .build();
    }

    /** 실패한 인증도 원격 주소로 센다. 성공한 요청은 RateLimitFilter가 센다. */
    private ServerAuthenticationEntryPoint unauthenticated(String challenge) {
        return (exchange, error) -> limiter.checkAddress(exchange).then(Mono.defer(() -> {
            var invalid = error instanceof OAuth2AuthenticationException ? "error=\"invalid_token\"" : null;
            var parameters = String.join(", ", Stream.of(invalid, challenge)
                    .filter(Objects::nonNull).toList());
            exchange.getResponse().getHeaders()
                    .set(HttpHeaders.WWW_AUTHENTICATE, ("Bearer " + parameters).trim());
            return Mono.error(new ResponseStatusException(HttpStatus.UNAUTHORIZED));
        }));
    }

    /** RFC 9728: well-known 경로는 자원 주소의 host와 path 사이에 들어간다. */
    private static URI metadataUri(String resource) {
        var uri = URI.create(resource);
        return uri.resolve("/.well-known/oauth-protected-resource" + uri.getRawPath());
    }
}
