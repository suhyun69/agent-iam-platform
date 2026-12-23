package io.agentiam.gateway.ratelimit;

import org.springframework.core.annotation.Order;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebFilter;
import org.springframework.web.server.WebFilterChain;
import reactor.core.publisher.Mono;

/**
 * 인증을 지난 요청을 센다. 토큰을 검증한 요청은 회원으로, 나머지는 원격 주소로 센다.
 *
 * <p>인증에 실패한 요청은 여기까지 오지 않으므로 401을 만드는 곳에서 센다.
 */
@Component
@Order(0) // Spring Security의 필터(-100) 다음
class RateLimitFilter implements WebFilter {

    private final RateLimiter limiter;

    RateLimitFilter(RateLimiter limiter) {
        this.limiter = limiter;
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, WebFilterChain chain) {
        // health가 429를 받으면 살아 있는 gateway가 재시작될 수 있다.
        if (exchange.getRequest().getPath().value().startsWith("/actuator/health")) {
            return chain.filter(exchange);
        }
        return exchange.getPrincipal().ofType(JwtAuthenticationToken.class)
                .map(token -> limiter.checkSubject(exchange, token.getToken().getSubject()))
                .defaultIfEmpty(limiter.checkAddress(exchange))
                .flatMap(check -> check.then(Mono.just(true)))
                .flatMap(allowed -> chain.filter(exchange));
    }
}
