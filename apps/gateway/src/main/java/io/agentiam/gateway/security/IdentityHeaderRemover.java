package io.agentiam.gateway.security;

import java.util.List;
import java.util.regex.Pattern;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebFilter;
import org.springframework.web.server.WebFilterChain;
import reactor.core.publisher.Mono;

/**
 * 밖에서 온 신원 헤더를 모든 경로에서 지운다. 신원은 검증된 토큰과 DB에서만 얻는다.
 *
 * <p>{@code _}를 {@code -}로 읽는 서버도 있으므로 둘을 같게 본다.
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE)
class IdentityHeaderRemover implements WebFilter {

    private static final Pattern IDENTITY = Pattern.compile(
            "x[-_](member|agent|delegation|connection|(origin[-_])?client|actor|act|subject|sub|principal|user"
                    + "|account|auth|authenticated|scopes?|roles?|remote[-_]user)([-_].*)?|remote[-_]user",
            Pattern.CASE_INSENSITIVE);

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, WebFilterChain chain) {
        return chain.filter(exchange.mutate()
                .request(request -> request.headers(headers -> List.copyOf(headers.headerNames()).stream()
                        .filter(name -> IDENTITY.matcher(name).matches())
                        .forEach(headers::remove)))
                .build());
    }
}
