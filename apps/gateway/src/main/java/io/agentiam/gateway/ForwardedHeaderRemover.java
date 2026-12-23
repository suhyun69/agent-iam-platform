package io.agentiam.gateway;

import java.util.List;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebFilter;
import org.springframework.web.server.WebFilterChain;
import reactor.core.publisher.Mono;

/**
 * 밖에서 온 전달 헤더를 지운다. 뒷단에는 gateway가 새로 만든 값만 간다.
 *
 * <p>설정 파일의 default-filters는 Java로 만든 경로에 적용되지 않으므로 모든 요청을 지나는 필터에서 한다.
 * application.yml의 trusted-proxies가 모두를 믿는 것은 이 필터가 있기 때문이다.
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE)
class ForwardedHeaderRemover implements WebFilter {

    private static final List<String> HEADERS = List.of("Forwarded", "X-Forwarded-For", "X-Forwarded-Host",
            "X-Forwarded-Port", "X-Forwarded-Proto", "X-Forwarded-Prefix", "X-Forwarded-Ssl");

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, WebFilterChain chain) {
        return chain.filter(exchange.mutate()
                .request(request -> request.headers(headers -> HEADERS.forEach(headers::remove)))
                .build());
    }
}
