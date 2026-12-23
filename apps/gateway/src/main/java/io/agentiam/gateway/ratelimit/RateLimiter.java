package io.agentiam.gateway.ratelimit;

import java.net.Inet6Address;
import java.net.InetSocketAddress;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.LongSupplier;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

/**
 * 1분 단위로 요청을 세어 한도를 넘으면 429로 거절한다.
 *
 * <p>메모리에서 세므로 재시작하면 처음부터 센다. 보안 규칙의 근거로 쓰지 않는다(A2). 1분이 바뀌는 순간 앞뒤로
 * 한도의 두 배까지 지나갈 수 있다.
 */
@Component
public class RateLimiter {

    /** 1분에 기억하는 대상의 수. 넘으면 새 대상들이 하나의 한도를 함께 쓴다. */
    static final int MAX_KEYS = 100_000;

    private static final long WINDOW_NANOS = TimeUnit.MINUTES.toNanos(1);

    private record Window(long index, ConcurrentHashMap<String, AtomicInteger> counts) {
    }

    private final int limit;
    private final int maxKeys;
    private final LongSupplier nanoTime;
    private final long start;
    private final AtomicReference<Window> window = new AtomicReference<>(new Window(0, new ConcurrentHashMap<>()));

    @Autowired
    RateLimiter(@Value("${agent-iam.rate-limit.requests-per-minute}") int limit) {
        this(limit, MAX_KEYS, System::nanoTime);
    }

    RateLimiter(int limit, int maxKeys, LongSupplier nanoTime) {
        if (limit < 1) {
            throw new IllegalArgumentException("agent-iam.rate-limit.requests-per-minute는 1 이상이어야 한다");
        }
        this.limit = limit;
        this.maxKeys = maxKeys;
        this.nanoTime = nanoTime;
        this.start = nanoTime.getAsLong();
    }

    /** 검증된 토큰의 회원으로 센다. */
    Mono<Void> checkSubject(ServerWebExchange exchange, String subject) {
        return check(exchange, "sub", subject);
    }

    /** 실제로 연결된 주소로 센다. 전달 헤더는 쓰지 않는다. */
    public Mono<Void> checkAddress(ServerWebExchange exchange) {
        return check(exchange, "ip", address(exchange.getRequest().getRemoteAddress()));
    }

    private Mono<Void> check(ServerWebExchange exchange, String kind, String value) {
        return Mono.defer(() -> {
            if (tryAcquire(kind, value)) {
                return Mono.empty();
            }
            exchange.getResponse().getHeaders().set(HttpHeaders.RETRY_AFTER, Long.toString(secondsToNextWindow()));
            return Mono.error(new ResponseStatusException(HttpStatus.TOO_MANY_REQUESTS));
        });
    }

    boolean tryAcquire(String kind, String value) {
        var counts = currentWindow().counts();
        var key = kind + ':' + value;
        if (!counts.containsKey(key) && counts.mappingCount() >= maxKeys) {
            key = kind; // 종류마다 따로 두어, 주소를 바꿔 가며 보내도 로그인한 회원의 한도는 줄지 않는다
        }
        return counts.computeIfAbsent(key, k -> new AtomicInteger()).incrementAndGet() <= limit;
    }

    /** 지금 기억하는 대상의 수. */
    long keys() {
        return window.get().counts().mappingCount();
    }

    private Window currentWindow() {
        var index = elapsed() / WINDOW_NANOS;
        return window.updateAndGet(
                current -> current.index() >= index ? current : new Window(index, new ConcurrentHashMap<>()));
    }

    private long secondsToNextWindow() {
        return TimeUnit.NANOSECONDS.toSeconds(WINDOW_NANOS - elapsed() % WINDOW_NANOS - 1) + 1;
    }

    private long elapsed() {
        return nanoTime.getAsLong() - start;
    }

    /** IPv6는 한 사람이 /64 전체를 쓸 수 있으므로 앞 64비트만 쓴다. */
    static String address(InetSocketAddress remote) {
        if (remote == null || remote.getAddress() == null) {
            return "unknown";
        }
        var address = remote.getAddress();
        return address instanceof Inet6Address
                ? HexFormat.of().formatHex(Arrays.copyOf(address.getAddress(), 8))
                : address.getHostAddress();
    }
}
