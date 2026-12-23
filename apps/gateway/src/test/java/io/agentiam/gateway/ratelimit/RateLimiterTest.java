package io.agentiam.gateway.ratelimit;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.InetSocketAddress;
import java.time.Duration;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.Test;

class RateLimiterTest {

    private final AtomicLong nanos = new AtomicLong(-5); // nanoTime은 음수일 수 있다

    @Test
    void countsStartAgainInTheNextWindow() {
        var limiter = new RateLimiter(2, 10, nanos::get);

        assertThat(limiter.tryAcquire("ip", "a")).isTrue();
        assertThat(limiter.tryAcquire("ip", "a")).isTrue();
        assertThat(limiter.tryAcquire("ip", "a")).isFalse();
        assertThat(limiter.tryAcquire("ip", "b")).isTrue();
        nanos.addAndGet(Duration.ofSeconds(59).toNanos());
        assertThat(limiter.tryAcquire("ip", "a")).isFalse();
        nanos.addAndGet(Duration.ofSeconds(1).toNanos());
        assertThat(limiter.tryAcquire("ip", "a")).isTrue();
    }

    @Test
    void memoryIsBounded() {
        var limiter = new RateLimiter(2, 10, nanos::get);
        assertThat(limiter.tryAcquire("sub", "known")).isTrue();

        for (var i = 0; i < 1000; i++) {
            limiter.tryAcquire("ip", "address-" + i);
        }

        assertThat(limiter.keys()).isLessThanOrEqualTo(12);
        assertThat(limiter.tryAcquire("ip", "new")).isFalse();
        assertThat(limiter.tryAcquire("sub", "known")).isTrue();
        assertThat(limiter.tryAcquire("sub", "new")).isTrue();
        nanos.addAndGet(Duration.ofMinutes(1).toNanos());
        limiter.tryAcquire("ip", "a");
        assertThat(limiter.keys()).isEqualTo(1);
    }

    @Test
    void ipv6AddressesInOneNetworkShareALimit() {
        var one = RateLimiter.address(new InetSocketAddress("2001:db8:1:2::1", 1));

        assertThat(RateLimiter.address(new InetSocketAddress("2001:db8:1:2:ffff::9", 2))).isEqualTo(one);
        assertThat(RateLimiter.address(new InetSocketAddress("2001:db8:1:3::1", 1))).isNotEqualTo(one);
        assertThat(RateLimiter.address(new InetSocketAddress("192.0.2.1", 1))).isEqualTo("192.0.2.1");
    }
}
