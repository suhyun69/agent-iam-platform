package io.agentiam.auth.policy;

import static org.assertj.core.api.Assertions.assertThat;

import io.agentiam.api.PolicyDecision.Reason;
import io.agentiam.tla.TlaInvariant;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;

/** DB 시계로는 만들 수 없는 정확한 순간을 확인한다. */
class DelegationStateTest {

    static final Instant EXPIRES_AT = Instant.parse("2027-01-01T00:00:00Z");

    @Test
    @TlaInvariant("R10.NoAllowAfterExpiry")
    void expiresAtTheExactInstant() {
        assertThat(checkedAt(EXPIRES_AT.minusNanos(1_000))).isEqualTo(Reason.ALLOWED);
        assertThat(checkedAt(EXPIRES_AT)).isEqualTo(Reason.DELEGATION_EXPIRED);
        assertThat(checkedAt(EXPIRES_AT.plusNanos(1_000))).isEqualTo(Reason.DELEGATION_EXPIRED);
    }

    private static Reason checkedAt(Instant readAt) {
        var member = UUID.randomUUID();
        var connection = UUID.randomUUID();
        var delegation = new DelegationState.Delegation(UUID.randomUUID(), connection, member, "claude-code", "Claude",
                "ACTIVE", EXPIRES_AT, "ACTIVE", List.of("member:read"));
        return new DelegationState(readAt, "ACTIVE", delegation).checkDelegation(member, "claude-code", connection);
    }
}
