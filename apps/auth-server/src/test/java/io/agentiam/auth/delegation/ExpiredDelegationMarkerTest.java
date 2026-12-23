package io.agentiam.auth.delegation;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.AdditionalAnswers.delegatesTo;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;

import io.agentiam.auth.contract.DelegationLifecycle;
import io.agentiam.auth.contract.EndReason;
import io.agentiam.test.Race;
import io.agentiam.test.TestDatabase;
import io.agentiam.tla.TlaInvariant;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.scheduling.config.ScheduledTaskHolder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.transaction.support.TransactionTemplate;

@SpringBootTest
@ActiveProfiles("local")
@Import(TestDatabase.Iam.class)
class ExpiredDelegationMarkerTest {

    @Autowired
    JdbcTemplate jdbc;

    @Autowired
    TransactionTemplate transaction;

    @Autowired
    DelegationLifecycle lifecycle;

    @Autowired
    ExpiredDelegationMarker marker;

    @Autowired
    ScheduledTaskHolder scheduled;

    DelegationFixture fixture;

    @BeforeEach
    void setUp() {
        fixture = new DelegationFixture(jdbc, transaction, lifecycle);
    }

    @Test
    @TlaInvariant({"R12.EndTogether", "R16.GrantChangeHasOneAudit"})
    void concurrentRunsMarkOnlyTheExpiredOnce() {
        var member = fixture.member();
        var expired = fixture.consent(member);
        var active = fixture.consent(member);
        var revoked = fixture.consent(member);
        fixture.expireDelegation(expired);
        fixture.expireDelegation(revoked);
        lifecycle.end(revoked.delegationId(), EndReason.MEMBER_REVOKED);

        var outcomes = Race.run(5, () -> {
            marker.markAll();
            return true;
        });
        marker.markAll();

        assertThat(outcomes).allMatch(Race.Outcome::succeeded);
        fixture.assertEnded(expired, "EXPIRED", "EXPIRED");
        fixture.assertEnded(revoked, "REVOKED", "MEMBER_REVOKED");
        fixture.assertActive(active);
    }

    @Test
    void oneFailureDoesNotStopTheRest() {
        var member = fixture.member();
        var first = fixture.consent(member);
        var broken = fixture.consent(member);
        var last = fixture.consent(member);
        fixture.expireDelegation(first);
        fixture.expireDelegation(broken);
        fixture.expireDelegation(last);
        var failing = mock(DelegationLifecycle.class, delegatesTo(lifecycle));
        doThrow(new IllegalStateException("test fault")).when(failing).end(broken.delegationId(), EndReason.EXPIRED);

        new ExpiredDelegationMarker(JdbcClient.create(jdbc), failing).markAll();

        fixture.assertEnded(first, "EXPIRED", "EXPIRED");
        fixture.assertEnded(last, "EXPIRED", "EXPIRED");
        marker.markAll();
        fixture.assertEnded(broken, "EXPIRED", "EXPIRED");
    }

    @Test
    void isScheduled() {
        assertThat(scheduled.getScheduledTasks()).extracting(Object::toString)
                .contains(ExpiredDelegationMarker.class.getName() + ".markAll");
    }
}
