package io.agentiam.auth.connection;

import static org.assertj.core.api.Assertions.assertThat;

import com.zaxxer.hikari.HikariDataSource;
import io.agentiam.auth.AuthServerApplication;
import io.agentiam.auth.contract.DelegationLifecycle;
import io.agentiam.auth.contract.DelegationLifecycle.Created;
import io.agentiam.auth.delegation.DelegationFixture;
import io.agentiam.test.DbFaults;
import io.agentiam.test.Race;
import io.agentiam.test.TestDatabase;
import io.agentiam.tla.TlaInvariant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.config.ScheduledTaskHolder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.transaction.support.TransactionTemplate;

@SpringBootTest
@ActiveProfiles("local")
@Import(TestDatabase.Iam.class)
class AbandonedConnectionSweeperTest {

    @Autowired
    JdbcTemplate jdbc;

    @Autowired
    HikariDataSource dataSource;

    @Autowired
    TransactionTemplate transaction;

    @Autowired
    DelegationLifecycle lifecycle;

    @Autowired
    AbandonedConnectionSweeper sweeper;

    DelegationFixture fixture;
    UUID member;

    @BeforeEach
    void setUp() {
        fixture = new DelegationFixture(jdbc, transaction, lifecycle);
        member = fixture.member();
    }

    @Test
    @TlaInvariant({"R20.AbandonedEventuallyEnds", "R16.GrantChangeHasOneAudit"})
    void concurrentRunsEndOnlyTheAbandonedOnce() {
        var abandoned = abandoned();
        var waiting = fixture.consent(member);
        var tokened = abandoned();
        fixture.issueToken(tokened);

        var outcomes = Race.run(5, () -> {
            sweeper.sweepAll();
            return true;
        });
        sweeper.sweepAll();

        assertThat(outcomes).allMatch(Race.Outcome::succeeded);
        fixture.assertEnded(abandoned, "EXPIRED", "NEVER_COMPLETED");
        fixture.assertActive(waiting);
        fixture.assertActive(tokened);
    }

    /** 1-1의 완료 조건: 정리 도중 앱이 죽어도, 새로 뜬 앱의 주기 작업이 DB에서 남은 것을 찾아 끝낸다. */
    @Test
    @TlaInvariant("R20.AbandonedEventuallyEnds")
    void aRestartedAppFinishesTheSweep() {
        var done = abandoned();
        var left = List.of(abandoned(), abandoned());
        assertThat(sweeper.sweep(fixture.authorizationOf(done), done.delegationId())).isTrue();
        try (var ignored = DbFaults.crashOnInsert(dataSource, "auth_audit_events")) {
            sweeper.sweepAll();
            left.forEach(fixture::assertActive);
        }

        try (var restarted = new SpringApplicationBuilder(AuthServerApplication.class).profiles("local").run(
                "--server.port=0",
                "--spring.datasource.url=" + dataSource.getJdbcUrl(),
                "--spring.datasource.username=" + dataSource.getUsername(),
                "--spring.datasource.password=" + dataSource.getPassword())) {
            // 1분을 기다리는 대신, 새 앱에 등록된 주기 작업을 바로 돌린다.
            var sweeps = restarted.getBeansOfType(ScheduledTaskHolder.class).values().stream()
                    .flatMap(holder -> holder.getScheduledTasks().stream())
                    .filter(task -> task.toString().equals(AbandonedConnectionSweeper.class.getName() + ".sweepAll"))
                    .toList();
            assertThat(sweeps).hasSize(1);
            sweeps.getFirst().getTask().getRunnable().run();
        }

        left.forEach(each -> fixture.assertEnded(each, "EXPIRED", "NEVER_COMPLETED"));
        fixture.assertEnded(done, "EXPIRED", "NEVER_COMPLETED");
    }

    /** code 교환이 authorization 행을 잠근 채 만료를 넘겨 끝난다. 정리는 그 결과를 보고 물러난다. */
    @Test
    void anExchangeInProgressWins() throws Exception {
        var created = abandoned();
        var authorization = fixture.authorizationOf(created);
        var sweeping = new ArrayList<CompletableFuture<Boolean>>();

        transaction.executeWithoutResult(status -> {
            fixture.issueToken(created);
            sweeping.add(CompletableFuture.supplyAsync(() -> sweeper.sweep(authorization, created.delegationId())));
            fixture.awaitLockWait();
        });

        assertThat(sweeping.getFirst().get(10, TimeUnit.SECONDS)).isFalse();
        fixture.assertActive(created);
    }

    private Created abandoned() {
        var created = fixture.consent(member);
        fixture.expireCode(created);
        return created;
    }
}
