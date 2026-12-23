package io.agentiam.auth.connection;

import static org.assertj.core.api.Assertions.assertThat;

import com.zaxxer.hikari.HikariDataSource;
import io.agentiam.auth.AuthServerApplication;
import io.agentiam.auth.contract.DelegationLifecycle;
import io.agentiam.auth.contract.DelegationLifecycle.Created;
import io.agentiam.auth.contract.EndReason;
import io.agentiam.auth.delegation.DelegationFixture;
import io.agentiam.test.DbFaults;
import io.agentiam.test.Race;
import io.agentiam.test.TestDatabase;
import io.agentiam.tla.TlaInvariant;
import java.nio.charset.StandardCharsets;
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

    @Test
    void onlyOldUnansweredConsentRequestsAreDeleted() {
        var old = unanswered("2 hours");
        var recent = unanswered("59 minutes");
        var connected = fixture.authorizationOf(fixture.consent(member));
        jdbc.update("UPDATE oauth2_authorization SET created_at = now() - interval '2 hours' WHERE id = ?", connected);

        sweeper.deleteUnanswered();

        assertThat(exists(old)).isFalse();
        assertThat(exists(recent)).isTrue();
        assertThat(exists(connected)).isTrue();
    }

    /** 한 시간을 막 넘긴 순간 회원이 동의한다. 지우는 쪽이 기다렸다가 물러난다. */
    @Test
    void anAnswerInProgressWins() throws Exception {
        var request = unanswered("2 hours");
        var deleting = new ArrayList<CompletableFuture<Void>>();

        transaction.executeWithoutResult(status -> {
            jdbc.update("UPDATE oauth2_authorization SET authorization_code_value = id WHERE id = ?", request);
            deleting.add(CompletableFuture.runAsync(sweeper::deleteUnanswered));
            fixture.awaitLockWait();
        });

        deleting.getFirst().get(10, TimeUnit.SECONDS);
        assertThat(exists(request)).isTrue();
    }

    /** 살아 있는 위임의 기록은 재사용을 알아보는 데 쓰므로 하나도 지우지 않는다. */
    @Test
    @TlaInvariant("R19.ReuseEndsGrant")
    void onlyRecordsOfEndedGrantsAreDeleted() {
        var active = authorizationWithSpentToken(abandoned());
        var endedGrant = abandoned();
        var ended = authorizationWithSpentToken(endedGrant);
        var codeAliveGrant = fixture.consent(member);
        var codeAlive = authorizationWithSpentToken(codeAliveGrant);
        lifecycle.end(endedGrant.delegationId(), EndReason.MEMBER_REVOKED);
        lifecycle.end(codeAliveGrant.delegationId(), EndReason.MEMBER_REVOKED);
        // 웹 로그인에는 위임이 없다.
        var web = fixture.authorization(member);
        var usedWeb = fixture.authorization(member);
        jdbc.update("UPDATE oauth2_authorization SET authorization_code_expires_at = now() WHERE id = ?", usedWeb);

        sweeper.deleteEnded();

        assertThat(List.of(exists(active), exists(codeAlive), exists(web))).containsOnly(true);
        assertThat(List.of(spentTokens(active), spentTokens(codeAlive))).containsOnly(1);
        assertThat(List.of(exists(ended), exists(usedWeb))).containsOnly(false);
        assertThat(spentTokens(ended)).isZero();
        fixture.assertEnded(endedGrant, "REVOKED", "MEMBER_REVOKED");
    }

    @Test
    void moreThanOneBatchIsDeletedAtOnce() {
        jdbc.update("""
                INSERT INTO oauth2_authorization (id, registered_client_id, principal_name, authorization_grant_type,
                    authorization_code_value, authorization_code_expires_at)
                SELECT ? || n, 'test', ?, 'authorization_code', ? || n, now() FROM generate_series(1, ?) n
                """, member + "-", member.toString(), member + "-", AbandonedConnectionSweeper.BATCH + 1);

        sweeper.deleteEnded();

        assertThat(jdbc.queryForObject("SELECT count(*) FROM oauth2_authorization WHERE principal_name = ?",
                Integer.class, member.toString())).isZero();
    }

    /** 재사용이나 철회 요청이 쓰고 있는 행은 기다리지 않고 다음 차례에 지운다. */
    @Test
    void aRecordInUseIsLeftForTheNextRun() {
        var created = abandoned();
        var authorization = fixture.authorizationOf(created);
        lifecycle.end(created.delegationId(), EndReason.MEMBER_REVOKED);

        transaction.executeWithoutResult(status -> {
            jdbc.queryForList("SELECT id FROM oauth2_authorization WHERE id = ? FOR UPDATE", authorization);
            CompletableFuture.runAsync(sweeper::deleteEnded).orTimeout(10, TimeUnit.SECONDS).join();
        });
        assertThat(exists(authorization)).isTrue();

        sweeper.deleteEnded();
        assertThat(exists(authorization)).isFalse();
    }

    private String authorizationWithSpentToken(Created created) {
        var authorization = fixture.authorizationOf(created);
        fixture.issueToken(created);
        jdbc.update("INSERT INTO spent_refresh_tokens (token_hash, oauth_authorization_id) VALUES (sha256(?), ?)",
                authorization.getBytes(StandardCharsets.UTF_8), authorization);
        return authorization;
    }

    private int spentTokens(String authorization) {
        return jdbc.queryForObject("SELECT count(*) FROM spent_refresh_tokens WHERE oauth_authorization_id = ?",
                Integer.class, authorization);
    }

    private String unanswered(String age) {
        var id = UUID.randomUUID().toString();
        jdbc.update("""
                INSERT INTO oauth2_authorization
                    (id, registered_client_id, principal_name, authorization_grant_type, state, created_at)
                VALUES (?, 'test', ?, 'authorization_code', ?, now() - ?::interval)
                """, id, member.toString(), id, age);
        return id;
    }

    private boolean exists(String authorization) {
        return jdbc.queryForObject("SELECT count(*) FROM oauth2_authorization WHERE id = ?", Integer.class,
                authorization) == 1;
    }

    private Created abandoned() {
        var created = fixture.consent(member);
        fixture.expireCode(created);
        return created;
    }
}
