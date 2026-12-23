package io.agentiam.member.authorization;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.agentiam.api.ErrorCode;
import io.agentiam.member.config.ApiException;
import io.agentiam.member.config.FakeAuth;
import io.agentiam.member.config.MemberApiTest;
import io.agentiam.test.DbFaults;
import io.agentiam.tla.TlaInvariant;
import java.time.Duration;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.Test;

class CommitDeadlineTest extends MemberApiTest {

    static final String LOCK = "SELECT * FROM member_profiles WHERE member_id = ? FOR UPDATE";

    @Test
    @TlaInvariant({"R18.CommittedWithinLimit", "R15.AuditMatchesEffect"}) // 감사까지 저장한 뒤에 롤백되는 경우다
    void changeThatWaitedTooLongForALockIsRolledBack() throws Exception {
        rename(web(member, UPDATE), "first", "처음");

        CompletableFuture<Reply> late;
        try (var lock = DbFaults.lockRows(dataSource, LOCK, member)) {
            late = CompletableFuture.supplyAsync(() -> rename(web(member, UPDATE), "late", "늦은 이름"));
            Thread.sleep(5_500);
            assertThat(late).isNotDone();
        }

        assertError(late.get(10, TimeUnit.SECONDS), 503, "COMMIT_DEADLINE_EXCEEDED");
        assertThat(savedName(member)).isEqualTo("처음");
        assertThat(changes(member)).isEqualTo(1);
        assertThat(savedResults(member)).isEqualTo(1);
        assertThat(audits(member, "PROFILE_UPDATE", "SUCCESS")).hasSize(1);

        // 롤백했으므로 같은 키로 다시 시도할 수 있다.
        assertThat(rename(web(member, UPDATE), "late", "늦은 이름").status()).isEqualTo(200);
    }

    @Test
    @TlaInvariant("R18.CommittedWithinLimit")
    void timeSpentWaitingForAuthCounts() throws Exception {
        rename(web(member, UPDATE), "first", "처음");
        FakeAuth.decide(request -> FakeAuth.allow().after(Duration.ofMillis(1_500)));

        CompletableFuture<Reply> late;
        try (var lock = DbFaults.lockRows(dataSource, LOCK, member)) {
            // 잠금은 약 3.9초만 기다리지만 인가를 요청한 때부터는 5초가 넘는다.
            late = CompletableFuture.supplyAsync(() -> rename(web(member, UPDATE), "late", "늦은 이름"));
            Thread.sleep(5_400);
        }

        assertError(late.get(10, TimeUnit.SECONDS), 503, "COMMIT_DEADLINE_EXCEEDED");
        assertThat(savedName(member)).isEqualTo("처음");
    }

    @Test
    void shortWaitIsCommitted() throws Exception {
        rename(web(member, UPDATE), "first", "처음");

        CompletableFuture<Reply> change;
        try (var lock = DbFaults.lockRows(dataSource, LOCK, member)) {
            change = CompletableFuture.supplyAsync(() -> rename(web(member, UPDATE), "second", "다음"));
            Thread.sleep(1_000);
        }

        assertThat(change.get(10, TimeUnit.SECONDS).status()).isEqualTo(200);
        assertThat(savedName(member)).isEqualTo("다음");
    }

    @Test
    @TlaInvariant("R18.CommittedWithinLimit")
    void limitIsInclusiveAndUsesTheMonotonicClock() {
        // nanoTime은 음수에서 시작해 넘칠 수도 있다.
        var time = new AtomicLong(Long.MAX_VALUE - 1);
        var deadline = new CommitDeadline(Duration.ofSeconds(5), time::get);
        var authorization = new Authorization(null, UUID.randomUUID(), deadline.now());

        time.addAndGet(Duration.ofSeconds(5).toNanos());
        assertThatCode(() -> deadline.begin(authorization)).doesNotThrowAnyException();
        assertThatCode(() -> deadline.checkBeforeCommit(authorization)).doesNotThrowAnyException();

        time.incrementAndGet();
        assertThatThrownBy(() -> deadline.begin(authorization)).isInstanceOf(ApiException.class);
        assertThatThrownBy(() -> deadline.checkBeforeCommit(authorization)).isInstanceOfSatisfying(
                ApiException.class, e -> assertThat(e.code()).isEqualTo(ErrorCode.COMMIT_DEADLINE_EXCEEDED));
    }
}
