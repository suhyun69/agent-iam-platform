package io.agentiam.auth.delegation;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.agentiam.api.PolicyDecision.Reason;
import io.agentiam.auth.contract.DelegationGuard;
import io.agentiam.auth.contract.DelegationGuard.Locked;
import io.agentiam.auth.contract.DelegationLifecycle;
import io.agentiam.auth.contract.DelegationLifecycle.Created;
import io.agentiam.auth.contract.EndReason;
import io.agentiam.security.Scopes;
import io.agentiam.test.DbFaults;
import io.agentiam.test.TestDatabase;
import io.agentiam.tla.TlaInvariant;
import java.util.ArrayList;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import javax.sql.DataSource;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.transaction.IllegalTransactionStateException;
import org.springframework.transaction.support.TransactionTemplate;

@SpringBootTest
@ActiveProfiles("local")
@Import(TestDatabase.Iam.class)
class DelegationGuardTest {

    @Autowired
    JdbcTemplate jdbc;

    @Autowired
    DataSource dataSource;

    @Autowired
    TransactionTemplate transaction;

    @Autowired
    DelegationLifecycle lifecycle;

    @Autowired
    DelegationGuard guard;

    DelegationFixture fixture;
    UUID member;
    Created created;

    @BeforeEach
    void setUp() {
        fixture = new DelegationFixture(jdbc, transaction, lifecycle);
        member = fixture.member();
        created = fixture.consent(member);
    }

    @Test
    void givesTheStoredGrant() {
        var locked = lock();

        assertThat(locked.valid()).isTrue();
        assertThat(locked.memberId()).isEqualTo(member);
        assertThat(locked.clientId()).isEqualTo(fixture.publicClientId());
        assertThat(locked.connectionId()).isEqualTo(created.connectionId());
        assertThat(locked.delegationId()).isEqualTo(created.delegationId());
        assertThat(locked.scopes()).isEqualTo(Scopes.ALL);
        assertThat(locked.checkedAt()).isBefore(locked.expiresAt());

        var byAuthorization = transaction.execute(
                status -> guard.lockByAuthorization(fixture.authorizationOf(created)).orElseThrow());
        assertThat(byAuthorization.delegationId()).isEqualTo(created.delegationId());
    }

    @Test
    void unknownGrantIsEmpty() {
        transaction.executeWithoutResult(status -> {
            assertThat(guard.lock(UUID.randomUUID())).isEmpty();
            assertThat(guard.lockByAuthorization(fixture.authorization(member))).isEmpty();
        });
    }

    @Test
    void needsATransaction() {
        assertThatThrownBy(() -> guard.lock(created.delegationId()))
                .isInstanceOf(IllegalTransactionStateException.class);
        assertThatThrownBy(() -> guard.lockByAuthorization("any"))
                .isInstanceOf(IllegalTransactionStateException.class);
    }

    @Test
    void tellsWhyItIsNotValid() {
        lifecycle.end(created.delegationId(), EndReason.MEMBER_REVOKED);
        assertThat(lock().reason()).isEqualTo(Reason.DELEGATION_REVOKED);

        created = fixture.consent(member);
        lifecycle.end(created.delegationId(), EndReason.NEVER_COMPLETED);
        assertThat(lock().reason()).isEqualTo(Reason.DELEGATION_EXPIRED);

        // 정상 경로로는 생기지 않지만, 생기더라도 유효하다고 답하지 않는다(§10).
        created = fixture.consent(member);
        jdbc.update("UPDATE connections SET status = 'DISCONNECTED', disconnected_at = now() WHERE connection_id = ?",
                created.connectionId());
        assertThat(lock().reason()).isEqualTo(Reason.CONNECTION_DISCONNECTED);

        lifecycle.disableAccount(member);
        assertThat(lock().reason()).isEqualTo(Reason.ACCOUNT_DISABLED);
    }

    @Test
    @TlaInvariant("R10.NoAllowAfterExpiry")
    void expiryDoesNotWaitForTheMark() {
        fixture.expireDelegation(created);

        assertThat(lock().reason()).isEqualTo(Reason.DELEGATION_EXPIRED);
    }

    /** 잠금을 기다리는 동안 기한이 지난다. 트랜잭션을 시작한 시각으로 판단하면 유효하다고 답한다. */
    @Test
    @TlaInvariant("R10.NoAllowAfterExpiry")
    void timeSpentWaitingForTheLockCounts() throws Exception {
        jdbc.update("UPDATE delegations SET expires_at = clock_timestamp() + interval '2 seconds' "
                + "WHERE delegation_id = ?", created.delegationId());
        CompletableFuture<Locked> waiting;
        try (var ignored = DbFaults.lockRows(dataSource,
                "SELECT 1 FROM delegations WHERE delegation_id = ? FOR UPDATE", created.delegationId())) {
            waiting = CompletableFuture.supplyAsync(this::lock);
            fixture.awaitLockWait();
            jdbc.execute("SELECT pg_sleep(2.1)");
        }

        assertThat(waiting.get(10, TimeUnit.SECONDS).reason()).isEqualTo(Reason.DELEGATION_EXPIRED);
    }

    /** 유효하다고 확인한 트랜잭션이 커밋할 때까지 철회가 기다린다. */
    @Test
    void holdsTheGrantUntilCommit() throws Exception {
        var ending = new ArrayList<CompletableFuture<Boolean>>();

        transaction.executeWithoutResult(status -> {
            assertThat(guard.lock(created.delegationId()).orElseThrow().valid()).isTrue();
            ending.add(CompletableFuture.supplyAsync(
                    () -> lifecycle.end(created.delegationId(), EndReason.MEMBER_REVOKED)));
            fixture.awaitLockWait();
            fixture.assertActive(created);
        });

        assertThat(ending.getFirst().get(10, TimeUnit.SECONDS)).isTrue();
        fixture.assertEnded(created, "REVOKED", "MEMBER_REVOKED");
    }

    private Locked lock() {
        return transaction.execute(status -> guard.lock(created.delegationId()).orElseThrow());
    }
}
