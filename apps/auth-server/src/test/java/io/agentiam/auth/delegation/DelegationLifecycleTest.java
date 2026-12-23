package io.agentiam.auth.delegation;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.agentiam.auth.contract.DelegationGuard;
import io.agentiam.auth.contract.DelegationLifecycle;
import io.agentiam.auth.contract.DelegationLifecycle.AccountNotActiveException;
import io.agentiam.auth.contract.DelegationLifecycle.Created;
import io.agentiam.auth.contract.EndReason;
import io.agentiam.security.Scopes;
import io.agentiam.test.DbFaults;
import io.agentiam.test.Race;
import io.agentiam.test.TestDatabase;
import io.agentiam.tla.TlaInvariant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import javax.sql.DataSource;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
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
class DelegationLifecycleTest {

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

    @Autowired
    ExpiredDelegationMarker marker;

    DelegationFixture fixture;
    UUID member;

    @BeforeEach
    void setUp() {
        fixture = new DelegationFixture(jdbc, transaction, lifecycle);
        member = fixture.member();
    }

    @Test
    void consentStoresTheWholeGrant() {
        var created = fixture.consent(member);

        fixture.assertActive(created);
        assertThat(jdbc.queryForMap("""
                SELECT c.member_id, c.registered_client_id, d.expires_at - d.created_at = interval '30 days' AS ttl,
                       (SELECT array_agg(scope ORDER BY scope)::text FROM delegation_scopes s
                        WHERE s.delegation_id = d.delegation_id) AS scopes
                FROM delegations d JOIN connections c USING (connection_id) WHERE d.delegation_id = ?
                """, created.delegationId()))
                .containsEntry("member_id", member).containsEntry("registered_client_id", fixture.client)
                .containsEntry("ttl", true).containsEntry("scopes", "{member:profile:update,member:read}");
        assertThat(jdbc.queryForMap("SELECT * FROM auth_audit_events WHERE delegation_id = ?", created.delegationId()))
                .containsEntry("type", "DELEGATION_CREATED").containsEntry("member_id", member)
                .containsEntry("client_id", fixture.publicClientId())
                .containsEntry("connection_id", created.connectionId()).containsEntry("reason_code", null);
    }

    @Test
    void consentNeedsATransactionAnActiveAccountAndDelegableScopes() {
        var authorization = fixture.authorization(member);
        assertThatThrownBy(() -> lifecycle.create(member, fixture.client, authorization, Scopes.ALL))
                .isInstanceOf(IllegalTransactionStateException.class);
        for (var scopes : List.of(Set.<String>of(), Set.of(Scopes.MEMBER_READ, Scopes.POLICY_CHECK))) {
            assertThatThrownBy(() -> transaction.execute(
                    status -> lifecycle.create(member, fixture.client, authorization, scopes)))
                    .isInstanceOf(IllegalArgumentException.class);
        }
        assertThatThrownBy(() -> fixture.consent(UUID.randomUUID())).isInstanceOf(AccountNotActiveException.class);
        lifecycle.disableAccount(member);
        assertThatThrownBy(() -> fixture.consent(member)).isInstanceOf(AccountNotActiveException.class);

        assertThat(fixture.activeDelegations(member)).isZero();
        assertThat(fixture.audits(member)).containsExactly("ACCOUNT_DISABLED");
    }

    @Test
    void endingAnUnknownDelegationOrAccountChangesNothing() {
        assertThat(lifecycle.end(UUID.randomUUID(), EndReason.MEMBER_REVOKED)).isFalse();
        assertThat(lifecycle.disableAccount(UUID.randomUUID())).isFalse();
        assertThat(lifecycle.enableAccount(member)).isFalse();
        assertThat(fixture.audits(member)).isEmpty();
    }

    /** 철회와 확인을 겹친다. 철회가 커밋된 뒤에 잠근 쪽은 유효하다고 답하지 않는다. */
    @Test
    @TlaInvariant("R08.NoAuthorizationAfterRevocation")
    void nothingIsValidAfterRevocation() {
        for (var round = 0; round < 10; round++) {
            var created = fixture.consent(member);
            var tasks = new ArrayList<Callable<DelegationGuard.Locked>>(Collections.nCopies(8,
                    () -> transaction.execute(status -> guard.lock(created.delegationId()).orElseThrow())));
            tasks.add(4, () -> {
                lifecycle.end(created.delegationId(), EndReason.MEMBER_REVOKED);
                return transaction.execute(status -> guard.lock(created.delegationId()).orElseThrow());
            });

            var outcomes = Race.run(tasks);

            assertThat(outcomes).allMatch(Race.Outcome::succeeded);
            assertThat(outcomes.get(4).value().valid()).isFalse();
            var endedAt = fixture.state(created).endedAt();
            assertThat(outcomes).allSatisfy(outcome ->
                    assertThat(outcome.value().valid()).isEqualTo(outcome.value().checkedAt().isBefore(endedAt)));
        }
    }

    @ParameterizedTest
    @EnumSource(EndReason.class)
    @TlaInvariant({"R09.TerminalIsFinal", "R12.EndTogether"})
    void anEndedDelegationNeverChanges(EndReason first) {
        var created = fixture.consent(member);
        var other = fixture.consent(member);
        assertThat(lifecycle.end(created.delegationId(), first)).isTrue();
        fixture.assertEnded(created, first.status().name(), first.name());
        var ended = fixture.state(created);

        for (var reason : EndReason.values()) {
            assertThat(lifecycle.end(created.delegationId(), reason)).isFalse();
        }
        marker.markExpired(created.delegationId());
        var reconnected = fixture.consent(member);
        lifecycle.disableAccount(member);
        lifecycle.enableAccount(member);

        assertThat(fixture.state(created)).isEqualTo(ended);
        fixture.assertEnded(created, first.status().name(), first.name());
        assertThat(reconnected.delegationId()).isNotEqualTo(created.delegationId());
        assertThat(reconnected.connectionId()).isNotEqualTo(created.connectionId());
        fixture.assertEnded(other, "REVOKED", "ACCOUNT_DISABLED");
    }

    /** 위임과 연결을 바꾼 뒤 감사를 쓰는 순간에 죽는다. */
    @Test
    @TlaInvariant({"R12.EndTogether", "R16.GrantChangeHasOneAudit"})
    void crashInTheMiddleLeavesNothingHalfDone() {
        var created = fixture.consent(member);
        var second = fixture.consent(member);

        try (var ignored = DbFaults.crashOnInsert(dataSource, "auth_audit_events")) {
            assertThatThrownBy(() -> lifecycle.end(created.delegationId(), EndReason.CONNECTION_DISCONNECTED))
                    .isInstanceOf(RuntimeException.class);
            assertThatThrownBy(() -> fixture.consent(member)).isInstanceOf(RuntimeException.class);
        }
        try (var ignored = DbFaults.failInserts(dataSource, "auth_audit_events")) {
            assertThatThrownBy(() -> lifecycle.end(created.delegationId(), EndReason.CONNECTION_DISCONNECTED))
                    .hasMessageContaining("test fault");
            assertThatThrownBy(() -> lifecycle.disableAccount(member)).hasMessageContaining("test fault");
        }
        fixture.assertActive(created);
        fixture.assertActive(second);
        assertThat(fixture.audits(member)).containsExactly("DELEGATION_CREATED", "DELEGATION_CREATED");
        assertThat(jdbc.queryForObject("SELECT count(*) FROM connections WHERE member_id = ?", Integer.class, member))
                .isEqualTo(2);

        assertThat(lifecycle.end(created.delegationId(), EndReason.CONNECTION_DISCONNECTED)).isTrue();
        fixture.assertEnded(created, "REVOKED", "CONNECTION_DISCONNECTED");
        assertThat(lifecycle.disableAccount(member)).isTrue();
        fixture.assertEnded(second, "REVOKED", "ACCOUNT_DISABLED");
    }

    @Test
    @TlaInvariant("R16.GrantChangeHasOneAudit")
    void endJoinsTheCallersTransaction() {
        var created = fixture.consent(member);

        transaction.executeWithoutResult(status -> {
            assertThat(lifecycle.end(created.delegationId(), EndReason.REFRESH_TOKEN_REUSED)).isTrue();
            status.setRollbackOnly();
        });

        fixture.assertActive(created);
    }

    /** 1-1의 완료 조건: 철회, 만료, 계정 정지가 겹쳐도 한 번만 끝나고 감사가 한 건이다. */
    @Test
    @TlaInvariant({"R09.TerminalIsFinal", "R12.EndTogether", "R16.GrantChangeHasOneAudit"})
    void concurrentEndingsLeaveOneAudit() {
        for (var round = 0; round < 20; round++) {
            var owner = fixture.member();
            var created = fixture.consent(owner);
            var other = fixture.consent(owner);
            fixture.expireDelegation(created);
            Callable<Boolean> revoke = () -> lifecycle.end(created.delegationId(), EndReason.MEMBER_REVOKED);
            Callable<Boolean> disconnect =
                    () -> lifecycle.end(created.delegationId(), EndReason.CONNECTION_DISCONNECTED);
            Callable<Boolean> expire = () -> marker.markExpired(created.delegationId());
            Callable<Boolean> disable = () -> lifecycle.disableAccount(owner);
            Callable<Boolean> revokeOther = () -> lifecycle.end(other.delegationId(), EndReason.CLIENT_REVOKED);
            var tasks = new ArrayList<>(
                    List.of(revoke, expire, disable, disconnect, revokeOther, revoke, expire, disable));
            Collections.rotate(tasks, round);

            var outcomes = Race.run(tasks);

            // 교착이 있으면 여기서 실패한다.
            assertThat(outcomes).allMatch(Race.Outcome::succeeded);
            for (var each : List.of(created, other)) {
                var state = fixture.state(each);
                fixture.assertEnded(each, EndReason.valueOf(state.endReason()).status().name(), state.endReason());
            }
            assertThat(fixture.audits(owner)).containsExactlyInAnyOrder("DELEGATION_CREATED", "DELEGATION_CREATED",
                    "DELEGATION_ENDED", "DELEGATION_ENDED", "ACCOUNT_DISABLED");
        }
    }

    @Test
    @TlaInvariant("R13.DisabledMeansNothing")
    void disablingEndsEveryDelegationForGood() {
        var delegations = List.of(fixture.consent(member), fixture.consent(member));
        var othersDelegation = fixture.consent(fixture.member());

        assertThat(lifecycle.disableAccount(member)).isTrue();
        assertThat(lifecycle.disableAccount(member)).isFalse();

        assertThat(fixture.activeDelegations(member)).isZero();
        delegations.forEach(each -> fixture.assertEnded(each, "REVOKED", "ACCOUNT_DISABLED"));
        fixture.assertActive(othersDelegation);

        assertThat(lifecycle.enableAccount(member)).isTrue();
        assertThat(lifecycle.enableAccount(member)).isFalse();
        delegations.forEach(each -> fixture.assertEnded(each, "REVOKED", "ACCOUNT_DISABLED"));
        fixture.assertActive(fixture.consent(member));
        assertThat(fixture.audits(member)).containsOnlyOnce("ACCOUNT_DISABLED", "ACCOUNT_ENABLED");
    }

    /** 동의가 계정을 확인한 뒤 커밋하기 전에 정지가 들어온다. 정지는 기다렸다가 그 위임까지 끝낸다. */
    @Test
    @TlaInvariant("R13.DisabledMeansNothing")
    void disablingWaitsForAConsentInProgress() throws Exception {
        var disabling = new ArrayList<CompletableFuture<Boolean>>();
        var created = new ArrayList<Created>();

        transaction.executeWithoutResult(status -> {
            created.add(fixture.consent(member));
            disabling.add(CompletableFuture.supplyAsync(() -> lifecycle.disableAccount(member)));
            fixture.awaitLockWait();
        });

        assertThat(disabling.getFirst().get(10, TimeUnit.SECONDS)).isTrue();
        fixture.assertEnded(created.getFirst(), "REVOKED", "ACCOUNT_DISABLED");
        assertThat(jdbc.queryForObject("SELECT ended_at >= created_at FROM delegations WHERE delegation_id = ?",
                Boolean.class, created.getFirst().delegationId())).isTrue();
    }

    @Test
    @TlaInvariant("R13.DisabledMeansNothing")
    void consentRacingWithDisablingLeavesNoActiveDelegation() {
        for (var round = 0; round < 20; round++) {
            var owner = fixture.member();
            var tasks = new ArrayList<Callable<Object>>(Collections.nCopies(5, () -> fixture.consent(owner)));
            tasks.add(round % 6, () -> lifecycle.disableAccount(owner));

            var outcomes = Race.run(tasks);

            assertThat(outcomes).allMatch(
                    outcome -> outcome.succeeded() || outcome.error() instanceof AccountNotActiveException);
            assertThat(fixture.activeDelegations(owner)).isZero();
        }
    }
}
