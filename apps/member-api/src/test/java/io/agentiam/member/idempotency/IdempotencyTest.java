package io.agentiam.member.idempotency;

import static org.assertj.core.api.Assertions.assertThat;

import io.agentiam.member.config.FakeAuth;
import io.agentiam.member.config.MemberApiTest;
import io.agentiam.test.DbFaults;
import io.agentiam.test.Race;
import io.agentiam.tla.TlaInvariant;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class IdempotencyTest extends MemberApiTest {

    @Test
    @TlaInvariant({"R14.AtMostOnceEffect", "R14.SameKeySameResult"})
    void twentyConcurrentRequestsWithOneKeyChangeOnce() {
        var outcomes = Race.run(20, () -> rename(internal(member, UPDATE), "key", "새 이름"));

        assertThat(outcomes).allSatisfy(o -> assertThat(o.value().status()).isEqualTo(200));
        assertThat(outcomes).extracting(o -> o.value().json()).containsOnly(outcomes.getFirst().value().json());
        assertThat(changes(member)).isEqualTo(1);
        assertThat(audits(member, "PROFILE_UPDATE", "SUCCESS")).hasSize(1);
        assertThat(savedResults(member)).isEqualTo(1);
    }

    @Test
    @TlaInvariant("R14.SameKeySameResult")
    void replayReturnsTheFirstResultEvenAfterLaterChanges() {
        var token = web(member, UPDATE);
        var first = rename(token, "key-1", "처음");
        rename(token, "key-2", "나중");

        var replay = rename(web(member, UPDATE), "key-1", "처음");

        assertThat(replay.status()).isEqualTo(200);
        assertThat(replay.json()).isEqualTo(first.json());
        assertThat(savedName(member)).isEqualTo("나중");
        assertThat(audits(member, "PROFILE_UPDATE", "SUCCESS")).hasSize(2);
    }

    @Test
    void sameKeyWithOtherContentIsAConflict() {
        rename(web(member, UPDATE), "key", "처음");

        assertError(rename(web(member, UPDATE), "key", "다른 내용"), 409, "IDEMPOTENCY_KEY_REUSED");

        assertThat(savedName(member)).isEqualTo("처음");
    }

    @Test
    void keyBelongsToTheMemberAndThePrincipal() {
        rename(web(member, UPDATE), "key", "웹");
        assertThat(rename(internal(member, UPDATE), "key", "연결").text("displayName")).isEqualTo("연결");
        var reconnected = FakeAuth.TOKENS.internal(member, UUID.randomUUID(), UUID.randomUUID(), UPDATE, c -> { });
        assertThat(rename(reconnected, "key", "다시 연결").text("displayName")).isEqualTo("다시 연결");
        var other = UUID.randomUUID();
        assertThat(rename(web(other, UPDATE), "key", "남").text("memberId")).isEqualTo(other.toString());

        assertThat(changes(member)).isEqualTo(3);
    }

    @Test
    void replayIsAuthorizedFirst() {
        rename(internal(member, UPDATE), "key", "처음");
        FakeAuth.decide(request -> FakeAuth.deny("DELEGATION_REVOKED"));

        var replay = rename(internal(member, UPDATE), "key", "처음");

        assertError(replay, 403, "ACCESS_DENIED");
        assertThat(replay.http().body()).doesNotContain("처음").doesNotContain("REVOKED");
    }

    @Test
    void deniedOrFailedKeyCanBeUsedAgain() {
        FakeAuth.decide(request -> FakeAuth.deny("SCOPE_NOT_GRANTED"));
        assertError(rename(web(member, UPDATE), "key", "거절된 내용"), 403, "ACCESS_DENIED");
        FakeAuth.decide(request -> FakeAuth.allow());
        try (var fault = DbFaults.failInserts(dataSource, "member_audit_events")) {
            assertError(rename(web(member, UPDATE), "key", "실패한 내용"), 500, "INTERNAL_ERROR");
        }

        assertThat(rename(web(member, UPDATE), "key", "성공").text("displayName")).isEqualTo("성공");
        assertThat(changes(member)).isEqualTo(1);
    }
}
