package io.agentiam.member.profile;

import static org.assertj.core.api.Assertions.assertThat;

import io.agentiam.api.ApiHeaders;
import io.agentiam.member.config.MemberApiTest;
import io.agentiam.test.DbFaults;
import io.agentiam.test.Race;
import io.agentiam.tla.TlaInvariant;
import java.util.ArrayList;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Callable;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class ProfileTest extends MemberApiTest {

    @Test
    void firstReadCreatesTheProfile() {
        var reply = read(web(member, READ));

        assertThat(reply.status()).isEqualTo(200);
        assertThat(reply.json().propertyNames())
                .containsExactlyInAnyOrder("memberId", "displayName", "version", "updatedAt");
        assertThat(reply.text("memberId")).isEqualTo(member.toString());
        assertThat(reply.text("displayName")).isEqualTo("회원-" + member.toString().substring(0, 8));
        assertThat(reply.json().path("version").asLong()).isEqualTo(1);
        assertThat(reply.text("updatedAt")).matches("\\d{4}-\\d{2}-\\d{2}T.*Z");
    }

    @Test
    @TlaInvariant("R01.NoCrossMemberExecution")
    void everyRequestTouchesOnlyItsOwnSubject() {
        var other = UUID.randomUUID();
        var tasks = new ArrayList<Callable<Reply>>();
        for (var i = 0; i < 10; i++) {
            for (var id : new UUID[] {member, other}) {
                var victim = id.equals(member) ? other : member;
                var key = "k" + i;
                // 요청에 적은 회원 ID는 신원이 아니다.
                tasks.add(() -> send("PATCH", "/api/v1/me/profile?memberId=" + victim, web(id, BOTH), body("이름-" + id),
                        Map.of(ApiHeaders.IDEMPOTENCY_KEY, key, "X-Member-Id", victim.toString())));
                tasks.add(() -> send("GET", "/internal/v1/me?member_id=" + victim, internal(id, BOTH), null,
                        Map.of("X-Member-Id", victim.toString())));
            }
        }

        var outcomes = Race.run(tasks);

        for (var i = 0; i < outcomes.size(); i++) {
            var subject = i % 4 < 2 ? member : other;
            assertThat(outcomes.get(i).value().status()).isEqualTo(200);
            assertThat(outcomes.get(i).value().text("memberId")).isEqualTo(subject.toString());
        }
        assertThat(savedName(member)).isEqualTo("이름-" + member);
        assertThat(savedName(other)).isEqualTo("이름-" + other);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM member_audit_events WHERE member_id IN (?, ?) "
                + "AND target_id <> member_id", Integer.class, member, other)).isZero();
    }

    @Test
    void memberIdInTheBodyIsRejected() {
        var reply = send("PATCH", "/api/v1/me/profile", web(member, BOTH),
                "{\"displayName\": \"a\", \"memberId\": \"" + UUID.randomUUID() + "\"}",
                Map.of(ApiHeaders.IDEMPOTENCY_KEY, "k"));

        assertError(reply, 400, "INVALID_REQUEST");
        assertThat(savedName(member)).isNull();
    }

    @Test
    @TlaInvariant("R17.AtMostOneProfile")
    void concurrentFirstRequestsCreateOneProfile() {
        var outcomes = Race.run(20, () -> read(web(member, READ)));

        assertThat(outcomes).allSatisfy(outcome -> {
            assertThat(outcome.value().status()).isEqualTo(200);
            assertThat(outcome.value().json().path("version").asLong()).isEqualTo(1);
        });
        assertThat(jdbc.queryForObject("SELECT count(*) FROM member_profiles WHERE member_id = ?", Integer.class,
                member)).isEqualTo(1);
    }

    @Test
    @TlaInvariant("R17.DefaultNeverOverwrites")
    void creationNeverResetsAChangedName() {
        var tasks = new ArrayList<Callable<Reply>>();
        for (var i = 0; i < 10; i++) {
            tasks.add(() -> read(web(member, READ)));
        }
        tasks.add(5, () -> rename(web(member, UPDATE), "k", "바꾼 이름"));

        assertThat(Race.run(tasks)).allSatisfy(o -> assertThat(o.value().status()).isEqualTo(200));

        assertThat(savedName(member)).isEqualTo("바꾼 이름");
        assertThat(read(web(member, READ)).text("displayName")).isEqualTo("바꾼 이름");
        assertThat(changes(member)).isEqualTo(1);
    }

    @Test
    void differentKeysAreAllApplied() {
        var tasks = new ArrayList<Callable<Reply>>();
        for (var i = 0; i < 10; i++) {
            var name = "이름" + i;
            tasks.add(() -> rename(web(member, UPDATE), name.replace("이름", "key-"), name));
        }

        assertThat(Race.run(tasks)).extracting(o -> o.value().json().path("version").asLong())
                .containsExactlyInAnyOrder(2L, 3L, 4L, 5L, 6L, 7L, 8L, 9L, 10L, 11L);
        assertThat(audits(member, "PROFILE_UPDATE", "SUCCESS")).hasSize(10);
    }

    @Test
    @TlaInvariant("R21.RespondedHasPriorAudit")
    void profileIsReturnedOnlyAfterItsAuditIsCommitted() {
        assertThat(read(internal(member, READ)).status()).isEqualTo(200);
        assertThat(audits(member, "PROFILE_READ", "SUCCESS")).singleElement().satisfies(audit -> {
            assertThat(audit).containsEntry("principal_type", "delegated_connection")
                    .containsEntry("client_id", "claude-code").containsEntry("connection_id", connection)
                    .containsEntry("delegation_id", delegation).containsEntry("target_id", member);
            assertThat(audit.get("decision_id")).isNotNull();
            assertThat(audit.get("token_jti")).isNotNull();
            assertThat(audit.get("trace_id")).isNotNull();
        });

        try (var fault = DbFaults.failInserts(dataSource, "member_audit_events")) {
            var reply = read(internal(member, READ));
            assertError(reply, 500, "INTERNAL_ERROR");
            assertThat(reply.http().body()).doesNotContain("회원-").doesNotContain("test fault");
        }
        try (var fault = DbFaults.crashOnInsert(dataSource, "member_audit_events")) {
            assertError(read(internal(member, READ)), 500, "INTERNAL_ERROR");
        }
        assertThat(audits(member, "PROFILE_READ", "SUCCESS")).hasSize(1);
    }

    @ParameterizedTest
    @ValueSource(strings = {"{}", "{\"displayName\": \"\"}", "{\"displayName\": \" a\"}", "{\"displayName\": null}",
            "{\"displayName\": \"a\\u0000b\"}", "not json", ""})
    void malformedBodiesAreRejected(String body) {
        assertError(send("PATCH", "/api/v1/me/profile", web(member, UPDATE), body,
                Map.of(ApiHeaders.IDEMPOTENCY_KEY, "k")), 400, "INVALID_REQUEST");
        assertThat(savedName(member)).isNull();
    }

    @Test
    void idempotencyKeyIsRequiredAndBounded() {
        assertError(send("PATCH", "/api/v1/me/profile", web(member, UPDATE), body("a"), Map.of()), 400,
                "INVALID_REQUEST");
        for (var key : new String[] {"has space", "k".repeat(129), "a/b"}) {
            assertError(rename(web(member, UPDATE), key, "a"), 400, "INVALID_REQUEST");
        }
        assertThat(savedName(member)).isNull();
    }
}
