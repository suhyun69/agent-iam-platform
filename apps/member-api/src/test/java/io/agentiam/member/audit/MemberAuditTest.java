package io.agentiam.member.audit;

import static org.assertj.core.api.Assertions.assertThat;

import io.agentiam.member.config.FakeAuth;
import io.agentiam.member.config.MemberApiTest;
import io.agentiam.test.DbFaults;
import io.agentiam.test.StubServer.Response;
import io.agentiam.tla.TlaInvariant;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class MemberAuditTest extends MemberApiTest {

    @Test
    @TlaInvariant("R15.AuditMatchesEffect")
    void changeAndAuditAreCommittedOrRolledBackTogether() {
        assertThat(rename(internal(member, UPDATE), "ok", "커밋").status()).isEqualTo(200);
        assertThat(audits(member, "PROFILE_UPDATE", "SUCCESS")).singleElement().satisfies(audit ->
                assertThat(audit).containsEntry("profile_version", 2L).containsEntry("connection_id", connection)
                        .containsEntry("delegation_id", delegation).containsEntry("client_id", "claude-code"));

        try (var fault = DbFaults.failInserts(dataSource, "member_audit_events")) {
            assertError(rename(internal(member, UPDATE), "fail", "감사 실패"), 500, "INTERNAL_ERROR");
        }
        assertOneChange();

        // 변경한 뒤 커밋하기 전에 DB 연결이 끊긴다.
        try (var fault = DbFaults.crashOnInsert(dataSource, "member_audit_events")) {
            assertError(rename(internal(member, UPDATE), "crash", "연결 끊김"), 500, "INTERNAL_ERROR");
        }
        assertOneChange();

        assertThat(rename(internal(member, UPDATE), "crash", "재시도").status()).isEqualTo(200);
        assertThat(changes(member)).isEqualTo(2);
        assertThat(audits(member, "PROFILE_UPDATE", "SUCCESS")).hasSize(2);
    }

    private void assertOneChange() {
        assertThat(savedName(member)).isEqualTo("커밋");
        assertThat(changes(member)).isEqualTo(1);
        assertThat(audits(member, "PROFILE_UPDATE", "SUCCESS")).hasSize(1);
        assertThat(savedResults(member)).isEqualTo(1);
    }

    @Test
    void failedFirstChangeLeavesNothing() {
        try (var fault = DbFaults.crashOnInsert(dataSource, "member_audit_events")) {
            assertError(rename(web(member, UPDATE), "key", "이름"), 500, "INTERNAL_ERROR");
        }

        assertThat(savedName(member)).isNull();
        assertThat(savedResults(member)).isZero();
        assertThat(successes(member)).isZero();
    }

    @Test
    void denialIsAuditedWithItsReason() {
        var decision = UUID.randomUUID();
        FakeAuth.decide(request -> Response.json(200, """
                {"decisionId": "%s", "decision": "DENY", "reason": "DELEGATION_REVOKED", "policyVersion": "1",
                 "decidedAt": "2026-01-01T00:00:00Z"}""".formatted(decision)));

        assertError(read(internal(member, READ)), 403, "ACCESS_DENIED");
        assertThat(audits(member, "PROFILE_READ", "DENIED")).singleElement().satisfies(audit ->
                assertThat(audit).containsEntry("reason_code", "DELEGATION_REVOKED")
                        .containsEntry("decision_id", decision).containsEntry("connection_id", connection));

        assertError(rename(web(member, READ), "key", "이름"), 403, "INSUFFICIENT_SCOPE");
        assertThat(audits(member, "PROFILE_UPDATE", "DENIED")).singleElement().satisfies(audit ->
                assertThat(audit).containsEntry("reason_code", "INSUFFICIENT_SCOPE")
                        .containsEntry("decision_id", null).containsEntry("principal_type", "member"));
    }

    @Test
    void denialStandsWhenItsAuditFails() {
        FakeAuth.decide(request -> FakeAuth.deny("ACCOUNT_DISABLED"));
        try (var fault = DbFaults.failInserts(dataSource, "member_audit_events")) {
            assertError(read(web(member, READ)), 403, "ACCESS_DENIED");
            assertError(read(web(member, UPDATE)), 403, "INSUFFICIENT_SCOPE");
        }
        assertThat(savedName(member)).isNull();
    }
}
