package io.agentiam.member.audit;

import io.agentiam.api.Action;
import io.agentiam.observability.TraceIds;
import io.agentiam.security.ActorContext;
import io.agentiam.tla.TlaAction;
import io.agentiam.tla.TlaVariable;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

/** 업무 감사. 성공 감사는 실행과 같은 트랜잭션에 저장하고, 거절 감사는 저장에 실패해도 거절을 바꾸지 않는다(Q8). */
@Component
@TlaVariable({"R15.audits", "R21.audited"})
public class MemberAudit {

    private static final Logger log = LoggerFactory.getLogger(MemberAudit.class);

    private final JdbcClient jdbc;
    private final TraceIds traceIds;

    MemberAudit(JdbcClient jdbc, TraceIds traceIds) {
        this.jdbc = jdbc;
        this.traceIds = traceIds;
    }

    /** 저장하지 못하면 예외가 나가 조회도 실패한다. 부른 쪽의 트랜잭션이 커밋되어야 응답할 수 있다. */
    @Transactional(propagation = Propagation.MANDATORY)
    @TlaAction({"R21.Audit", "R21.AuditFails"})
    public void read(ActorContext actor, UUID decisionId) {
        insert(actor, Action.PROFILE_READ, "SUCCESS", null, null, decisionId);
    }

    /** @param version 이 변경이 만든 프로필 버전. 변경과 감사를 일대일로 잇는다 */
    @Transactional(propagation = Propagation.MANDATORY)
    public void updated(ActorContext actor, UUID decisionId, long version) {
        insert(actor, Action.PROFILE_UPDATE, "SUCCESS", null, version, decisionId);
    }

    /** @param decisionId Auth의 결정을 받지 못했으면 null */
    public void denied(ActorContext actor, Action action, String reason, UUID decisionId) {
        try {
            insert(actor, action, "DENIED", reason, null, decisionId);
        } catch (RuntimeException e) {
            log.error("거절 감사를 저장하지 못했다. 거절은 유지한다: action={} reason={}", action, reason, e);
        }
    }

    private void insert(
            ActorContext actor, Action action, String outcome, String reason, Long version, UUID decisionId) {
        jdbc.sql("""
                INSERT INTO member_audit_events
                    (event_id, action, outcome, reason_code, member_id, principal_type, client_id, connection_id,
                     delegation_id, target_id, profile_version, decision_id, token_jti, trace_id)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """)
                .params(UUID.randomUUID(), action.name(), outcome, reason, actor.memberId(),
                        actor.principalType().claim(), actor.clientId(), actor.connectionId(), actor.delegationId(),
                        actor.memberId(), version, decisionId, actor.tokenId(), traceIds.current().orElse(null))
                .update();
    }
}
