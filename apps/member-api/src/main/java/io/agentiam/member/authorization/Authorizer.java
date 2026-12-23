package io.agentiam.member.authorization;

import io.agentiam.api.Action;
import io.agentiam.api.ErrorCode;
import io.agentiam.api.PolicyCheckRequest;
import io.agentiam.api.PolicyDecision;
import io.agentiam.member.audit.MemberAudit;
import io.agentiam.member.config.ApiException;
import io.agentiam.security.ActorContext;
import io.agentiam.tla.TlaAction;
import io.agentiam.tla.TlaVariable;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

/** 요청마다 Auth에 인가를 묻는다. 확실한 ALLOW가 아니면 모두 거절이며 결정을 저장해 두지 않는다(R07). */
@Component
public class Authorizer {

    private static final Logger log = LoggerFactory.getLogger(Authorizer.class);

    private final PolicyClient policy;
    private final CommitDeadline deadline;
    private final MemberAudit audit;

    Authorizer(PolicyClient policy, CommitDeadline deadline, MemberAudit audit) {
        this.policy = policy;
        this.deadline = deadline;
        this.audit = audit;
    }

    /** DB 트랜잭션 안에서 부르면 Auth를 기다리는 동안 잠금을 잡으므로 막는다. */
    @Transactional(propagation = Propagation.NEVER)
    @TlaAction({"R07.Ask", "R18.Ask"})
    public Authorization authorize(ActorContext actor, Action action) {
        var askedAt = deadline.now();
        PolicyDecision decision;
        try {
            decision = policy.check(new PolicyCheckRequest(
                    actor.memberId(), actor.clientId(), actor.connectionId(), actor.delegationId(), action));
        } catch (RuntimeException e) {
            throw timeout(actor, action, e);
        }
        return receive(actor, action, askedAt, decision);
    }

    @TlaAction("R07.Receive")
    private Authorization receive(
            ActorContext actor, Action action, long askedAt, @TlaVariable("R07.decision") PolicyDecision decision) {
        if (decision.allowed()) {
            return new Authorization(actor, decision.decisionId(), askedAt);
        }
        if (decision.decision() != PolicyDecision.Decision.DENY || decision.reason() == null) {
            throw timeout(actor, action, new IllegalStateException("앞뒤가 맞지 않는 결정이다"));
        }
        throw deny(actor, action, ErrorCode.ACCESS_DENIED, decision.reason().name(), decision.decisionId());
    }

    /** 시간 초과, 오류 상태, 읽을 수 없는 응답. 결정이 났는지 모르므로 거절한다. */
    @TlaAction("R07.Timeout")
    private ApiException timeout(ActorContext actor, Action action, RuntimeException cause) {
        log.warn("Auth에서 인가 결정을 받지 못했다: action={}", action, cause);
        return deny(actor, action, ErrorCode.POLICY_UNAVAILABLE, ErrorCode.POLICY_UNAVAILABLE.name(), null);
    }

    private ApiException deny(ActorContext actor, Action action, ErrorCode code, String reason, UUID decisionId) {
        audit.denied(actor, action, reason, decisionId);
        return new ApiException(code, code == ErrorCode.ACCESS_DENIED
                ? "허용되지 않은 요청이다" : "인가를 확인할 수 없다. 잠시 뒤 다시 시도한다");
    }
}
