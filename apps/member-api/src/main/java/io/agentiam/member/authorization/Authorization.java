package io.agentiam.member.authorization;

import io.agentiam.security.ActorContext;
import io.agentiam.tla.TlaVariable;
import java.util.UUID;

/**
 * 요청 하나가 Auth에서 받은 ALLOW. {@link Authorizer}만 만들 수 있고, 프로필을 읽거나 바꾸는 메서드는 이 값을 요구한다.
 * 저장하거나 다른 요청에 다시 쓰지 않는다(R07).
 */
public final class Authorization {

    private final ActorContext actor;
    private final UUID decisionId;
    @TlaVariable("R18.askedAt")
    private final long askedAt;

    Authorization(ActorContext actor, UUID decisionId, long askedAt) {
        this.actor = actor;
        this.decisionId = decisionId;
        this.askedAt = askedAt;
    }

    public ActorContext actor() {
        return actor;
    }

    public UUID decisionId() {
        return decisionId;
    }

    /** {@link CommitDeadline#now}로 잰, 인가를 요청하기 직전. */
    long askedAt() {
        return askedAt;
    }
}
