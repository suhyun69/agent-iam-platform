package io.agentiam.member.idempotency;

import io.agentiam.api.Action;
import io.agentiam.security.ActorContext;
import io.agentiam.tla.TlaVariable;
import java.util.UUID;

/** 넷이 모두 같으면 같은 요청이다(R14). 다시 연결하면 호출 주체가 달라져 다른 요청이 된다. */
@TlaVariable("R14.key")
public record IdempotencyKey(UUID memberId, String principalKey, Action operation, String value) {

    public static IdempotencyKey of(ActorContext actor, Action operation, String value) {
        return new IdempotencyKey(actor.memberId(), actor.principalKey(), operation, value);
    }
}
