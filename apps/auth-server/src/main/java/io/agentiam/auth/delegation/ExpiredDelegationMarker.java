package io.agentiam.auth.delegation;

import io.agentiam.auth.contract.DelegationLifecycle;
import io.agentiam.auth.contract.EndReason;
import io.agentiam.tla.TlaAction;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/** 기한이 지난 위임을 EXPIRED로 표시한다. 유효성은 항상 시각으로 판단하므로 늦어도 안전하다(Q13). */
@Component
class ExpiredDelegationMarker {

    private static final Logger log = LoggerFactory.getLogger(ExpiredDelegationMarker.class);

    private final JdbcClient jdbc;
    private final DelegationLifecycle lifecycle;

    ExpiredDelegationMarker(JdbcClient jdbc, DelegationLifecycle lifecycle) {
        this.jdbc = jdbc;
        this.lifecycle = lifecycle;
    }

    /** 위임마다 따로 커밋한다. 하나가 실패해도 나머지는 끝나고, 실패한 것은 다음 차례에 다시 찾는다. */
    @Scheduled(initialDelay = 1, fixedDelay = 1, timeUnit = TimeUnit.MINUTES)
    void markAll() {
        var expired = jdbc.sql("SELECT delegation_id FROM delegations WHERE status = 'ACTIVE' AND expires_at <= now()")
                .query(UUID.class).list();
        for (var delegationId : expired) {
            try {
                markExpired(delegationId);
            } catch (RuntimeException e) {
                log.warn("만료 표시 실패: delegation={}", delegationId, e);
            }
        }
    }

    /** {@code expires_at}은 바뀌지 않으므로 기한은 다시 확인하지 않는다. 이미 끝났으면 {@code end}가 아무것도 하지 않는다. */
    @TlaAction({"R09.MarkExpired", "R10.MarkExpired"})
    boolean markExpired(UUID delegationId) {
        return lifecycle.end(delegationId, EndReason.EXPIRED);
    }
}
