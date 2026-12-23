package io.agentiam.auth.connection;

import io.agentiam.auth.contract.DelegationLifecycle;
import io.agentiam.auth.contract.EndReason;
import io.agentiam.tla.TlaAction;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.transaction.support.TransactionTemplate;

/** 토큰을 받지 않은 채 code가 만료된 연결을 끝내고(R20), 답하지 않은 동의 요청과 끝난 인증 기록을 지운다. 대상은 매번 DB에서 찾는다. */
@Component
class AbandonedConnectionSweeper {

    private static final Logger log = LoggerFactory.getLogger(AbandonedConnectionSweeper.class);

    /** 한 트랜잭션에서 지우는 인증 기록의 수. */
    static final int BATCH = 500;

    private record Abandoned(String authorizationId, UUID delegationId) {
    }

    private final JdbcClient jdbc;
    private final TransactionTemplate transaction;
    private final DelegationLifecycle lifecycle;

    AbandonedConnectionSweeper(JdbcClient jdbc, TransactionTemplate transaction, DelegationLifecycle lifecycle) {
        this.jdbc = jdbc;
        this.transaction = transaction;
        this.lifecycle = lifecycle;
    }

    /** 연결마다 따로 커밋한다. 하나가 실패해도 나머지는 끝나고, 실패한 것은 다음 차례에 다시 찾는다. */
    @Scheduled(initialDelay = 1, fixedDelay = 1, timeUnit = TimeUnit.MINUTES)
    void sweepAll() {
        var abandoned = jdbc.sql("""
                SELECT a.id AS authorization_id, d.delegation_id
                FROM delegations d
                JOIN grant_bindings b USING (delegation_id)
                JOIN oauth2_authorization a ON a.id = b.oauth_authorization_id
                WHERE d.status = 'ACTIVE' AND a.access_token_value IS NULL AND a.authorization_code_expires_at <= now()
                """).query(Abandoned.class).list();
        for (var each : abandoned) {
            try {
                sweep(each.authorizationId(), each.delegationId());
            } catch (RuntimeException e) {
                log.warn("미완료 연결 정리 실패: delegation={}", each.delegationId(), e);
            }
        }
    }

    /**
     * code 교환도 authorization 행을 먼저 잠근다. 만료 직전에 시작한 교환이 있으면 그 결과를 기다렸다가 다시 확인하므로,
     * 방금 토큰을 받은 위임을 끝내지 않는다.
     */
    @TlaAction("R20.Sweep")
    boolean sweep(String authorizationId, UUID delegationId) {
        return Boolean.TRUE.equals(transaction.execute(status -> {
            var stillAbandoned = jdbc.sql("""
                    SELECT 1 FROM oauth2_authorization
                    WHERE id = ? AND access_token_value IS NULL AND authorization_code_expires_at <= now()
                    FOR NO KEY UPDATE
                    """).param(authorizationId).query(Integer.class).optional().isPresent();
            return stillAbandoned && lifecycle.end(delegationId, EndReason.NEVER_COMPLETED);
        }));
    }

    /**
     * 동의 화면에서 한 시간 동안 답하지 않은 요청을 지운다(Q19). 아직 연결도 위임도 없다. 그 순간 동의가 처리되고 있으면
     * 행 잠금에서 기다렸다가 조건을 다시 보므로, 방금 code를 받은 행은 남는다.
     */
    @Scheduled(initialDelay = 1, fixedDelay = 1, timeUnit = TimeUnit.MINUTES)
    void deleteUnanswered() {
        jdbc.sql("""
                DELETE FROM oauth2_authorization
                WHERE authorization_code_value IS NULL AND created_at <= now() - interval '1 hour'
                """).update();
    }

    /** 묶음마다 따로 커밋해, 밀린 것이 많아도 잠금을 오래 쥐지 않는다. */
    @Scheduled(initialDelay = 1, fixedDelay = 1, timeUnit = TimeUnit.MINUTES)
    void deleteEnded() {
        while (deleteEndedBatch() == BATCH) {
            // 가득 찬 묶음이 나오는 동안 이어서 지운다.
        }
    }

    /**
     * 끝난 위임과 웹 로그인의 인증 기록을 지운다(Q22). 살아 있는 위임의 기록을 지우면 이미 쓴 token이 다시 와도 알아보지
     * 못하므로(R19) 남긴다. 끝난 위임은 되살아나지 않으므로(R09) 확인한 뒤에 지워도 안전하다.
     *
     * <p>token을 쓰는 요청처럼 authorization 행을 먼저 잠근다. 다른 요청이 쓰고 있는 행은 다음 차례에 지운다.
     */
    @TlaAction("R19.Forget")
    int deleteEndedBatch() {
        return transaction.execute(status -> {
            var ids = jdbc.sql("""
                    SELECT a.id FROM oauth2_authorization a
                    WHERE a.authorization_code_expires_at <= now() AND NOT EXISTS (
                        SELECT 1 FROM grant_bindings b JOIN delegations d USING (delegation_id)
                        WHERE b.oauth_authorization_id = a.id AND d.status = 'ACTIVE')
                    LIMIT ? FOR UPDATE OF a SKIP LOCKED
                    """).param(BATCH).query(String.class).list();
            if (!ids.isEmpty()) {
                delete("spent_refresh_tokens", "oauth_authorization_id", ids);
                delete("grant_bindings", "oauth_authorization_id", ids);
                delete("oauth2_authorization", "id", ids);
            }
            return ids.size();
        });
    }

    private void delete(String table, String column, List<String> ids) {
        jdbc.sql("DELETE FROM " + table + " WHERE " + column + " IN (:ids)").param("ids", ids).update();
    }
}
