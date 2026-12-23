package io.agentiam.auth.delegation;

import io.agentiam.tla.TlaVariable;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.Optional;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;

/** 위임 하나에 딸린 행을 정해진 순서로 잠근다. 부르는 쪽이 트랜잭션을 연다. */
@Component
class DelegationRows {

    /** 잠근 뒤에 읽은 값이라 트랜잭션이 끝날 때까지 바뀌지 않는다. */
    record Row(
            UUID memberId,
            String clientId,
            UUID connectionId,
            UUID delegationId,
            @TlaVariable("R13.account") String accountStatus,
            @TlaVariable("R12.conn") String connectionStatus,
            @TlaVariable({"R08.status", "R09.status", "R10.status", "R12.dlg", "R13.dlg", "R16.status"}) String status,
            @TlaVariable("R10.expiresAt") Instant expiresAt) {
    }

    private record Ids(UUID memberId, UUID connectionId, String clientId) {
    }

    private record DelegationState(String status, OffsetDateTime expiresAt) {
    }

    private final JdbcClient jdbc;

    DelegationRows(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    /** 계정 → 연결 → 위임 순서로 잠근다. 한 문장으로 JOIN해 잠그면 순서가 보장되지 않는다. */
    Optional<Row> lock(UUID delegationId) {
        // ID들은 만들어진 뒤 바뀌지 않으므로 잠그기 전에 읽어도 된다.
        return jdbc.sql("""
                SELECT c.member_id, c.connection_id, r.client_id
                FROM delegations d
                JOIN connections c USING (connection_id)
                JOIN oauth2_registered_client r ON r.id = c.registered_client_id
                WHERE d.delegation_id = ?
                """).param(delegationId).query(Ids.class).optional()
                .map(ids -> {
                    var account = lockAccount(ids.memberId()).orElseThrow();
                    var connection = jdbc.sql(
                            "SELECT status FROM connections WHERE connection_id = ? FOR NO KEY UPDATE")
                            .param(ids.connectionId()).query(String.class).single();
                    var delegation = jdbc.sql(
                            "SELECT status, expires_at FROM delegations WHERE delegation_id = ? FOR NO KEY UPDATE")
                            .param(delegationId).query(DelegationState.class).single();
                    return new Row(ids.memberId(), ids.clientId(), ids.connectionId(), delegationId, account,
                            connection, delegation.status(), delegation.expiresAt().toInstant());
                });
    }

    /** @return 계정의 상태. 계정이 없으면 비어 있다 */
    Optional<String> lockAccount(UUID memberId) {
        return jdbc.sql("SELECT status FROM accounts WHERE member_id = ? FOR NO KEY UPDATE")
                .param(memberId).query(String.class).optional();
    }
}
