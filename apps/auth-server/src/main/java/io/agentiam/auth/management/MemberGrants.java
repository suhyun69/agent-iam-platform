package io.agentiam.auth.management;

import com.fasterxml.jackson.annotation.JsonInclude;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;

/** 회원 한 명의 연결과 위임을 읽는다. 모든 조회에 소유자 조건이 있다. */
@Component
class MemberGrants {

    /** @param clientName 등록된 client의 이름. agent의 신원이 아니다 */
    record Connection(UUID connectionId, String clientId, String clientName, String status, Instant createdAt) {
    }

    /** @param endedAt 끝나지 않았거나 만료를 아직 표시하지 않았으면 null */
    @JsonInclude(JsonInclude.Include.NON_NULL)
    record Delegation(UUID delegationId, UUID connectionId, String clientName, String status, List<String> scopes,
            Instant createdAt, Instant expiresAt, Instant endedAt, String endReason) {
    }

    private final JdbcClient jdbc;

    MemberGrants(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    /** 위임의 기한이 지난 연결은 만료 표시 전이라도 뺀다. 위임 목록이 그 위임을 EXPIRED로 답하기 때문이다. */
    List<Connection> activeConnections(UUID member) {
        return jdbc.sql("""
                SELECT c.connection_id, r.client_id, r.client_name, c.status, c.created_at
                FROM connections c
                JOIN delegations d USING (connection_id)
                JOIN oauth2_registered_client r ON r.id = c.registered_client_id
                WHERE c.member_id = ? AND c.status = 'ACTIVE' AND d.expires_at > now()
                ORDER BY c.created_at DESC, c.connection_id
                """).param(member)
                .query((row, n) -> new Connection(row.getObject("connection_id", UUID.class),
                        row.getString("client_id"), row.getString("client_name"), row.getString("status"),
                        instant(row, "created_at")))
                .list();
    }

    List<Delegation> delegations(UUID member) {
        return jdbc.sql("""
                SELECT d.delegation_id, d.connection_id, r.client_name, d.created_at, d.expires_at, d.ended_at, d.end_reason,
                    CASE WHEN d.status = 'ACTIVE' AND d.expires_at <= now() THEN 'EXPIRED' ELSE d.status END AS status,
                    ARRAY(SELECT s.scope FROM delegation_scopes s
                          WHERE s.delegation_id = d.delegation_id ORDER BY s.scope) AS scopes
                FROM delegations d
                JOIN connections c USING (connection_id)
                JOIN oauth2_registered_client r ON r.id = c.registered_client_id
                WHERE c.member_id = ?
                ORDER BY d.created_at DESC, d.delegation_id
                LIMIT 100
                """).param(member)
                .query((row, n) -> new Delegation(row.getObject("delegation_id", UUID.class),
                        row.getObject("connection_id", UUID.class), row.getString("client_name"),
                        row.getString("status"), List.of((String[]) row.getArray("scopes").getArray()),
                        instant(row, "created_at"), instant(row, "expires_at"), instant(row, "ended_at"),
                        row.getString("end_reason")))
                .list();
    }

    /** @return 이 회원의 위임이 아니거나 없으면 비어 있다. 이미 끝난 위임도 준다 */
    Optional<UUID> ownDelegation(UUID member, UUID delegation) {
        return jdbc.sql("""
                SELECT d.delegation_id FROM delegations d JOIN connections c USING (connection_id)
                WHERE c.member_id = ? AND d.delegation_id = ?
                """).params(member, delegation).query(UUID.class).optional();
    }

    /** 연결 하나에는 위임이 하나뿐이다(Q4). */
    Optional<UUID> delegationOfOwnConnection(UUID member, UUID connection) {
        return jdbc.sql("""
                SELECT d.delegation_id FROM delegations d JOIN connections c USING (connection_id)
                WHERE c.member_id = ? AND c.connection_id = ?
                """).params(member, connection).query(UUID.class).optional();
    }

    private static Instant instant(ResultSet row, String column) throws SQLException {
        var value = row.getObject(column, OffsetDateTime.class);
        return value == null ? null : value.toInstant();
    }
}
