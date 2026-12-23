package io.agentiam.auth.audit;

import io.agentiam.auth.contract.AuthAudit;
import io.agentiam.observability.TraceIds;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;

@Component
class JdbcAuthAudit implements AuthAudit {

    private final JdbcClient jdbc;
    private final TraceIds traceIds;

    JdbcAuthAudit(JdbcClient jdbc, TraceIds traceIds) {
        this.jdbc = jdbc;
        this.traceIds = traceIds;
    }

    @Override
    public void record(Event event) {
        jdbc.sql("""
                INSERT INTO auth_audit_events
                    (event_id, type, member_id, client_id, connection_id, delegation_id, reason_code, trace_id)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """)
                .params(UUID.randomUUID(), event.type().name(), event.memberId(), event.clientId(),
                        event.connectionId(), event.delegationId(), event.reasonCode(), traceIds.current().orElse(null))
                .update();
    }
}
