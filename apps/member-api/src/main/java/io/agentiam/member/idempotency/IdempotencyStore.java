package io.agentiam.member.idempotency;

import io.agentiam.api.ErrorCode;
import io.agentiam.member.config.ApiException;
import io.agentiam.tla.TlaAction;
import io.agentiam.tla.TlaVariable;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Optional;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import tools.jackson.databind.json.JsonMapper;

/** 커밋된 변경의 결과(R14, Q12). 변경과 결과가 한 트랜잭션에 있어야 하므로 부른 쪽의 트랜잭션 안에서만 쓴다. */
@Component
@TlaVariable("R14.saved")
public class IdempotencyStore {

    private static final Logger log = LoggerFactory.getLogger(IdempotencyStore.class);

    private record Saved(byte[] requestHash, String result) {
    }

    private final JdbcClient jdbc;
    private final JsonMapper json;

    IdempotencyStore(JdbcClient jdbc, JsonMapper json) {
        this.jdbc = jdbc;
        this.json = json;
    }

    /**
     * 처음 온 키면 차지하고 빈 값을 준다. 부른 쪽은 변경한 뒤 같은 트랜잭션에서 {@link #save}를 불러야 한다.
     * 이미 커밋된 키면 처음 결과를 준다. 같은 키를 차지한 트랜잭션이 있으면 끝날 때까지 기다리고, 그쪽이 롤백하면
     * 이쪽이 처음이 된다.
     *
     * @param request 같은 키로 다시 왔을 때 내용이 같은지 비교할 값
     */
    @Transactional(propagation = Propagation.MANDATORY)
    public <T> Optional<T> claim(IdempotencyKey key, String request, Class<T> type) {
        var hash = sha256(request);
        var claimed = jdbc.sql("""
                INSERT INTO idempotency_requests
                    (member_id, principal_key, operation, idempotency_key, request_hash, result)
                VALUES (?, ?, ?, ?, ?, 'null')
                ON CONFLICT DO NOTHING
                """)
                .params(key.memberId(), key.principalKey(), key.operation().name(), key.value(), hash)
                .update() == 1;
        return claimed ? Optional.empty() : Optional.of(replay(key, hash, type));
    }

    @Transactional(propagation = Propagation.MANDATORY)
    public void save(IdempotencyKey key, Object result) {
        jdbc.sql("""
                UPDATE idempotency_requests SET result = ?::jsonb
                WHERE member_id = ? AND principal_key = ? AND operation = ? AND idempotency_key = ?
                """)
                .params(json.writeValueAsString(result),
                        key.memberId(), key.principalKey(), key.operation().name(), key.value())
                .update();
    }

    @TlaAction("R14.Replay")
    private <T> T replay(IdempotencyKey key, byte[] hash, Class<T> type) {
        var saved = jdbc.sql("""
                SELECT request_hash, result FROM idempotency_requests
                WHERE member_id = ? AND principal_key = ? AND operation = ? AND idempotency_key = ?
                """)
                .params(key.memberId(), key.principalKey(), key.operation().name(), key.value())
                .query((row, i) -> new Saved(row.getBytes("request_hash"), row.getString("result")))
                .single();
        var same = MessageDigest.isEqual(saved.requestHash(), hash);
        // 재호출은 감사가 아니라 운영 로그에만 남긴다(Q8).
        log.info("멱등 재호출: operation={} principal={} same={}", key.operation(), key.principalKey(), same);
        if (!same) {
            throw new ApiException(ErrorCode.IDEMPOTENCY_KEY_REUSED, "같은 키에 다른 내용이 왔다");
        }
        return json.readValue(saved.result(), type);
    }

    private static byte[] sha256(String value) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
