package io.agentiam.member.profile;

import io.agentiam.api.ProfileResponse;
import io.agentiam.tla.TlaAction;
import io.agentiam.tla.TlaVariable;
import java.time.OffsetDateTime;
import java.util.UUID;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

@Repository
@TlaVariable({"R17.rows", "R17.name", "R15.changes"})
class ProfileStore {

    private static final RowMapper<ProfileResponse> PROFILE = (row, i) -> new ProfileResponse(
            row.getObject("member_id", UUID.class), row.getString("display_name"), row.getLong("version"),
            row.getObject("updated_at", OffsetDateTime.class).toInstant());

    private final JdbcClient jdbc;

    ProfileStore(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    /** 없을 때만 만든다. 있는 프로필은 건드리지 않는다. 첫 이름에 이메일을 쓰지 않는다(Q16). */
    @TlaAction("R17.Ensure")
    void ensure(UUID member) {
        jdbc.sql("INSERT INTO member_profiles (member_id, display_name) VALUES (?, ?) ON CONFLICT DO NOTHING")
                .params(member, "회원-" + member.toString().substring(0, 8))
                .update();
    }

    @TlaAction({"R17.Read", "R21.Read"})
    ProfileResponse read(UUID member) {
        return jdbc.sql("SELECT * FROM member_profiles WHERE member_id = ?").param(member).query(PROFILE).single();
    }

    /** 잠금을 기다린 뒤의 시각을 쓴다. now()는 트랜잭션을 시작한 시각이라 앞선 변경보다 이를 수 있다. */
    @TlaAction("R17.Update")
    ProfileResponse rename(UUID member, String displayName) {
        return jdbc.sql("""
                UPDATE member_profiles
                SET display_name = ?, version = version + 1, updated_at = clock_timestamp()
                WHERE member_id = ? RETURNING *
                """)
                .params(displayName, member).query(PROFILE).single();
    }
}
