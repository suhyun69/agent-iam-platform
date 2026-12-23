package io.agentiam.e2e;

import static io.agentiam.e2e.TestMember.READ;
import static io.agentiam.e2e.TestMember.UPDATE;
import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** 요청이 오가는 도중에 컨테이너를 SIGKILL로 죽인다. */
class CrashTest {

    private static final int WORKERS = 4;

    @AfterEach
    void restore() {
        Stack.restore();
    }

    /** 응답을 못 받은 변경을 같은 키로 다시 보내면, 죽기 전에 커밋했든 아니든 정확히 한 번 일어난다(R14, R15). */
    @ParameterizedTest
    @ValueSource(strings = {"member-api", "mcp-server", "postgres"})
    void everyUpdateHappensOnce(String victim) throws Exception {
        var member = new TestMember();
        var connection = member.connect(READ, UPDATE);
        assertThat(connection.call("get_my_profile").succeeded()).isTrue();
        var results = new ConcurrentHashMap<String, Connection.Result>();
        var stop = new AtomicBoolean();
        var workers = new ArrayList<Thread>();
        for (var i = 0; i < WORKERS; i++) {
            workers.add(Thread.startVirtualThread(() -> {
                // 회원마다 1분에 300번까지다. 다시 보낼 몫을 남긴다.
                for (var n = 0; n < 25 && !stop.get(); n++) {
                    var key = UUID.randomUUID().toString();
                    results.put(key, connection.update("이름 " + key.substring(0, 8), key));
                }
            }));
        }
        await().atMost(Duration.ofSeconds(10)).pollInterval(Duration.ofMillis(5)).until(() -> results.size() >= 5);

        Stack.kill(victim);
        stop.set(true);
        for (var worker : workers) {
            worker.join();
        }
        Stack.restore();

        assertThat(results.values()).as("죽는 순간 진행 중이던 요청이 있어야 한다").anyMatch(each -> !each.succeeded());
        for (var each : results.entrySet()) {
            var retried = retry(connection, each.getKey());
            if (each.getValue().succeeded()) {
                assertThat(retried.content()).isEqualTo(each.getValue().content());
            }
        }
        assertThat(member.updates()).isEqualTo(results.size());
        assertThat(connection.call("get_my_profile").content().get("version").asInt()).isEqualTo(1 + results.size());
    }

    /**
     * 변경 여부를 모른다는 답을 받은 client는 같은 키로 다시 부른다. healthy가 된 뒤에도 앱이 죽은 DB의 이름을 못 찾던
     * 결과를 10초 기억하므로 잠시 더 실패할 수 있다.
     */
    private static Connection.Result retry(Connection connection, String key) {
        return await().atMost(Duration.ofSeconds(30)).pollDelay(Duration.ZERO).pollInterval(Duration.ofSeconds(1))
                .until(() -> connection.update("이름 " + key.substring(0, 8), key), result -> {
                    if (!result.succeeded()) {
                        assertThat(result.error()).containsPattern("INTERNAL_ERROR|POLICY_UNAVAILABLE|HTTP 5\\d\\d");
                    }
                    return result.succeeded();
                });
    }

    /** 철회를 커밋한 뒤 Auth와 DB가 죽었다 살아나도 철회된 채다. 다른 연결은 refresh로 이어 간다. */
    @Test
    void revocationSurvives() {
        var member = new TestMember();
        var revoked = member.connect(READ);
        var kept = member.connect(READ);
        member.revoke(revoked.call("whoami").text("delegation_id"));

        Stack.kill("auth-server");
        assertThat(kept.call("get_my_profile").succeeded()).isFalse();
        Stack.kill("postgres");
        Stack.restore();

        assertThat(TestMember.refresh(revoked.refresh()).json().get("error").asString()).isEqualTo("invalid_grant");
        // 로컬의 서명 키는 켤 때마다 새로 만들므로 옛 access token은 쓸 수 없다.
        var renewed = member.connection(TestMember.refresh(kept.refresh()));
        await().atMost(Duration.ofSeconds(60)).pollInterval(Duration.ofSeconds(1))
                .until(() -> renewed.call("get_my_profile").succeeded());
        assertThat(member.browser.get("/api/v1/me/delegations").status()).as("로그인은 메모리에만 있다").isEqualTo(401);
    }

    /** 내부 경로는 밖에서 닿지 않고, 로그에 토큰과 비밀번호가 남지 않는다. 오류 로그도 보도록 장애 뒤에 확인한다. */
    @Test
    void nothingLeaks() {
        var member = new TestMember();
        var connection = member.connect(READ, UPDATE);
        member.webToken();
        Stack.kill("member-api");
        assertThat(connection.update("실패", UUID.randomUUID().toString()).succeeded()).isFalse();
        Stack.restore();
        member.connection(TestMember.refresh(connection.refresh()));

        for (var path : new String[] {"/internal/v1/me", "/internal/v1/delegations/check"}) {
            assertThat(new Browser().json("POST", path, Map.of()).status()).isEqualTo(404);
        }
        var logs = Stack.compose("logs", "--no-color").output();
        assertThat(logs).contains("auth-server");
        for (var secret : member.secrets) {
            assertThat(logs.contains(secret)).as("로그에 비밀이 있다").isFalse();
        }
        assertThat(logs).doesNotContainPattern("eyJ[A-Za-z0-9_-]{20,}\\.");
    }
}
