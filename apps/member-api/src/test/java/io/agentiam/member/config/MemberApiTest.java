package io.agentiam.member.config;

import static org.assertj.core.api.Assertions.assertThat;

import io.agentiam.api.ApiHeaders;
import io.agentiam.test.TestDatabase;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import javax.sql.DataSource;
import org.junit.jupiter.api.BeforeEach;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** 실제 HTTP로 Member API를 부르고 DB에 남은 것을 확인한다. 테스트마다 새 회원과 연결을 쓴다. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@ActiveProfiles("local")
@Import(TestDatabase.Member.class)
public abstract class MemberApiTest {

    public static final String READ = "member:read";
    public static final String UPDATE = "member:profile:update";
    public static final String BOTH = READ + " " + UPDATE;

    public record Reply(int status, HttpResponse<String> http, JsonNode json) {

        public String text(String field) {
            return json.path(field).asString(null);
        }
    }

    private static final HttpClient HTTP = HttpClient.newHttpClient();
    private static final JsonMapper JSON = new JsonMapper();

    @LocalServerPort
    int port;

    @Autowired
    protected JdbcTemplate jdbc;

    @Autowired
    protected DataSource dataSource;

    protected final UUID member = UUID.randomUUID();
    protected final UUID connection = UUID.randomUUID();
    protected final UUID delegation = UUID.randomUUID();

    @DynamicPropertySource
    static void auth(DynamicPropertyRegistry registry) {
        registry.add("AUTH_URL", FakeAuth::url);
    }

    @BeforeEach
    void allowEverything() {
        FakeAuth.decide(request -> FakeAuth.allow());
    }

    protected Jwt web(UUID member, String scope) {
        return FakeAuth.TOKENS.web(member, scope, claims -> { });
    }

    protected Jwt internal(UUID member, String scope) {
        return FakeAuth.TOKENS.internal(member, connection, delegation, scope, claims -> { });
    }

    protected Reply read(Jwt token) {
        return send("GET", path(token, "/me"), token, null, Map.of());
    }

    protected Reply rename(Jwt token, String key, String name) {
        return send("PATCH", path(token, "/me/profile"), token, body(name), Map.of(ApiHeaders.IDEMPOTENCY_KEY, key));
    }

    protected static String body(String name) {
        return JSON.writeValueAsString(Map.of("displayName", name));
    }

    /** 토큰의 종류에 맞는 경로. */
    private static String path(Jwt token, String path) {
        return (token.hasClaim("connection_id") ? "/internal/v1" : "/api/v1") + path;
    }

    protected Reply send(String method, String path, Jwt token, String body, Map<String, String> headers) {
        var request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + path))
                .method(method, body == null
                        ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(body))
                .header("Content-Type", "application/json");
        if (token != null) {
            request.header("Authorization", "Bearer " + token.getTokenValue());
        }
        headers.forEach(request::header);
        try {
            var response = HTTP.send(request.build(), HttpResponse.BodyHandlers.ofString());
            var text = response.body();
            return new Reply(response.statusCode(), response, JSON.readTree(text.isEmpty() ? "null" : text));
        } catch (IOException e) {
            throw new IllegalStateException(e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(e);
        }
    }

    protected static void assertError(Reply reply, int status, String code) {
        assertThat(reply.status()).as("%s", reply.json()).isEqualTo(status);
        assertThat(reply.http().headers().firstValue("Content-Type")).hasValue("application/problem+json");
        assertThat(reply.text("code")).isEqualTo(code);
        assertThat(reply.text("title")).isEqualTo(code);
        assertThat(reply.json().path("status").asInt()).isEqualTo(status);
        assertThat(reply.json().propertyNames()).isSubsetOf("title", "status", "code", "detail", "traceId");
    }

    protected List<Map<String, Object>> audits(UUID member, String action, String outcome) {
        return jdbc.queryForList("SELECT * FROM member_audit_events WHERE member_id = ? AND action = ? AND outcome = ? "
                + "ORDER BY occurred_at", member, action, outcome);
    }

    protected int successes(UUID member) {
        return audits(member, "PROFILE_READ", "SUCCESS").size() + audits(member, "PROFILE_UPDATE", "SUCCESS").size();
    }

    /** 저장된 표시명. 프로필이 없으면 null이다. */
    protected String savedName(UUID member) {
        return jdbc.queryForList("SELECT display_name FROM member_profiles WHERE member_id = ?", String.class, member)
                .stream().findFirst().orElse(null);
    }

    /** 처음 값에서 바뀐 횟수. */
    protected long changes(UUID member) {
        return jdbc.queryForList("SELECT version - 1 FROM member_profiles WHERE member_id = ?", Long.class, member)
                .stream().findFirst().orElse(0L);
    }

    protected int savedResults(UUID member) {
        return jdbc.queryForObject(
                "SELECT count(*) FROM idempotency_requests WHERE member_id = ?", Integer.class, member);
    }
}
