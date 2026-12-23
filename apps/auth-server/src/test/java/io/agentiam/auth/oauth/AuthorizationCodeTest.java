package io.agentiam.auth.oauth;

import static io.agentiam.auth.oauth.OAuthDriver.exchange;
import static io.agentiam.auth.oauth.OAuthDriver.login;
import static io.agentiam.auth.oauth.OAuthDriver.parameter;
import static io.agentiam.auth.oauth.OAuthDriver.request;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.agentiam.auth.contract.DelegationLifecycle;
import io.agentiam.auth.contract.EndReason;
import io.agentiam.auth.oauth.OAuthDriver.Reply;
import io.agentiam.security.Scopes;
import io.agentiam.security.TokenClaims;
import io.agentiam.security.TokenKind;
import io.agentiam.test.DbFaults;
import io.agentiam.test.Race;
import io.agentiam.tla.TlaInvariant;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Stream;
import javax.sql.DataSource;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.mock.web.MockHttpSession;

@OAuthTest
class AuthorizationCodeTest {

    @Autowired
    OAuthDriver oauth;

    @Autowired
    DelegationLifecycle lifecycle;

    @Autowired
    DataSource dataSource;

    @Test
    void 동의하고_code를_바꾸면_위임이_적힌_MCP_토큰을_받는다() throws Exception {
        var member = oauth.grants.member();
        var reply = oauth.connect(member);

        var jwt = oauth.verify(reply.access(), TokenKind.MCP, OAuthDriver.MCP);
        var actor = TokenKind.MCP.actor(jwt);
        assertThat(actor.memberId()).isEqualTo(member);
        assertThat(actor.clientId()).isEqualTo("claude-code");
        assertThat(TokenClaims.scopes(jwt)).isEqualTo(Scopes.ALL);
        assertThat(jwt.getClaims()).doesNotContainKeys(TokenClaims.ACT, TokenClaims.AGENT_ID);
        assertThat(Duration.between(jwt.getIssuedAt(), jwt.getExpiresAt())).isEqualTo(Duration.ofMinutes(5));
        assertThat(reply.body().get("token_type").asString()).isEqualTo("Bearer");
        assertThat(oauth.rows(member)).containsExactly(1, 1, 1, 1);
        oauth.grants.assertActive(oauth.delegationOf(reply));
    }

    @Test
    @TlaInvariant("R03.IssuedHasOneGrant")
    void 동의마다_새_연결과_위임이_하나씩_생기고_code_만료가_저장된다() throws Exception {
        var member = oauth.grants.member();
        var first = oauth.delegationOf(oauth.connect(member));
        var second = oauth.delegationOf(oauth.connect(member));

        assertThat(first.connectionId()).isNotEqualTo(second.connectionId());
        assertThat(first.delegationId()).isNotEqualTo(second.delegationId());
        assertThat(oauth.rows(member)).containsExactly(2, 2, 2, 2);
        assertThat(oauth.jdbc.queryForObject("""
                SELECT count(*) FROM oauth2_authorization a JOIN grant_bindings b ON b.oauth_authorization_id = a.id
                WHERE principal_name = ? AND authorization_code_expires_at > now()
                """, Integer.class, member.toString())).isEqualTo(2);
    }

    @ParameterizedTest
    @ValueSource(strings = {"connections", "delegations", "delegation_scopes", "grant_bindings", "auth_audit_events"})
    @TlaInvariant("R03.IssuedHasOneGrant")
    void 동의를_저장하다_DB_연결이_끊기면_아무것도_남지_않는다(String table) throws Exception {
        var member = oauth.grants.member();
        var session = login(member);
        var state = oauth.ask(session, request());

        try (var ignored = DbFaults.crashOnInsert(dataSource, table)) {
            assertThatThrownBy(() -> oauth.answer(session, "claude-code", state, Scopes.MEMBER_READ));
        }

        assertThat(oauth.rows(member)).containsExactly(0, 0, 0, 0);
        assertThat(oauth.grants.audits(member)).isEmpty();
        // 다시 누르면 된다.
        var code = parameter(oauth.answer(session, "claude-code", state, Scopes.MEMBER_READ), "code");
        assertThat(oauth.token(exchange(code)).issued()).isTrue();
        assertThat(oauth.rows(member)).containsExactly(1, 1, 1, 1);
    }

    @Test
    @TlaInvariant("R04.CodeIssuesAtMostOnce")
    void 토큰을_저장하다_DB_연결이_끊기면_code는_아직_쓰지_않은_것이다() throws Exception {
        var member = oauth.grants.member();
        var code = oauth.code(member);

        try (var ignored = oauth.crashOnTokenSave(member)) {
            assertThatThrownBy(() -> oauth.token(exchange(code)));
        }

        assertThat(oauth.rows(member)).containsExactly(1, 1, 1, 1);
        assertThat(oauth.token(exchange(code)).issued()).isTrue();
        oauth.token(exchange(code)).assertRejected("invalid_grant");
    }

    @Test
    @TlaInvariant("R04.CodeIssuesAtMostOnce")
    void 같은_code를_동시에_20번_바꿔도_토큰은_한_번만_나온다() throws Exception {
        var member = oauth.grants.member();
        var code = oauth.code(member);

        var replies = Race.run(20, () -> oauth.token(exchange(code)));

        assertThat(replies).allMatch(Race.Outcome::succeeded);
        var issued = replies.stream().map(Race.Outcome::value).filter(Reply::issued).toList();
        assertThat(issued).hasSize(1);
        replies.stream().map(Race.Outcome::value).filter(reply -> !reply.issued())
                .forEach(reply -> reply.assertRejected("invalid_grant"));
        // 나머지는 재사용이므로 위임도 끝난다.
        oauth.grants.assertEnded(oauth.delegationOf(issued.getFirst()), "REVOKED", "CODE_REUSED");
    }

    @Test
    void 이미_쓴_code는_verifier가_틀려도_위임을_끝낸다() throws Exception {
        var member = oauth.grants.member();
        var code = oauth.code(member);
        var delegation = oauth.delegationOf(oauth.token(exchange(code)));

        var form = exchange(code);
        form.put("code_verifier", "x".repeat(43));
        oauth.token(form).assertRejected("invalid_grant");

        oauth.grants.assertEnded(delegation, "REVOKED", "CODE_REUSED");
    }

    @Test
    void 다른_client가_낸_code는_거절하고_원래_연결은_그대로_둔다() throws Exception {
        var member = oauth.grants.member();
        var code = oauth.code(member);
        var stolen = exchange(code);
        stolen.put("client_id", "web");
        stolen.remove("resource");

        oauth.token(stolen).assertRejected("invalid_grant");
        var delegation = oauth.delegationOf(oauth.token(exchange(code)));
        oauth.token(stolen).assertRejected("invalid_grant");

        oauth.grants.assertActive(delegation);
    }

    static Stream<Arguments> wrongTokenRequests() {
        return Stream.of(
                Arguments.of("code_verifier", "x".repeat(43), "invalid_grant"),
                Arguments.of("code_verifier", null, "invalid_grant"),
                Arguments.of("redirect_uri", "http://localhost:8765/other", "invalid_grant"),
                Arguments.of("redirect_uri", null, "invalid_grant"),
                Arguments.of("resource", "http://localhost:8080/other", "invalid_target"),
                Arguments.of("client_id", "unknown", "invalid_client"),
                Arguments.of("client_id", "svc-mcp", "invalid_client"),
                Arguments.of("code", "unknown", "invalid_grant"),
                Arguments.of("grant_type", "password", "unsupported_grant_type"));
    }

    @ParameterizedTest
    @MethodSource("wrongTokenRequests")
    void 토큰_요청의_값이_하나라도_틀리면_발급하지_않는다(String name, String value, String error) throws Exception {
        var member = oauth.grants.member();
        var code = oauth.code(member);
        var form = exchange(code);
        if (value == null) {
            form.remove(name);
        } else {
            form.put(name, value);
        }

        oauth.token(form).assertRejected(error);

        // 거절은 code를 쓰지 않는다.
        assertThat(oauth.token(exchange(code)).issued()).isTrue();
    }

    static Stream<Arguments> wrongAuthorizeRequests() {
        return Stream.of(
                // 돌아갈 주소를 믿을 수 없으면 client로 보내지 않는다.
                Arguments.of(Map.of("redirect_uri", "http://localhost:9999/callback"), null),
                Arguments.of(Map.of("redirect_uri", "http://127.0.0.1:8765/callback"), null),
                Arguments.of(Map.of("redirect_uri", OAuthDriver.CALLBACK + "/"), null),
                Arguments.of(Map.of("redirect_uri", ""), null),
                Arguments.of(Map.of("client_id", "unknown"), null),
                Arguments.of(Map.of("client_id", "svc-mcp"), null),
                Arguments.of(Map.of("request_uri", "urn:ietf:params:oauth:request_uri:x"), null),
                Arguments.of(Map.of("resource", ""), "invalid_target"),
                Arguments.of(Map.of("resource", "http://localhost:8080/other"), "invalid_target"),
                Arguments.of(Map.of("resource", "urn:service:member-api"), "invalid_target"),
                Arguments.of(Map.of("scope", ""), "invalid_scope"),
                Arguments.of(Map.of("scope", "member:read policy:check"), "invalid_scope"),
                Arguments.of(Map.of("scope", "openid"), "invalid_scope"),
                Arguments.of(Map.of("code_challenge", ""), "invalid_request"),
                Arguments.of(Map.of("code_challenge_method", "plain"), "invalid_request"),
                Arguments.of(Map.of("code_challenge_method", ""), "invalid_request"));
    }

    /** 빈 값은 빼라는 뜻이다. */
    @ParameterizedTest
    @MethodSource("wrongAuthorizeRequests")
    void 인가_요청의_값이_하나라도_틀리면_동의를_묻지_않는다(Map<String, String> change, String error) throws Exception {
        var member = oauth.grants.member();
        var request = request();
        change.forEach((name, value) -> {
            if (value.isEmpty()) {
                request.remove(name);
            } else {
                request.put(name, value);
            }
        });

        // 로그인하지 않아도 같은 답이다.
        for (var session : List.of(login(member), new MockHttpSession())) {
            var response = oauth.authorize(session, request);
            if (error == null) {
                assertThat(response.getStatus()).isEqualTo(400);
                assertThat(response.getRedirectedUrl()).isNull();
            } else {
                assertThat(response.getRedirectedUrl()).startsWith(OAuthDriver.CALLBACK + "?");
                assertThat(parameter(response, "error")).isEqualTo(error);
                assertThat(parameter(response, "state")).isEqualTo("client-state");
            }
        }
        assertThat(oauth.jdbc.queryForObject("SELECT count(*) FROM oauth2_authorization WHERE principal_name = ?",
                Integer.class, member.toString())).isZero();
    }

    @Test
    void 동의한_뒤에_철회되거나_정지되면_code로_토큰을_받지_못한다() throws Exception {
        var revoked = oauth.grants.member();
        var revokedCode = oauth.code(revoked);
        oauth.jdbc.queryForList("SELECT delegation_id FROM delegations JOIN connections USING (connection_id) "
                + "WHERE member_id = ?", UUID.class, revoked)
                .forEach(id -> lifecycle.end(id, EndReason.CLIENT_REVOKED));
        var disabled = oauth.grants.member();
        var disabledCode = oauth.code(disabled);
        lifecycle.disableAccount(disabled);

        for (var code : List.of(revokedCode, disabledCode)) {
            oauth.token(exchange(code)).assertRejected("invalid_grant");
        }
    }

    @Test
    @TlaInvariant("R20.AbandonedEventuallyEnds")
    void 만료된_code는_토큰이_되지_않는다() throws Exception {
        var member = oauth.grants.member();
        var code = oauth.code(member);
        oauth.jdbc.update("""
                UPDATE oauth2_authorization SET authorization_code_issued_at = now() - interval '5 minutes',
                    authorization_code_expires_at = now() WHERE principal_name = ?
                """, member.toString());

        oauth.token(exchange(code)).assertRejected("invalid_grant");

        // 1-1의 정리 작업이 찾는 모양 그대로다.
        assertThat(oauth.jdbc.queryForObject("""
                SELECT count(*) FROM oauth2_authorization JOIN grant_bindings ON oauth_authorization_id = id
                WHERE principal_name = ? AND access_token_value IS NULL AND authorization_code_expires_at <= now()
                """, Integer.class, member.toString())).isEqualTo(1);
    }

    @Test
    void 토큰은_위임보다_늦게_만료되지_않는다() throws Exception {
        var member = oauth.grants.member();
        var code = oauth.code(member);
        oauth.jdbc.update("""
                UPDATE delegations SET expires_at = now() + interval '90 seconds'
                WHERE connection_id IN (SELECT connection_id FROM connections WHERE member_id = ?)
                """, member);

        var reply = oauth.token(exchange(code));

        var jwt = oauth.verify(reply.access(), TokenKind.MCP, OAuthDriver.MCP);
        assertThat(jwt.getExpiresAt()).isBefore(Instant.now().plusSeconds(91));
        assertThat(oauth.jdbc.queryForObject("""
                SELECT refresh_token_expires_at = d.expires_at
                FROM oauth2_authorization a JOIN grant_bindings b ON b.oauth_authorization_id = a.id
                JOIN delegations d USING (delegation_id) WHERE principal_name = ?
                """, Boolean.class, member.toString())).isTrue();
    }

    @Test
    void 회원이_고른_scope만_토큰에_담긴다() throws Exception {
        var member = oauth.grants.member();
        var session = login(member);
        var state = oauth.ask(session, request());
        var code = parameter(oauth.answer(session, "claude-code", state, Scopes.MEMBER_READ), "code");

        var jwt = oauth.verify(oauth.token(exchange(code)).access(), TokenKind.MCP, OAuthDriver.MCP);

        assertThat(TokenClaims.scopes(jwt)).isEqualTo(Set.of(Scopes.MEMBER_READ));
    }
}
