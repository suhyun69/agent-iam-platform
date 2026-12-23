package io.agentiam.auth.oauth;

import static io.agentiam.auth.oauth.OAuthDriver.exchange;
import static io.agentiam.auth.oauth.OAuthDriver.webExchange;
import static io.agentiam.auth.oauth.OAuthDriver.webRequest;
import static org.assertj.core.api.Assertions.assertThat;

import io.agentiam.auth.contract.DelegationLifecycle;
import io.agentiam.security.Audiences;
import io.agentiam.security.TokenClaims;
import io.agentiam.security.TokenKind;
import io.agentiam.tla.TlaInvariant;
import java.time.Duration;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.beans.factory.annotation.Autowired;

@OAuthTest
class WebAndServiceTokenTest {

    @Autowired
    OAuthDriver oauth;

    @Autowired
    DelegationLifecycle lifecycle;

    static Map<String, String> service(String scope) {
        var form = new HashMap<>(Map.of("grant_type", "client_credentials"));
        if (!scope.isEmpty()) {
            form.put("scope", scope);
        }
        return form;
    }

    @Test
    void 웹_토큰은_회원_본인의_토큰이고_연결도_refresh_token도_없다() throws Exception {
        var member = oauth.grants.member();
        var reply = oauth.token(webExchange(oauth.code(member, webRequest())));

        var jwt = oauth.verify(reply.access(), TokenKind.WEB, Audiences.MEMBER_API);
        assertThat(jwt.getSubject()).isEqualTo(member.toString());
        assertThat(jwt.getClaimAsString(TokenClaims.CLIENT_ID)).isEqualTo("web");
        assertThat(reply.body().has("refresh_token")).isFalse();
        assertThat(oauth.rows(member)).containsExactly(1, 0, 0, 0);
    }

    @Test
    void 정지된_계정에는_웹_토큰을_주지_않는다() throws Exception {
        var member = oauth.grants.member();
        var code = oauth.code(member, webRequest());
        lifecycle.disableAccount(member);

        oauth.token(webExchange(code)).assertRejected("invalid_grant");
    }

    /** 웹 code에는 끝낼 위임이 없다. 정지가 풀린 뒤에도 정지 전의 code는 쓸 수 없다. */
    @Test
    @TlaInvariant("R13.OldLoginNeverUsed")
    void 정지_전에_받은_웹_code는_정지가_풀려도_쓸_수_없다() throws Exception {
        var member = oauth.grants.member();
        var code = oauth.code(member, webRequest());
        lifecycle.disableAccount(member);
        lifecycle.enableAccount(member);

        oauth.token(webExchange(code)).assertRejected("invalid_grant");
    }

    @Test
    void 웹_code를_위임이_필요한_client로_바꿀_수_없다() throws Exception {
        var code = oauth.code(oauth.grants.member(), webRequest());

        oauth.token(exchange(code)).assertRejected("invalid_grant");
    }

    @ParameterizedTest
    @CsvSource({"svc-mcp, local-only-svc-mcp, delegation:read", "svc-member, local-only-svc-member, policy:check"})
    void 서비스는_자기_이름의_토큰을_받는다(String client, String secret, String scope) throws Exception {
        var reply = oauth.token(service(scope), client, secret);

        var jwt = oauth.verify(reply.access(), TokenKind.SERVICE, Audiences.AUTH_SERVER);
        assertThat(jwt.getSubject()).isEqualTo(client);
        assertThat(jwt.getClaimAsString(TokenClaims.CLIENT_ID)).isEqualTo(client);
        assertThat(TokenClaims.scopes(jwt)).isEqualTo(Set.of(scope));
        assertThat(Duration.between(jwt.getIssuedAt(), jwt.getExpiresAt())).isEqualTo(Duration.ofMinutes(5));
    }

    @ParameterizedTest
    @CsvSource({
            "svc-mcp, local-only-svc-mcp, member:read, invalid_scope", // 토큰 교환에만 쓴다
            "svc-mcp, local-only-svc-mcp, delegation:read member:read, invalid_scope",
            "svc-mcp, local-only-svc-mcp, policy:check, invalid_scope",
            "svc-mcp, local-only-svc-mcp, '', invalid_scope",
            "svc-member, local-only-svc-member, delegation:read, invalid_scope",
            "svc-member, wrong, policy:check, invalid_client",
            "claude-code, any, member:read, invalid_client"})
    void 허락되지_않은_서비스_요청은_거절한다(String client, String secret, String scope, String error) throws Exception {
        oauth.token(service(scope), client, secret).assertRejected(error);
    }

    @Test
    void 비밀이_없는_client는_서비스_토큰을_받지_못한다() throws Exception {
        for (var client : new String[] {"claude-code", "web"}) {
            var form = service("policy:check");
            form.put("client_id", client);
            oauth.token(form).assertRejected("unauthorized_client");
        }
        var form = service("policy:check");
        form.put("client_id", "svc-member");
        oauth.token(form).assertRejected("invalid_client");
    }

    /** 요청한 것보다 넓은 scope를 막지 않는 라이브러리의 기본 구현이 아니라 우리 확장이 처리한다. */
    @Test
    void 토큰_교환은_우리_확장이_맡는다() throws Exception {
        var subject = oauth.connect(oauth.grants.member());

        oauth.token(Map.of("grant_type", "urn:ietf:params:oauth:grant-type:token-exchange",
                "subject_token", subject.access(),
                "subject_token_type", "urn:ietf:params:oauth:token-type:access_token",
                "resource", Audiences.MEMBER_API, "scope", "policy:check"), "svc-mcp", "local-only-svc-mcp")
                .assertRejected("invalid_scope");
    }
}
