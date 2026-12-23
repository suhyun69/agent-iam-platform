package io.agentiam.auth.oauth;

import static io.agentiam.auth.oauth.OAuthDriver.login;
import static io.agentiam.auth.oauth.OAuthDriver.parameter;
import static io.agentiam.auth.oauth.OAuthDriver.request;
import static io.agentiam.auth.oauth.OAuthDriver.webRequest;
import static org.assertj.core.api.Assertions.assertThat;

import io.agentiam.auth.contract.DelegationLifecycle;
import io.agentiam.security.Scopes;
import io.agentiam.test.Race;
import io.agentiam.tla.TlaInvariant;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.mock.web.MockHttpSession;

@OAuthTest
class ConsentPageTest {

    @Autowired
    OAuthDriver oauth;

    @Autowired
    DelegationLifecycle lifecycle;

    @Test
    void 로그인하지_않았으면_로그인_화면으로_보내고_요청을_기억한다() throws Exception {
        var session = new MockHttpSession();

        var response = oauth.authorize(session, request());

        assertThat(response.getRedirectedUrl()).endsWith("/login");
        assertThat(session.getAttribute("SPRING_SECURITY_SAVED_REQUEST").toString())
                .contains("/oauth2/authorize", "code_challenge");
        assertThat(oauth.page(new MockHttpSession(), "any").getRedirectedUrl()).endsWith("/login");
    }

    @Test
    void 등록된_이름과_권한과_돌아갈_주소를_보여_주고_agent의_신원이_아님을_알린다() throws Exception {
        var session = login(oauth.grants.member());
        var response = oauth.page(session, oauth.ask(session, request()));

        assertThat(response.getContentAsString()).contains("Claude Code (claude-code)", Scopes.MEMBER_READ,
                Scopes.MEMBER_PROFILE_UPDATE, "내 프로필 수정", OAuthDriver.CALLBACK, "최대 30일",
                "누구인지는 확인하지 않았습니다");
        assertThat(response.getHeader("Content-Security-Policy")).contains("default-src 'none'", "frame-ancestors 'none'");
        assertThat(response.getHeader("Cache-Control")).contains("no-store");
        assertThat(response.getHeader("Referrer-Policy")).isEqualTo("no-referrer");
    }

    @Test
    void 웹_client의_화면은_연결을_만들지_않는다고_알린다() throws Exception {
        var session = login(oauth.grants.member());

        assertThat(oauth.page(session, oauth.ask(session, webRequest())).getContentAsString())
                .contains("연결 목록에는 나타나지 않습니다").doesNotContain("허용 기간");
    }

    @Test
    void 이전에_동의했어도_매번_다시_묻는다() throws Exception {
        var member = oauth.grants.member();
        oauth.connect(member);

        assertThat(oauth.ask(login(member), request())).isNotBlank();
    }

    @Test
    void 거절하면_감사만_남기고_client에_알린다() throws Exception {
        var member = oauth.grants.member();
        var session = login(member);
        var state = oauth.ask(session, request());

        var response = oauth.answer(session, "claude-code", state);

        assertThat(response.getRedirectedUrl()).startsWith(OAuthDriver.CALLBACK + "?");
        assertThat(parameter(response, "error")).isEqualTo("access_denied");
        assertThat(parameter(response, "state")).isEqualTo("client-state");
        assertThat(oauth.rows(member)).containsExactly(0, 0, 0, 0);
        assertThat(oauth.grants.audits(member)).containsExactly("CONSENT_DENIED");
        assertThat(oauth.page(session, state).getStatus()).isEqualTo(404);
    }

    @Test
    void CSRF_토큰이_없는_동의는_받지_않는다() throws Exception {
        var member = oauth.grants.member();
        var session = login(member);
        var state = oauth.ask(session, request());

        assertThat(oauth.submit(session, "claude-code", state, null, Scopes.MEMBER_READ).getStatus()).isEqualTo(403);
        assertThat(oauth.submit(session, "claude-code", state, "wrong", Scopes.MEMBER_READ).getStatus()).isEqualTo(403);

        assertThat(oauth.rows(member)).containsExactly(0, 0, 0, 0);
    }

    @Test
    void 다른_회원은_남의_동의를_보거나_답할_수_없다() throws Exception {
        var member = oauth.grants.member();
        var state = oauth.ask(login(member), request());
        var other = oauth.grants.member();
        var session = login(other);

        assertThat(oauth.page(session, state).getStatus()).isEqualTo(404);
        // 자기 화면에서 얻은 CSRF 토큰으로 남의 state를 보낸다.
        var html = oauth.page(session, oauth.ask(session, request())).getContentAsString();
        var csrf = html.replaceAll("(?s).*?name=\"_csrf\"[^>]*value=\"([^\"]+)\".*", "$1");
        assertThat(oauth.submit(session, "claude-code", state, csrf, Scopes.MEMBER_READ).getStatus()).isEqualTo(400);

        assertThat(oauth.rows(member)).containsExactly(0, 0, 0, 0);
        assertThat(oauth.rows(other)).containsExactly(0, 0, 0, 0);
    }

    @Test
    void 요청하지_않은_scope는_동의에_끼워_넣을_수_없다() throws Exception {
        var member = oauth.grants.member();
        var session = login(member);
        var narrow = request();
        narrow.put("scope", Scopes.MEMBER_READ);

        var response = oauth.answer(session, "claude-code", oauth.ask(session, narrow), Scopes.MEMBER_PROFILE_UPDATE);

        assertThat(parameter(response, "error")).isEqualTo("invalid_scope");
        assertThat(oauth.rows(member)).containsExactly(0, 0, 0, 0);
    }

    @Test
    void 동의를_두_번_눌러도_위임은_하나다() throws Exception {
        var member = oauth.grants.member();
        var session = login(member);
        var state = oauth.ask(session, request());
        var html = oauth.page(session, state).getContentAsString();
        var csrf = html.replaceAll("(?s).*?name=\"_csrf\"[^>]*value=\"([^\"]+)\".*", "$1");

        var outcomes = Race.run(5, () -> oauth.submit(session, "claude-code", state, csrf, Scopes.MEMBER_READ));

        assertThat(outcomes).allMatch(Race.Outcome::succeeded);
        assertThat(outcomes.stream().filter(outcome -> outcome.value().getStatus() == 302)).hasSize(1);
        assertThat(oauth.rows(member)).containsExactly(1, 1, 1, 1);
    }

    /** 동의 화면을 열어 둔 채 정지된다. 정지가 풀려도 그 session으로는 동의할 수 없다. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    @TlaInvariant("R13.OldLoginNeverUsed")
    void 로그인한_뒤_정지된_계정은_동의해도_아무것도_생기지_않는다(boolean enabledAgain) throws Exception {
        for (var request : List.of(request(), webRequest())) {
            var member = oauth.grants.member();
            var session = login(member);
            var state = oauth.ask(session, request);
            var csrf = oauth.csrf(session, state);
            lifecycle.disableAccount(member);
            if (enabledAgain) {
                lifecycle.enableAccount(member);
            }

            var response = oauth.submit(
                    session, request.get("client_id").toString(), state, csrf, Scopes.MEMBER_READ);

            assertThat(parameter(response, "error")).isEqualTo("access_denied");
            assertThat(parameter(response, "code")).isNull();
            assertThat(oauth.rows(member)).containsExactly(0, 0, 0, 0);
        }
    }

    @Test
    @TlaInvariant("R13.OldLoginNeverUsed")
    void 정지_전의_session은_정지가_풀려도_다시_로그인해야_한다() throws Exception {
        var member = oauth.grants.member();
        var opening = login(member);
        var state = oauth.ask(opening, request());
        var authorizing = login(member);
        lifecycle.disableAccount(member);
        lifecycle.enableAccount(member);

        assertThat(oauth.page(opening, state).getRedirectedUrl()).endsWith("/login");
        assertThat(oauth.authorize(authorizing, request()).getRedirectedUrl()).endsWith("/login");

        assertThat(opening.isInvalid()).isTrue();
        assertThat(authorizing.isInvalid()).isTrue();
        assertThat(oauth.ask(login(member, 1), request())).isNotBlank();
    }
}
