package io.agentiam.auth.account;

import static io.agentiam.auth.account.MemberBrowser.PASSWORD;
import static io.agentiam.auth.account.MemberBrowser.newEmail;
import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import io.agentiam.auth.contract.DelegationLifecycle;
import io.agentiam.test.TestDatabase;
import java.io.ByteArrayOutputStream;
import java.io.ObjectOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.boot.webmvc.test.autoconfigure.MockMvcPrint;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.jackson.SecurityJacksonModules;
import org.springframework.security.web.savedrequest.HttpSessionRequestCache;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import tools.jackson.databind.json.JsonMapper;

@SpringBootTest
@AutoConfigureMockMvc(print = MockMvcPrint.NONE)
@ActiveProfiles("local")
@Import(TestDatabase.Iam.class)
@ExtendWith(OutputCaptureExtension.class)
class LoginTest {

    @Autowired
    MockMvc mvc;

    @Autowired
    JdbcTemplate jdbc;

    @Autowired
    DelegationLifecycle lifecycle;

    @Test
    void principalIsTheMemberIdAndSessionIdChanges() throws Exception {
        var email = newEmail();
        var browser = new MemberBrowser(mvc);
        browser.signup(email, PASSWORD);
        var before = browser.session.getId();

        var response = browser.login(" " + email.toUpperCase(Locale.ROOT), PASSWORD);

        assertThat(response.getRedirectedUrl()).isEqualTo("/login");
        assertThat(browser.member()).isEqualTo(member(email));
        assertThat(browser.session.getId()).isNotEqualTo(before);
        assertThat(browser.send(get("/login")).getContentAsString()).contains("로그인되어 있습니다");
    }

    @Test
    void unknownEmailWrongPasswordAndDisabledAccountLookTheSame() throws Exception {
        var email = newEmail();
        var disabled = newEmail();
        var browser = new MemberBrowser(mvc);
        browser.signup(email, PASSWORD);
        browser.signup(disabled, PASSWORD);
        lifecycle.disableAccount(member(disabled));

        for (var attempt : List.of(List.of(email, "wrong password 12345"), List.of(newEmail(), PASSWORD),
                List.of("not-an-email", PASSWORD), List.of(disabled, PASSWORD), List.of(disabled, "wrong password 12345"),
                List.of(email, ""), List.of("", ""))) {
            var response = browser.login(attempt.get(0), attempt.get(1));
            assertThat(response.getStatus()).isEqualTo(302);
            assertThat(response.getRedirectedUrl()).isEqualTo("/login?error");
            assertThat(browser.session.getAttribute("SPRING_SECURITY_CONTEXT")).isNull();
        }
        assertThat(browser.send(get("/login").param("error", "")).getContentAsString()).contains("로그인하지 못했습니다");
    }

    /** 실제 시간은 기계마다 다르므로 넉넉하게 본다. hash를 건너뛰면 수십 배 차이가 난다. */
    @Test
    void unknownEmailAndDisabledAccountTakeAsLongAsAWrongPassword() throws Exception {
        var email = newEmail();
        var disabled = newEmail();
        var browser = new MemberBrowser(mvc);
        browser.signup(email, PASSWORD);
        browser.signup(disabled, PASSWORD);
        lifecycle.disableAccount(member(disabled));
        medianLoginNanos(browser, email);

        var wrongPassword = medianLoginNanos(browser, email);

        assertThat(medianLoginNanos(browser, newEmail())).isGreaterThan(wrongPassword / 3);
        assertThat(medianLoginNanos(browser, disabled)).isGreaterThan(wrongPassword / 3);
    }

    @Test
    void enabledAccountCanLogInAgain() throws Exception {
        var email = newEmail();
        var browser = new MemberBrowser(mvc);
        browser.signup(email, PASSWORD);
        lifecycle.disableAccount(member(email));
        lifecycle.enableAccount(member(email));

        assertThat(browser.login(email, PASSWORD).getRedirectedUrl()).isEqualTo("/login");
    }

    @Test
    void returnsToTheAuthorizeRequestAfterSignupAndLogin() throws Exception {
        var email = newEmail();
        var browser = new MemberBrowser(mvc);
        var query = "client_id=claude-code&state=a%2Fb&redirect_uri=http%3A%2F%2Flocalhost%3A8765%2Fcallback";
        save(browser.session, "GET", "/oauth2/authorize", query);

        browser.signup(email, PASSWORD);
        browser.login(email, "wrong password 12345");
        var response = browser.login(email, PASSWORD);

        assertThat(response.getRedirectedUrl()).isEqualTo("/oauth2/authorize?" + query);
        assertThat(browser.login(email, PASSWORD).getRedirectedUrl()).as("한 번만 돌아간다").isEqualTo("/login");
    }

    @ParameterizedTest
    @CsvSource({
            "GET, //evil.test/oauth2/authorize, a=1", "GET, /oauth2/authorize/../../evil, a=1",
            "GET, /api/v1/me/connections, a=1", "POST, /oauth2/authorize, a=1", "GET, /oauth2/authorize,"})
    void otherSavedRequestsAreIgnored(String method, String uri, String query) throws Exception {
        var email = newEmail();
        var browser = new MemberBrowser(mvc);
        browser.signup(email, PASSWORD);
        save(browser.session, method, uri, query);

        assertThat(browser.login(email, PASSWORD).getRedirectedUrl()).isEqualTo("/login");
    }

    @Test
    void parametersAndHostCannotRedirectOutside() throws Exception {
        var email = newEmail();
        var browser = new MemberBrowser(mvc);
        browser.signup(email, PASSWORD);
        save(browser.session, "GET", "/oauth2/authorize", "a=1", "evil.test");

        var response = browser.send(post("/login").param("_csrf", browser.csrf()).param("email", email)
                .param("password", PASSWORD).param("continue", "https://evil.test").param("redirect", "//evil.test")
                .header("Referer", "https://evil.test"));

        assertThat(response.getRedirectedUrl()).isEqualTo("/oauth2/authorize?a=1");
    }

    @Test
    void withoutCsrfTokenLoginIsRejected() throws Exception {
        var email = newEmail();
        var browser = new MemberBrowser(mvc);
        browser.signup(email, PASSWORD);

        var response = browser.send(post("/login").param("email", email).param("password", PASSWORD));

        assertThat(response.getRedirectedUrl()).isEqualTo("/login?expired");
        assertThat(browser.session.getAttribute("SPRING_SECURITY_CONTEXT")).isNull();
    }

    @Test
    void passwordStaysOutOfSessionAndLogs(CapturedOutput output) throws Exception {
        var email = newEmail();
        var wrong = "wrong-" + UUID.randomUUID();
        var right = "right-" + UUID.randomUUID();
        var browser = new MemberBrowser(mvc);
        browser.signup(email, right);

        browser.login(email, wrong);
        assertThat(contents(browser.session)).doesNotContain(wrong, right);
        browser.login(email, right);

        assertThat(contents(browser.session)).contains(browser.member().toString()).doesNotContain(wrong, right, "{bcrypt}");
        assertThat(output).doesNotContain(wrong, right);
    }

    /** OAuth authorization은 로그인한 회원을 JSON으로 저장하고 다시 읽는다. 허용되지 않은 형식이면 읽을 때 실패한다. */
    @Test
    void loggedInMemberCanBeStoredWithAnAuthorization() throws Exception {
        var browser = MemberBrowser.loggedIn(mvc);
        var context = (SecurityContext) browser.session.getAttribute("SPRING_SECURITY_CONTEXT");
        var json = JsonMapper.builder().addModules(SecurityJacksonModules.getModules(getClass().getClassLoader())).build();

        var stored = json.writeValueAsString(context.getAuthentication());

        assertThat(stored).doesNotContain("{bcrypt}", PASSWORD);
        assertThat(json.readValue(stored, Authentication.class).getName()).isEqualTo(browser.member().toString());
    }

    private UUID member(String email) {
        return jdbc.queryForObject("SELECT member_id FROM accounts WHERE email = ?", UUID.class, email);
    }

    private static long medianLoginNanos(MemberBrowser browser, String email) throws Exception {
        var times = new ArrayList<Long>();
        for (var i = 0; i < 7; i++) {
            var start = System.nanoTime();
            browser.login(email, "wrong password 12345");
            times.add(System.nanoTime() - start);
        }
        Collections.sort(times);
        return times.get(times.size() / 2);
    }

    /** 2-1의 체인이 로그인 화면으로 보내기 전에 하는 일. */
    private static void save(MockHttpSession session, String method, String uri, String query, String... host) {
        var request = new MockHttpServletRequest(method, uri);
        request.setSession(session);
        request.setQueryString(query);
        if (host.length > 0) {
            request.setServerName(host[0]);
        }
        new HttpSessionRequestCache().saveRequest(request, new MockHttpServletResponse());
    }

    /** session에 든 모든 객체를 직렬화해 안쪽의 문자열까지 본다. */
    private static String contents(MockHttpSession session) throws Exception {
        var bytes = new ByteArrayOutputStream();
        try (var out = new ObjectOutputStream(bytes)) {
            for (var name : Collections.list(session.getAttributeNames())) {
                out.writeObject(session.getAttribute(name));
            }
        }
        return bytes.toString(StandardCharsets.ISO_8859_1);
    }
}
