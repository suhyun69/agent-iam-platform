package io.agentiam.auth.account;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import java.util.UUID;
import java.util.regex.Pattern;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

/** session 하나를 가진 브라우저. CSRF 토큰은 실제 화면의 양식에서 읽는다. */
public final class MemberBrowser {

    public static final String PASSWORD = "correct horse battery staple";
    public static final String CSRF_HEADER = "X-CSRF-TOKEN";

    private static final Pattern CSRF = Pattern.compile("name=\"_csrf\" value=\"([^\"]+)\"");

    private final MockMvc mvc;

    public final MockHttpSession session = new MockHttpSession();

    public MemberBrowser(MockMvc mvc) {
        this.mvc = mvc;
    }

    /** 새 계정으로 가입하고 로그인한 브라우저. */
    public static MemberBrowser loggedIn(MockMvc mvc) throws Exception {
        var browser = new MemberBrowser(mvc);
        var email = newEmail();
        browser.signup(email, PASSWORD);
        assertThat(browser.login(email, PASSWORD).getRedirectedUrl()).isEqualTo("/login");
        return browser;
    }

    public static String newEmail() {
        return UUID.randomUUID() + "@example.test";
    }

    public MockHttpServletResponse send(MockHttpServletRequestBuilder request) throws Exception {
        return mvc.perform(request.session(session).with(sent -> {
            // 실제 브라우저처럼 cookie로 session ID를 보낸 요청이다. 없으면 로그인할 때 ID를 바꾸지 않는다.
            sent.setRequestedSessionId(session.getId());
            sent.setRequestedSessionIdValid(true);
            return sent;
        })).andReturn().getResponse();
    }

    public String csrf() throws Exception {
        var form = CSRF.matcher(send(get("/login")).getContentAsString());
        assertThat(form.find()).as("양식에 CSRF 토큰이 있다").isTrue();
        return form.group(1);
    }

    public MockHttpServletResponse signup(String email, String password) throws Exception {
        return send(post("/signup").param("_csrf", csrf())
                .param("email", email).param("password", password).param("confirmPassword", password));
    }

    public MockHttpServletResponse login(String email, String password) throws Exception {
        return send(post("/login").param("_csrf", csrf()).param("email", email).param("password", password));
    }

    /** 로그인한 회원의 ID. */
    public UUID member() {
        var context = (SecurityContext)
                session.getAttribute("SPRING_SECURITY_CONTEXT");
        return UUID.fromString(context.getAuthentication().getName());
    }
}
