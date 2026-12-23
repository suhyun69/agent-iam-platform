package io.agentiam.auth.account;

import static io.agentiam.auth.account.MemberBrowser.PASSWORD;
import static io.agentiam.auth.account.MemberBrowser.newEmail;
import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import io.agentiam.test.Race;
import io.agentiam.test.TestDatabase;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.Callable;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.boot.webmvc.test.autoconfigure.MockMvcPrint;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest
@AutoConfigureMockMvc(print = MockMvcPrint.NONE)
@ActiveProfiles("local")
@Import(TestDatabase.Iam.class)
@ExtendWith(OutputCaptureExtension.class)
class SignupTest {

    @Autowired
    MockMvc mvc;

    @Autowired
    JdbcTemplate jdbc;

    @Test
    void storesNormalizedEmailAndAdaptiveHash() throws Exception {
        var email = newEmail();

        var response = new MemberBrowser(mvc).signup("  " + email.toUpperCase(Locale.ROOT) + " ", PASSWORD);

        assertThat(response.getStatus()).isEqualTo(302);
        assertThat(response.getRedirectedUrl()).isEqualTo("/login?registered");
        assertThat(hashes(email)).singleElement().asString().startsWith("{bcrypt}$2").doesNotContain(PASSWORD);
    }

    @Test
    void concurrentSignupsThatDifferOnlyInCaseCreateOneAccount() throws Exception {
        var email = newEmail();
        var signups = new ArrayList<Callable<String>>();
        for (var i = 0; i < 20; i++) {
            var variant = i % 2 == 0 ? email : email.toUpperCase(Locale.ROOT);
            var browser = new MemberBrowser(mvc);
            signups.add(() -> {
                var response = browser.signup(variant, PASSWORD);
                return response.getStatus() + " " + response.getRedirectedUrl();
            });
        }

        assertThat(Race.run(signups)).allSatisfy(outcome -> {
            assertThat(outcome.error()).isNull();
            assertThat(outcome.value()).isEqualTo("302 /login?registered");
        });

        assertThat(hashes(email)).hasSize(1);
    }

    @Test
    void existingEmailGetsTheSameAnswerAndKeepsItsPassword() throws Exception {
        var email = newEmail();
        var browser = new MemberBrowser(mvc);
        var first = browser.signup(email, PASSWORD);
        var before = hashes(email);

        var second = browser.signup(email, "another password 123");

        assertThat(second.getStatus()).isEqualTo(first.getStatus());
        assertThat(second.getRedirectedUrl()).isEqualTo(first.getRedirectedUrl());
        assertThat(hashes(email)).isEqualTo(before);
        assertThat(browser.login(email, "another password 123").getRedirectedUrl()).isEqualTo("/login?error");
    }

    @Test
    void passwordLengthIsCheckedInCharactersAndBytes() throws Exception {
        for (var rejected : List.of("", "a".repeat(14), "가".repeat(14), "a".repeat(73), "가".repeat(25))) {
            var email = newEmail();
            assertThat(new MemberBrowser(mvc).signup(email, rejected).getStatus()).isEqualTo(400);
            assertThat(hashes(email)).isEmpty();
        }
        for (var accepted : List.of("a".repeat(15), "a".repeat(72), "가".repeat(24))) {
            var email = newEmail();
            var browser = new MemberBrowser(mvc);
            assertThat(browser.signup(email, accepted).getStatus()).isEqualTo(302);
            assertThat(browser.login(email, accepted).getRedirectedUrl()).isEqualTo("/login");
        }
    }

    @Test
    void rejectedFormEscapesTheEmailAndNeverEchoesThePassword(CapturedOutput output) throws Exception {
        var browser = new MemberBrowser(mvc);

        var response = browser.send(post("/signup").param("_csrf", browser.csrf())
                .param("email", "\"><script>alert(1)</script>").param("password", PASSWORD)
                .param("confirmPassword", PASSWORD));
        var mismatch = browser.send(post("/signup").param("_csrf", browser.csrf())
                .param("email", newEmail()).param("password", PASSWORD).param("confirmPassword", PASSWORD + "x"));

        assertThat(response.getStatus()).isEqualTo(400);
        assertThat(response.getContentAsString()).contains("이메일 형식").doesNotContain("<script>", PASSWORD);
        assertThat(mismatch.getStatus()).isEqualTo(400);
        assertThat(mismatch.getContentAsString()).contains("두 비밀번호").doesNotContain(PASSWORD);
        assertThat(output).doesNotContain(PASSWORD);
    }

    @Test
    void missingFieldsAreRejectedNotFailed() throws Exception {
        var browser = new MemberBrowser(mvc);
        assertThat(browser.send(post("/signup").param("_csrf", browser.csrf())).getStatus()).isEqualTo(400);
    }

    @Test
    void withoutCsrfTokenNothingIsCreated() throws Exception {
        var email = newEmail();
        var browser = new MemberBrowser(mvc);
        browser.csrf();

        var response = browser.send(post("/signup")
                .param("email", email).param("password", PASSWORD).param("confirmPassword", PASSWORD));

        assertThat(response.getRedirectedUrl()).isEqualTo("/signup?expired");
        assertThat(hashes(email)).isEmpty();
    }

    @Test
    void pagesLoadNothingFromOutsideAndCannotBeFramed() throws Exception {
        for (var path : List.of("/signup", "/login")) {
            var response = mvc.perform(get(path)).andReturn().getResponse();
            assertThat(response.getStatus()).isEqualTo(200);
            assertThat(response.getContentAsString()).contains("lang=\"ko\"", "<style>").doesNotContain("src=", "<link", "//");
            assertThat(response.getHeader("Content-Security-Policy")).contains("default-src 'none'", "frame-ancestors 'none'");
            assertThat(response.getHeader("Cache-Control")).contains("no-store");
        }
    }

    private List<String> hashes(String email) {
        return jdbc.queryForList("SELECT password_hash FROM accounts WHERE lower(email) = lower(?)", String.class, email);
    }
}
