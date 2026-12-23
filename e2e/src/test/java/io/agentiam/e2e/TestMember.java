package io.agentiam.e2e;

import static io.agentiam.e2e.Browser.GATEWAY;
import static org.assertj.core.api.Assertions.assertThat;

import io.agentiam.e2e.Browser.Reply;
import io.agentiam.security.Audiences;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/** 가입한 회원과 그 회원의 브라우저. */
final class TestMember {

    static final String MCP = GATEWAY + "/mcp";
    static final String CALLBACK = "http://localhost:8765/callback";
    static final String WEB_CALLBACK = "http://localhost:8766/callback";
    static final String READ = "member:read";
    static final String UPDATE = "member:profile:update";

    private static final Browser ANONYMOUS = new Browser();

    final String email = "e2e-" + UUID.randomUUID() + "@example.com";
    final String password = UUID.randomUUID().toString();
    final Browser browser = new Browser();
    /** 이 회원에게 발급된 비밀. 로그에 없어야 한다. */
    final List<String> secrets = new ArrayList<>(List.of(password));

    TestMember() {
        var form = new LinkedHashMap<String, Object>();
        form.put("_csrf", browser.get("/signup").hidden("_csrf"));
        form.put("email", email);
        form.put("password", password);
        form.put("confirmPassword", password);
        assertThat(browser.post("/signup", form).location()).contains("registered");
        login();
    }

    void login() {
        var csrf = browser.get("/login").hidden("_csrf");
        assertThat(browser.post("/login", Map.of("_csrf", csrf, "email", email, "password", password)).location())
                .doesNotContain("error").doesNotContain("unavailable");
    }

    UUID id() {
        return Stack.IAM.queryForObject("SELECT member_id FROM accounts WHERE email = ?", UUID.class, email);
    }

    static String verifier() {
        return UUID.randomUUID() + "-" + UUID.randomUUID();
    }

    /** 올바른 인가 요청. 잘못된 요청은 값을 바꿔 만든다. */
    static Map<String, Object> request(String verifier, String... scopes) {
        var request = new LinkedHashMap<String, Object>();
        request.put("response_type", "code");
        request.put("client_id", "claude-code");
        request.put("redirect_uri", CALLBACK);
        request.put("scope", String.join(" ", scopes));
        request.put("state", "client-state");
        request.put("resource", MCP);
        request.put("code_challenge", challenge(verifier));
        request.put("code_challenge_method", "S256");
        return request;
    }

    private static String challenge(String verifier) {
        try {
            return Base64.getUrlEncoder().withoutPadding().encodeToString(
                    MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    Reply authorize(Map<String, Object> request) {
        return browser.get("/oauth2/authorize?" + Browser.encode(request));
    }

    /** 동의 화면에서 허용하고 code를 받는다. */
    String code(Map<String, Object> request) {
        var redirect = authorize(request);
        assertThat(redirect.location()).as("%s %s", redirect.status(), redirect.body()).contains("/oauth2/consent");
        var page = browser.get(redirect.location());
        var answer = browser.post("/oauth2/authorize", Map.of("_csrf", page.hidden("_csrf"),
                "client_id", request.get("client_id"), "state", page.hidden("state"),
                "scope", List.of(request.get("scope").toString().split(" "))));
        assertThat(answer.query("state")).isEqualTo("client-state");
        var code = answer.query("code");
        assertThat(code).as(answer.location()).isNotNull();
        secrets.add(code);
        return code;
    }

    static Map<String, Object> exchange(String code, String verifier) {
        var form = new LinkedHashMap<String, Object>();
        form.put("grant_type", "authorization_code");
        form.put("client_id", "claude-code");
        form.put("code", code);
        form.put("redirect_uri", CALLBACK);
        form.put("code_verifier", verifier);
        form.put("resource", MCP);
        return form;
    }

    static Reply token(Map<String, ?> form, String... headers) {
        return ANONYMOUS.post("/oauth2/token", form, headers);
    }

    /** Claude Code로 연결한다. */
    Connection connect(String... scopes) {
        var verifier = verifier();
        return connection(token(exchange(code(request(verifier, scopes)), verifier)));
    }

    Connection connection(Reply reply) {
        assertThat(reply.status()).as(reply.body()).isEqualTo(200);
        var access = reply.json().get("access_token").asString();
        var refresh = reply.json().get("refresh_token").asString();
        secrets.addAll(List.of(access, refresh));
        return new Connection(access, refresh);
    }

    static Reply refresh(String token) {
        return token(Map.of("grant_type", "refresh_token", "client_id", "claude-code", "refresh_token", token));
    }

    /** 회원이 웹에서 직접 쓰는 토큰. */
    String webToken() {
        var verifier = verifier();
        var request = request(verifier, READ, UPDATE);
        request.put("client_id", "web");
        request.put("redirect_uri", WEB_CALLBACK);
        request.put("resource", Audiences.MEMBER_API);
        var form = exchange(code(request), verifier);
        form.put("client_id", "web");
        form.put("redirect_uri", WEB_CALLBACK);
        form.put("resource", Audiences.MEMBER_API);
        var reply = token(form);
        assertThat(reply.status()).as(reply.body()).isEqualTo(200);
        assertThat(reply.json().has("refresh_token")).isFalse();
        var token = reply.json().get("access_token").asString();
        secrets.add(token);
        return token;
    }

    /** 관리 API로 위임을 철회한다. */
    void revoke(String delegation) {
        var csrf = browser.get("/login").hidden("_csrf");
        var reply = browser.post("/api/v1/me/delegations/" + delegation + "/revoke", Map.of(), "X-CSRF-TOKEN", csrf);
        assertThat(reply.status()).as(reply.body()).isEqualTo(204);
    }

    /** 이 회원에게 실제로 일어난 변경의 감사. */
    int updates() {
        return Stack.count(Stack.MEMBER,
                "member_audit_events WHERE member_id = ? AND action = 'PROFILE_UPDATE' AND outcome = 'SUCCESS'", id());
    }

    int reads() {
        return Stack.count(Stack.MEMBER,
                "member_audit_events WHERE member_id = ? AND action = 'PROFILE_READ' AND outcome = 'SUCCESS'", id());
    }
}
