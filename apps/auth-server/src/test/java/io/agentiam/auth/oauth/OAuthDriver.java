package io.agentiam.auth.oauth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import io.agentiam.auth.contract.DelegationLifecycle;
import io.agentiam.auth.contract.DelegationLifecycle.Created;
import io.agentiam.auth.contract.LoginSessions;
import io.agentiam.auth.delegation.DelegationFixture;
import io.agentiam.security.Audiences;
import io.agentiam.security.TokenClaims;
import io.agentiam.security.TokenKind;
import io.agentiam.test.DbFaults.Fault;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Clock;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Pattern;
import org.springframework.boot.test.context.TestComponent;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextImpl;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.util.UriComponentsBuilder;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** 브라우저와 MCP client를 흉내 낸다. 로그인 화면은 2-3이 만들므로 로그인한 session을 직접 만든다. */
@TestComponent
class OAuthDriver {

    static final String ISSUER = "http://localhost:8080";
    static final String MCP = ISSUER + "/mcp";
    static final String CALLBACK = "http://localhost:8765/callback";
    static final String WEB_CALLBACK = "http://localhost:8766/callback";
    static final String VERIFIER = "test-verifier-test-verifier-test-verifier-0123456789";
    static final String ALL_SCOPES = "member:read member:profile:update";

    /** 토큰 endpoint의 응답. */
    record Reply(int status, JsonNode body) {

        boolean issued() {
            return status == 200;
        }

        String access() {
            return body.get("access_token").asString();
        }

        String refresh() {
            return body.get("refresh_token").asString();
        }

        void assertRejected(String error) {
            assertThat(status).as(String.valueOf(body)).isBetween(400, 401);
            assertThat(body.get("error").asString()).isEqualTo(error);
            assertThat(body.has("access_token")).isFalse();
        }
    }

    final JdbcTemplate jdbc;
    final DelegationFixture grants;
    private final MockMvc mvc;
    private final JsonMapper json;
    private final JWKSource<SecurityContext> keys;

    OAuthDriver(MockMvc mvc, JdbcTemplate jdbc, JsonMapper json, TransactionTemplate transaction,
            DelegationLifecycle lifecycle, JWKSource<SecurityContext> keys) {
        this.mvc = mvc;
        this.jdbc = jdbc;
        this.json = json;
        this.keys = keys;
        this.grants = new DelegationFixture(jdbc, transaction, lifecycle);
    }

    static MockHttpSession login(UUID member) {
        return login(member, 0);
    }

    /** @param generation 지금까지 정지된 횟수. 작으면 정지 전에 로그인한 session이다 */
    static MockHttpSession login(UUID member, int generation) {
        var session = new MockHttpSession();
        session.setAttribute(HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY, new SecurityContextImpl(
                UsernamePasswordAuthenticationToken.authenticated(
                        member.toString(), null, List.of(LoginSessions.generation(generation)))));
        return session;
    }

    /** 올바른 인가 요청. 잘못된 요청은 값을 바꾸거나 빼서 만든다. */
    static Map<String, String> request() {
        var request = new LinkedHashMap<String, String>();
        request.put("response_type", "code");
        request.put("client_id", "claude-code");
        request.put("redirect_uri", CALLBACK);
        request.put("scope", ALL_SCOPES);
        request.put("state", "client-state");
        request.put("resource", MCP);
        request.put("code_challenge", challenge(VERIFIER));
        request.put("code_challenge_method", "S256");
        return request;
    }

    static Map<String, String> webRequest() {
        var request = request();
        request.put("client_id", "web");
        request.put("redirect_uri", WEB_CALLBACK);
        request.put("resource", Audiences.MEMBER_API);
        return request;
    }

    static String challenge(String verifier) {
        try {
            return Base64.getUrlEncoder().withoutPadding().encodeToString(
                    MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII)));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    MockHttpServletResponse authorize(MockHttpSession session, Map<String, String> request) throws Exception {
        var builder = get("/oauth2/authorize").session(session).accept(MediaType.TEXT_HTML);
        request.forEach(builder::queryParam);
        return mvc.perform(builder).andReturn().getResponse();
    }

    /** 동의 화면의 state. */
    String ask(MockHttpSession session, Map<String, String> request) throws Exception {
        var response = authorize(session, request);
        assertThat(response.getRedirectedUrl()).as("%s %s", response.getStatus(), response.getErrorMessage())
                .startsWith("http://localhost/oauth2/consent?");
        return parameter(response, "state");
    }

    MockHttpServletResponse page(MockHttpSession session, String state) throws Exception {
        return mvc.perform(get("/oauth2/consent").session(session).queryParam("state", state))
                .andReturn().getResponse();
    }

    /** 화면에서 CSRF 토큰을 읽어 브라우저처럼 보낸다. scope가 없으면 거절이다. */
    MockHttpServletResponse answer(MockHttpSession session, String client, String state, String... scopes)
            throws Exception {
        return submit(session, client, state, csrf(session, state), scopes);
    }

    /** 동의 화면을 열어 CSRF 토큰을 읽는다. */
    String csrf(MockHttpSession session, String state) throws Exception {
        var csrf = Pattern.compile("name=\"_csrf\"[^>]*value=\"([^\"]+)\"")
                .matcher(page(session, state).getContentAsString());
        assertThat(csrf.find()).isTrue();
        return csrf.group(1);
    }

    MockHttpServletResponse submit(MockHttpSession session, String client, String state, String csrf,
            String... scopes) throws Exception {
        var builder = post("/oauth2/authorize").session(session).contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .param("client_id", client).param("state", state);
        if (csrf != null) {
            builder.param("_csrf", csrf);
        }
        if (scopes.length > 0) {
            builder.param("scope", scopes);
        }
        return mvc.perform(builder).andReturn().getResponse();
    }

    String code(UUID member) throws Exception {
        return code(member, request());
    }

    String code(UUID member, Map<String, String> request) throws Exception {
        var session = login(member);
        var state = ask(session, request);
        return parameter(answer(session, request.get("client_id"), state, request.get("scope").split(" ")), "code");
    }

    static Map<String, String> exchange(String code) {
        var form = new LinkedHashMap<String, String>();
        form.put("grant_type", "authorization_code");
        form.put("client_id", "claude-code");
        form.put("code", code);
        form.put("redirect_uri", CALLBACK);
        form.put("code_verifier", VERIFIER);
        form.put("resource", MCP);
        return form;
    }

    static Map<String, String> webExchange(String code) {
        var form = exchange(code);
        form.put("client_id", "web");
        form.put("redirect_uri", WEB_CALLBACK);
        form.put("resource", Audiences.MEMBER_API);
        return form;
    }

    static Map<String, String> refresh(String token) {
        var form = new LinkedHashMap<String, String>();
        form.put("grant_type", "refresh_token");
        form.put("client_id", "claude-code");
        form.put("refresh_token", token);
        return form;
    }

    Reply token(Map<String, String> form) throws Exception {
        return send("/oauth2/token", form, null);
    }

    Reply token(Map<String, String> form, String user, String password) throws Exception {
        return send("/oauth2/token", form, HttpHeaders.encodeBasicAuth(user, password, StandardCharsets.UTF_8));
    }

    Reply revoke(String client, String token) throws Exception {
        return send("/oauth2/revoke", Map.of("client_id", client, "token", token), null);
    }

    private Reply send(String path, Map<String, String> form, String basic) throws Exception {
        var builder = post(path).contentType(MediaType.APPLICATION_FORM_URLENCODED);
        form.forEach(builder::param);
        if (basic != null) {
            builder.header(HttpHeaders.AUTHORIZATION, "Basic " + basic);
        }
        var response = mvc.perform(builder).andReturn().getResponse();
        var body = response.getContentAsString();
        return new Reply(response.getStatus(), json.readTree(body.isEmpty() ? "{}" : body));
    }

    /** 동의하고 토큰까지 받는다. */
    Reply connect(UUID member) throws Exception {
        var reply = token(exchange(code(member)));
        assertThat(reply.issued()).as(String.valueOf(reply.body())).isTrue();
        return reply;
    }

    /** 받는 서버와 똑같이 검증한다. */
    Jwt verify(String token, TokenKind kind, String audience) {
        var decoder = NimbusJwtDecoder.withJwkSource(keys).build();
        decoder.setJwtValidator(kind.validator(ISSUER, audience, Clock.systemUTC()));
        return decoder.decode(token);
    }

    Created delegationOf(Reply reply) {
        var jwt = verify(reply.access(), TokenKind.MCP, MCP);
        return new Created(UUID.fromString(jwt.getClaimAsString(TokenClaims.CONNECTION_ID)),
                UUID.fromString(jwt.getClaimAsString(TokenClaims.DELEGATION_ID)));
    }

    /** 회원의 [authorization, 연결, 위임, binding] 수. */
    List<Integer> rows(UUID member) {
        var counts = new ArrayList<Integer>();
        counts.add(jdbc.queryForObject(
                "SELECT count(*) FROM oauth2_authorization WHERE principal_name = ? "
                        + "AND authorization_code_value IS NOT NULL", Integer.class, member.toString()));
        for (var join : List.of("", "JOIN delegations USING (connection_id)",
                "JOIN delegations USING (connection_id) JOIN grant_bindings USING (delegation_id)")) {
            counts.add(jdbc.queryForObject("SELECT count(*) FROM connections " + join + " WHERE member_id = ?",
                    Integer.class, member));
        }
        return counts;
    }

    /** 이 회원의 authorization을 UPDATE하는 순간 DB 연결이 끊긴다. */
    Fault crashOnTokenSave(UUID member) {
        jdbc.execute("CREATE FUNCTION test_crash_on_save() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN "
                + "IF NEW.principal_name = '" + member + "' THEN PERFORM pg_terminate_backend(pg_backend_pid()); "
                + "END IF; RETURN NEW; END $$");
        jdbc.execute("CREATE TRIGGER test_crash BEFORE UPDATE ON oauth2_authorization "
                + "FOR EACH ROW EXECUTE FUNCTION test_crash_on_save()");
        return () -> jdbc.execute("DROP FUNCTION test_crash_on_save() CASCADE");
    }

    static String parameter(MockHttpServletResponse response, String name) {
        var location = response.getHeader(HttpHeaders.LOCATION);
        assertThat(location).as("status %s", response.getStatus()).isNotNull();
        var value = UriComponentsBuilder.fromUriString(location).build().getQueryParams().getFirst(name);
        return value == null ? null : URLDecoder.decode(value, StandardCharsets.UTF_8);
    }
}
