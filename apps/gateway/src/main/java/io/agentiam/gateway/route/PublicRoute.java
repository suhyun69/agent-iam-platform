package io.agentiam.gateway.route;

import io.agentiam.security.TokenKind;
import java.util.Optional;
import java.util.Set;
import org.springframework.http.HttpMethod;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.util.pattern.PathPattern;
import org.springframework.web.util.pattern.PathPatternParser;

/**
 * 밖에 여는 경로 전부(설계서 §8). 여기에 없는 경로와 메서드는 뒷단에 보내지 않는다.
 *
 * <p>라우팅과 토큰 검증이 모두 {@link #matches}를 쓴다. 판정이 둘로 나뉘면 라우팅은 되는데 검증은 건너뛰는
 * 요청이 생길 수 있다.
 */
public enum PublicRoute {
    LOGIN(Upstream.AUTH, null, "/login", HttpMethod.GET, HttpMethod.POST),
    SIGNUP(Upstream.AUTH, null, "/signup", HttpMethod.GET, HttpMethod.POST),
    /** POST는 동의 화면의 제출이다. */
    AUTHORIZE(Upstream.AUTH, null, "/oauth2/authorize", HttpMethod.GET, HttpMethod.POST),
    CONSENT(Upstream.AUTH, null, "/oauth2/consent", HttpMethod.GET),
    TOKEN(Upstream.AUTH, null, "/oauth2/token", HttpMethod.POST),
    REVOKE_TOKEN(Upstream.AUTH, null, "/oauth2/revoke", HttpMethod.POST),
    AUTH_SERVER_METADATA(Upstream.AUTH, null, "/.well-known/oauth-authorization-server", HttpMethod.GET),
    JWKS(Upstream.AUTH, null, "/oauth2/jwks", HttpMethod.GET),
    MCP_METADATA(Upstream.MCP, null, "/.well-known/oauth-protected-resource/mcp", HttpMethod.GET),
    /** Streamable HTTP가 정한 메서드다. 지원하지 않는 메서드에는 mcp-server가 405로 답한다. */
    MCP(Upstream.MCP, TokenKind.MCP, "/mcp", HttpMethod.GET, HttpMethod.POST, HttpMethod.DELETE),
    MY_PROFILE(Upstream.MEMBER, TokenKind.WEB, "/api/v1/me", HttpMethod.GET),
    UPDATE_MY_PROFILE(Upstream.MEMBER, TokenKind.WEB, "/api/v1/me/profile", HttpMethod.PATCH),
    // 아래 넷은 Auth가 로그인 session과 CSRF 토큰으로 보호한다.
    MY_CONNECTIONS(Upstream.AUTH, null, "/api/v1/me/connections", HttpMethod.GET),
    MY_DELEGATIONS(Upstream.AUTH, null, "/api/v1/me/delegations", HttpMethod.GET),
    REVOKE_DELEGATION(Upstream.AUTH, null, "/api/v1/me/delegations/{id}/revoke", HttpMethod.POST),
    DISCONNECT(Upstream.AUTH, null, "/api/v1/me/connections/{id}/disconnect", HttpMethod.POST);

    enum Upstream { AUTH, MEMBER, MCP }

    private final Upstream upstream;
    private final TokenKind token;
    private final PathPattern path;
    private final Set<HttpMethod> methods;

    PublicRoute(Upstream upstream, TokenKind token, String path, HttpMethod... methods) {
        this.upstream = upstream;
        this.token = token;
        this.path = PathPatternParser.defaultInstance.parse(path);
        this.methods = Set.of(methods);
    }

    Upstream upstream() {
        return upstream;
    }

    /** gateway가 요구하는 토큰. 없으면 뒷단이 다른 방법으로 인증하거나 공개된 경로다. */
    public Optional<TokenKind> token() {
        return Optional.ofNullable(token);
    }

    public boolean matches(ServerWebExchange exchange) {
        var request = exchange.getRequest();
        return methods.contains(request.getMethod()) && path.matches(request.getPath().pathWithinApplication());
    }
}
