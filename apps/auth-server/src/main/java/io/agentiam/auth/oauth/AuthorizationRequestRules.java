package io.agentiam.auth.oauth;

import jakarta.servlet.http.HttpServletRequest;
import java.util.Set;
import java.util.function.Consumer;
import java.util.stream.Stream;
import org.springframework.http.HttpMethod;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.security.oauth2.core.endpoint.PkceParameterNames;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationContext;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationException;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationToken;
import org.springframework.security.web.authentication.AuthenticationConverter;

/**
 * {@code /oauth2/authorize}의 입력 검사. PKCE S256은 라이브러리가 확인하고 여기서는 나머지를 확인한다.
 *
 * <p>로그인하기 전에 검사하므로 잘못된 요청은 로그인 화면으로 가지 않는다.
 */
final class AuthorizationRequestRules
        implements AuthenticationConverter, Consumer<OAuth2AuthorizationCodeRequestAuthenticationContext> {

    static final String RESOURCE = "resource";
    static final String INVALID_TARGET = "invalid_target"; // RFC 8707

    private static final String REQUEST_URI = "request_uri";
    /** 이 가운데 하나라도 있으면 동의가 아니라 인가 요청이다. 라이브러리도 이렇게 구분한다. */
    private static final Set<String> REQUEST_ONLY = Set.of(OAuth2ParameterNames.RESPONSE_TYPE, REQUEST_URI,
            OAuth2ParameterNames.REDIRECT_URI, PkceParameterNames.CODE_CHALLENGE,
            PkceParameterNames.CODE_CHALLENGE_METHOD);

    private final OAuthClients clients;

    AuthorizationRequestRules(OAuthClients clients) {
        this.clients = clients;
    }

    /**
     * 라이브러리의 변환기보다 먼저 부른다. 통과하면 null을 주어 다음 변환기에 넘긴다.
     *
     * <p>{@code request_uri}는 아래 {@link #accept}를 건너뛰는 길이므로 받지 않는다.
     */
    @Override
    public Authentication convert(HttpServletRequest request) {
        var parameters = request.getParameterMap();
        if (HttpMethod.POST.matches(request.getMethod())
                && REQUEST_ONLY.stream().noneMatch(parameters::containsKey)) {
            return null;
        }
        if (parameters.containsKey(REQUEST_URI)) {
            throw refused(REQUEST_URI);
        }
        parameters.forEach((name, values) -> {
            if (values.length != 1) {
                throw refused(name);
            }
        });
        if (request.getParameter(OAuth2ParameterNames.REDIRECT_URI) == null) {
            throw refused(OAuth2ParameterNames.REDIRECT_URI);
        }
        return null;
    }

    @Override
    public void accept(OAuth2AuthorizationCodeRequestAuthenticationContext context) {
        OAuth2AuthorizationCodeRequestAuthenticationToken request = context.getAuthentication();
        var client = context.getRegisteredClient();
        // 라이브러리의 기본 검사는 loopback 주소의 포트를 무시하므로 쓰지 않는다.
        if (!client.getRedirectUris().contains(request.getRedirectUri())) {
            throw refused(OAuth2ParameterNames.REDIRECT_URI);
        }
        if (!clients.resource(client).equals(request.getAdditionalParameters().get(RESOURCE))) {
            throw redirected(INVALID_TARGET, RESOURCE, request);
        }
        if (request.getScopes().isEmpty() || !client.getScopes().containsAll(request.getScopes())) {
            throw redirected(OAuth2ErrorCodes.INVALID_SCOPE, OAuth2ParameterNames.SCOPE, request);
        }
    }

    /** redirect URI를 믿을 수 없으므로 client로 돌려보내지 않고 이 자리에서 거절한다. */
    private static OAuth2AuthorizationCodeRequestAuthenticationException refused(String parameter) {
        // 이름도 요청에서 온 값이라 아는 것만 적는다.
        var known = Stream.concat(REQUEST_ONLY.stream(), Stream.of(RESOURCE, OAuth2ParameterNames.CLIENT_ID,
                OAuth2ParameterNames.SCOPE, OAuth2ParameterNames.STATE)).anyMatch(parameter::equals);
        return new OAuth2AuthorizationCodeRequestAuthenticationException(
                error(OAuth2ErrorCodes.INVALID_REQUEST, known ? parameter : "unknown"), null);
    }

    static OAuth2AuthorizationCodeRequestAuthenticationException redirected(
            String code, String parameter, OAuth2AuthorizationCodeRequestAuthenticationToken request) {
        return new OAuth2AuthorizationCodeRequestAuthenticationException(error(code, parameter), request);
    }

    private static OAuth2Error error(String code, String parameter) {
        return new OAuth2Error(code, "OAuth 2.0 Parameter: " + parameter, null);
    }
}
