package io.agentiam.auth.exchange;

import static io.agentiam.auth.exchange.ExchangeErrors.INVALID_TARGET;
import static io.agentiam.auth.exchange.ExchangeErrors.error;

import io.agentiam.security.Audiences;
import jakarta.servlet.http.HttpServletRequest;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.security.web.authentication.AuthenticationConverter;
import org.springframework.util.StringUtils;

/**
 * 교환 요청의 형식과 대상을 확인한다.
 *
 * <p>RFC 8693에 있지만 우리가 지원하지 않는 것은 무시하지 않고 거절한다. 무시하면 부른 쪽은 반영된 줄 안다.
 * 아예 모르는 매개변수는 RFC 6749 §3.2에 따라 무시하고, 값이 빈 것은 없는 것으로 본다.
 */
final class TokenExchangeConverter implements AuthenticationConverter {

    static final String ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token";

    @Override
    public Authentication convert(HttpServletRequest request) {
        if (!AuthorizationGrantType.TOKEN_EXCHANGE.getValue()
                .equals(request.getParameter(OAuth2ParameterNames.GRANT_TYPE))) {
            return null;
        }
        var client = SecurityContextHolder.getContext().getAuthentication();
        if (client == null) {
            throw error(OAuth2ErrorCodes.INVALID_CLIENT, "Client authentication is required");
        }
        // 주소는 접근 로그에 남으므로 토큰이 실릴 수 있는 query를 받지 않는다.
        if (StringUtils.hasText(request.getQueryString())) {
            throw error(OAuth2ErrorCodes.INVALID_REQUEST, "Parameters must be sent in the request body");
        }
        // 여러 번 적었더라도 다른 대상이 섞여 있으면 반복보다 이 오류를 먼저 알린다.
        var resources = values(request, OAuth2ParameterNames.RESOURCE);
        var audiences = values(request, OAuth2ParameterNames.AUDIENCE);
        for (var target : List.of(resources, audiences)) {
            if (!target.stream().allMatch(Audiences.MEMBER_API::equals)) {
                throw error(INVALID_TARGET, "The requested target is not allowed");
            }
        }
        for (var name : request.getParameterMap().keySet()) {
            if (request.getParameterValues(name).length > 1) {
                throw error(OAuth2ErrorCodes.INVALID_REQUEST, "A parameter is repeated");
            }
        }
        if (resources.isEmpty()) {
            throw missing(OAuth2ParameterNames.RESOURCE);
        }
        if (!values(request, OAuth2ParameterNames.ACTOR_TOKEN).isEmpty()
                || !values(request, OAuth2ParameterNames.ACTOR_TOKEN_TYPE).isEmpty()) {
            throw error(OAuth2ErrorCodes.INVALID_REQUEST, "actor_token is not supported");
        }
        requireAccessToken(OAuth2ParameterNames.SUBJECT_TOKEN_TYPE,
                required(request, OAuth2ParameterNames.SUBJECT_TOKEN_TYPE));
        values(request, OAuth2ParameterNames.REQUESTED_TOKEN_TYPE)
                .forEach(type -> requireAccessToken(OAuth2ParameterNames.REQUESTED_TOKEN_TYPE, type));
        var subjectToken = required(request, OAuth2ParameterNames.SUBJECT_TOKEN);
        var scopes = values(request, OAuth2ParameterNames.SCOPE);
        if (scopes.isEmpty()) {
            throw error(OAuth2ErrorCodes.INVALID_SCOPE, "scope is required");
        }
        return new TokenExchangeRequest(client, subjectToken,
                Set.copyOf(Arrays.asList(scopes.getFirst().trim().split(" +"))));
    }

    private static List<String> values(HttpServletRequest request, String name) {
        var values = request.getParameterValues(name);
        return values == null ? List.of() : Arrays.stream(values).filter(StringUtils::hasText).toList();
    }

    private static String required(HttpServletRequest request, String name) {
        return values(request, name).stream().findFirst().orElseThrow(() -> missing(name));
    }

    private static void requireAccessToken(String name, String type) {
        if (!ACCESS_TOKEN_TYPE.equals(type)) {
            throw error(OAuth2ErrorCodes.INVALID_REQUEST, name + " is not supported");
        }
    }

    private static RuntimeException missing(String name) {
        return error(OAuth2ErrorCodes.INVALID_REQUEST, name + " is required");
    }
}
