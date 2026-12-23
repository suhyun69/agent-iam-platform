package io.agentiam.auth.oauth;

import jakarta.servlet.http.HttpServletRequest;
import java.util.HashMap;
import java.util.List;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.security.oauth2.core.endpoint.PkceParameterNames;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.PublicClientAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.stereotype.Component;

/**
 * 비밀이 없는 client의 인증. code 교환은 PKCE까지 확인하고, refresh와 revoke는 client_id만 확인한다.
 *
 * <p>라이브러리의 변환기는 PKCE가 있는 요청만 받아 public client의 refresh와 revoke를 모두 거절한다.
 *
 * <p>AuthenticationConverter를 구현하지 않는다. 그 타입의 bean이 있으면 {@code /internal/**}의 resource server가 Bearer
 * 토큰을 읽는 데 가져다 쓴다.
 */
@Component
class PublicClientAuthentication {

    private static final String CODE_GRANT = AuthorizationGrantType.AUTHORIZATION_CODE.getValue();
    private static final List<String> FORWARDED = List.of(OAuth2ParameterNames.CLIENT_ID,
            OAuth2ParameterNames.GRANT_TYPE, OAuth2ParameterNames.CODE, PkceParameterNames.CODE_VERIFIER);

    private final RegisteredClientRepository repository;
    private final AuthorizationCodeGrant codes;
    private final PublicClientAuthenticationProvider pkce;

    PublicClientAuthentication(RegisteredClientRepository repository, AuthorizationStore store,
            AuthorizationCodeGrant codes) {
        this.repository = repository;
        this.codes = codes;
        this.pkce = new PublicClientAuthenticationProvider(repository, store);
    }

    /** 비밀이나 assertion이 있는 요청은 앞의 변환기가 먼저 가져간다. */
    Authentication convert(HttpServletRequest request) {
        if (request.getParameter(OAuth2ParameterNames.CLIENT_ID) == null) {
            return null;
        }
        var parameters = new HashMap<String, Object>();
        for (var name : FORWARDED) {
            var values = request.getParameterValues(name);
            if (values != null && values.length != 1) {
                throw new OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_REQUEST);
            }
            if (values != null) {
                parameters.put(name, values[0]);
            }
        }
        var clientId = (String) parameters.remove(OAuth2ParameterNames.CLIENT_ID);
        return new OAuth2ClientAuthenticationToken(clientId, ClientAuthenticationMethod.NONE, null, parameters);
    }

    Authentication authenticate(Authentication authentication) {
        var request = (OAuth2ClientAuthenticationToken) authentication;
        if (!ClientAuthenticationMethod.NONE.equals(request.getClientAuthenticationMethod())) {
            return null;
        }
        var clientId = request.getPrincipal().toString();
        if (CODE_GRANT.equals(request.getAdditionalParameters().get(OAuth2ParameterNames.GRANT_TYPE))) {
            return withPkce(request, clientId);
        }
        var client = repository.findByClientId(clientId);
        if (client == null || !OAuthClients.isPublic(client)) {
            throw new OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_CLIENT);
        }
        return new OAuth2ClientAuthenticationToken(client, ClientAuthenticationMethod.NONE, null);
    }

    private Authentication withPkce(OAuth2ClientAuthenticationToken request, String clientId) {
        try {
            return pkce.authenticate(request);
        } catch (OAuth2AuthenticationException e) {
            if (request.getAdditionalParameters().get(OAuth2ParameterNames.CODE) instanceof String code) {
                codes.endIfUsed(code, clientId);
            }
            throw e;
        }
    }
}
