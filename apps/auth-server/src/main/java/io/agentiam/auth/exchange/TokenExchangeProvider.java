package io.agentiam.auth.exchange;

import static io.agentiam.auth.exchange.ExchangeErrors.error;

import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import io.agentiam.api.PolicyDecision.Reason;
import io.agentiam.auth.contract.AuthAudit;
import io.agentiam.security.ServiceClients;
import io.agentiam.security.TokenKind;
import java.time.Clock;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AccessTokenAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;

/**
 * 호출자와 MCP 토큰을 확인하고 내부 토큰을 준다. refresh token을 주지 않고 발급 기록도 저장하지 않는다.
 *
 * <p>bean으로 만들지 않는다. {@code AuthenticationProvider} bean은 Spring Security가 전역 인증에도 넣으므로, 거절한
 * 요청을 한 번 더 처리하고 로그인 설정에도 영향을 준다.
 */
class TokenExchangeProvider implements AuthenticationProvider {

    private static final Logger log = LoggerFactory.getLogger(TokenExchangeProvider.class);

    private final InternalTokenIssuer tokens;
    private final AuthAudit audit;
    private final JwtDecoder mcpTokens;

    TokenExchangeProvider(InternalTokenIssuer tokens, AuthAudit audit, JWKSource<SecurityContext> keys,
            String issuer, String mcpResource) {
        this.tokens = tokens;
        this.audit = audit;
        // bean으로 만들지 않는다. 다른 종류의 토큰을 받는 곳에서 잘못 쓰지 않게 한다.
        var decoder = NimbusJwtDecoder.withJwkSource(keys).build();
        decoder.setJwtValidator(TokenKind.MCP.validator(issuer, mcpResource, Clock.systemUTC()));
        this.mcpTokens = decoder;
    }

    @Override
    public boolean supports(Class<?> authentication) {
        return TokenExchangeRequest.class.isAssignableFrom(authentication);
    }

    @Override
    public Authentication authenticate(Authentication authentication) {
        var request = (TokenExchangeRequest) authentication;
        var client = (Authentication) request.getPrincipal();
        var caller = caller(client);
        Jwt mcpToken = null;
        try {
            mcpToken = mcpTokens.decode(request.subjectToken());
            var token = tokens.exchange(mcpToken, caller.getScopes(), request.scopes());
            return new OAuth2AccessTokenAuthenticationToken(caller, client, token, null,
                    Map.of(OAuth2ParameterNames.ISSUED_TOKEN_TYPE, TokenExchangeConverter.ACCESS_TOKEN_TYPE));
        } catch (BadJwtException e) {
            throw invalidGrant();
        } catch (ExchangeDeniedException e) {
            // 교환 트랜잭션은 이미 롤백되었으므로 감사는 따로 저장된다.
            recordDenial(mcpToken, e.reason());
            throw e.reason() == Reason.SCOPE_NOT_GRANTED
                    ? error(OAuth2ErrorCodes.INVALID_SCOPE, "The requested scope exceeds the grant")
                    : invalidGrant();
        }
    }

    private static OAuth2AuthenticationException invalidGrant() {
        return error(OAuth2ErrorCodes.INVALID_GRANT, "The subject token or its grant is not valid");
    }

    /** 비밀로 인증한 {@code svc-mcp}만 통과한다. client_id만 밝힌 public client는 이름이 같아도 거절한다. */
    private static RegisteredClient caller(Authentication authentication) {
        if (!(authentication instanceof OAuth2ClientAuthenticationToken client) || !client.isAuthenticated()
                || client.getRegisteredClient() == null) {
            throw error(OAuth2ErrorCodes.INVALID_CLIENT, "Client authentication is required");
        }
        var registered = client.getRegisteredClient();
        if (ClientAuthenticationMethod.NONE.equals(client.getClientAuthenticationMethod())
                || !ServiceClients.MCP.equals(registered.getClientId())
                || !registered.getAuthorizationGrantTypes().contains(AuthorizationGrantType.TOKEN_EXCHANGE)) {
            throw error(OAuth2ErrorCodes.UNAUTHORIZED_CLIENT, "The client may not exchange tokens");
        }
        return registered;
    }

    /** 감사를 저장하지 못해도 거절은 그대로다(Q8). */
    private void recordDenial(Jwt mcpToken, Reason reason) {
        var actor = TokenKind.MCP.actor(mcpToken);
        try {
            audit.record(new AuthAudit.Event(AuthAudit.Type.POLICY_DENIED, actor.memberId(), actor.clientId(),
                    actor.connectionId(), actor.delegationId(), reason.name()));
        } catch (RuntimeException e) {
            log.error("거절 감사를 저장하지 못했다: reason={}, delegationId={}", reason, actor.delegationId(), e);
        }
    }
}
