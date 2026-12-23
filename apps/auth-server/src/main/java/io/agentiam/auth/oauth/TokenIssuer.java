package io.agentiam.auth.oauth;

import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import io.agentiam.auth.contract.LoginSessions;
import io.agentiam.security.Audiences;
import io.agentiam.security.TokenClaims;
import io.agentiam.security.TokenKind;
import java.security.Principal;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import org.springframework.security.core.Authentication;
import org.springframework.security.crypto.keygen.Base64StringKeyGenerator;
import org.springframework.security.crypto.keygen.StringKeyGenerator;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.OAuth2RefreshToken;
import org.springframework.security.oauth2.core.OAuth2Token;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.security.oauth2.server.authorization.token.JwtGenerator;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenGenerator;
import org.springframework.stereotype.Component;

/**
 * 모든 토큰의 claim과 만료를 정하는 한 곳. 위임이나 계정을 잠그고 확인한 값으로만 채우므로, 이 확인을 거치지 않고는
 * 회원의 토큰이 나오지 않는다. 부른 쪽의 트랜잭션이 발급을 저장하고 커밋한다.
 */
@Component
class TokenIssuer {

    private final Grants grants;
    private final LoginSessions logins;
    private final OAuthProperties properties;
    private final JwtGenerator accessTokens;
    private final StringKeyGenerator refreshTokens =
            new Base64StringKeyGenerator(Base64.getUrlEncoder().withoutPadding(), 96);

    TokenIssuer(Grants grants, LoginSessions logins, OAuthProperties properties, JWKSource<SecurityContext> keys) {
        this.grants = grants;
        this.logins = logins;
        this.properties = properties;
        this.accessTokens = new JwtGenerator(new NimbusJwtEncoder(keys));
        this.accessTokens.setJwtCustomizer(this::fill);
    }

    /** bean으로 만들지 않는다. 다른 grant가 이 규칙을 모르고 쓰지 않게 한다. */
    OAuth2TokenGenerator<OAuth2Token> generator() {
        return context -> OAuth2TokenType.REFRESH_TOKEN.equals(context.getTokenType())
                ? refreshToken(context) : accessTokens.generate(context);
    }

    /** 라이브러리의 생성기는 public client에 refresh token을 주지 않는다(Q2). */
    private OAuth2RefreshToken refreshToken(OAuth2TokenContext context) {
        var grant = grants.requireDelegation(authorization(context).getId(), context.getRegisteredClient());
        return new OAuth2RefreshToken(refreshTokens.generateKey(), grant.checkedAt(), grant.expiresAt());
    }

    private void fill(JwtEncodingContext context) {
        var client = context.getRegisteredClient();
        var grantType = context.getAuthorizationGrantType();
        if (AuthorizationGrantType.CLIENT_CREDENTIALS.equals(grantType)) {
            requireScopes(context, OAuthClients.serviceScopes(client));
            fill(context, TokenKind.SERVICE, client.getClientId(), Audiences.AUTH_SERVER, grants.now(), Instant.MAX);
        } else if (!Set.of(AuthorizationGrantType.AUTHORIZATION_CODE, AuthorizationGrantType.REFRESH_TOKEN)
                .contains(grantType)) {
            throw new OAuth2AuthenticationException(OAuth2ErrorCodes.UNSUPPORTED_GRANT_TYPE);
        } else if (OAuthClients.isWeb(client)) {
            // 웹 토큰에는 위임이 없다. 정지 전에 받은 code를 정지가 풀린 뒤에 쓰지 못하게 로그인도 확인한다(R13).
            var member = authorization(context).getPrincipalName();
            if (!(authorization(context).getAttribute(Principal.class.getName()) instanceof Authentication login)
                    || !logins.lockIfAccepted(login)) {
                throw new OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_GRANT);
            }
            requireScopes(context, client.getScopes());
            fill(context, TokenKind.WEB, member, properties.memberResource(), grants.now(), Instant.MAX);
        } else {
            var grant = grants.requireDelegation(authorization(context).getId(), client);
            requireScopes(context, grant.scopes());
            fill(context, TokenKind.MCP, grant.memberId().toString(), properties.mcpResource(),
                    grant.checkedAt(), grant.expiresAt());
            context.getClaims()
                    .claim(TokenClaims.CONNECTION_ID, grant.connectionId().toString())
                    .claim(TokenClaims.DELEGATION_ID, grant.delegationId().toString());
        }
    }

    private static void fill(JwtEncodingContext context, TokenKind kind, String subject, String audience,
            Instant issuedAt, Instant notAfter) {
        var client = context.getRegisteredClient();
        var expiresAt = issuedAt.plus(client.getTokenSettings().getAccessTokenTimeToLive());
        context.getClaims()
                .subject(subject)
                .audience(new ArrayList<>(List.of(audience))) // 저장한 claim을 다시 읽으려면 이 타입이어야 한다
                .issuedAt(issuedAt).notBefore(issuedAt)
                .expiresAt(expiresAt.isAfter(notAfter) ? notAfter : expiresAt)
                .claim(TokenClaims.PRINCIPAL_TYPE, kind.principalType().claim())
                .claim(TokenClaims.CLIENT_ID, client.getClientId())
                .claim(TokenClaims.SCOPE, String.join(" ", new TreeSet<>(context.getAuthorizedScopes())));
    }

    private static void requireScopes(OAuth2TokenContext context, Set<String> allowed) {
        if (context.getAuthorizedScopes().isEmpty() || !allowed.containsAll(context.getAuthorizedScopes())) {
            throw new OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_SCOPE);
        }
    }

    private static OAuth2Authorization authorization(OAuth2TokenContext context) {
        var authorization = context.getAuthorization();
        if (authorization == null) {
            throw new IllegalStateException("authorization 없이 회원의 토큰을 발급할 수 없다");
        }
        return authorization;
    }
}
