package io.agentiam.auth.oauth;

import io.agentiam.auth.contract.LoginSessions;
import java.security.Principal;
import java.util.Optional;
import org.springframework.jdbc.core.JdbcOperations;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.server.authorization.JdbcOAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * {@code oauth2_authorization}. code와 refresh token을 쓰기 전에 그 행을 잠가, 같은 것을 함께 쓰려는 요청을 줄 세운다.
 *
 * <p>잠금 순서는 어디서나 authorization → 계정 → 연결 → 위임이다.
 */
class AuthorizationStore extends JdbcOAuth2AuthorizationService {

    private final TransactionTemplate transaction;

    AuthorizationStore(JdbcOperations jdbc, RegisteredClientRepository clients, TransactionTemplate transaction) {
        super(jdbc, clients);
        this.transaction = transaction;
    }

    /**
     * 라이브러리는 행을 읽는 도중에 client를 또 조회한다. 트랜잭션이 없으면 연결을 하나 쥔 채 하나를 더 기다려,
     * 동시 요청이 연결 풀 크기만큼만 와도 서로 막힌다.
     */
    @Override
    public OAuth2Authorization findById(String id) {
        return transaction.execute(status -> super.findById(id));
    }

    /** {@link #findById}와 같다. */
    @Override
    public OAuth2Authorization findByToken(String token, OAuth2TokenType tokenType) {
        return transaction.execute(status -> super.findByToken(token, tokenType));
    }

    /** 서비스 토큰은 다시 찾을 일이 없으므로 저장하지 않는다. */
    @Override
    public void save(OAuth2Authorization authorization) {
        if (!AuthorizationGrantType.CLIENT_CREDENTIALS.equals(authorization.getAuthorizationGrantType())) {
            super.save(withPlainPrincipal(authorization));
        }
    }

    Optional<OAuth2Authorization> lockByState(String state) {
        return lock("state", state);
    }

    Optional<OAuth2Authorization> lockByCode(String code) {
        return lock("authorization_code_value", code);
    }

    Optional<OAuth2Authorization> lockByRefreshToken(String refreshToken) {
        return lock("refresh_token_value", refreshToken);
    }

    Optional<OAuth2Authorization> lockById(String id) {
        return lock("id", id);
    }

    /** 잠금을 얻은 뒤에 다시 읽는다. 기다리는 동안 앞선 요청이 바꾼 값을 본다. */
    private Optional<OAuth2Authorization> lock(String column, String value) {
        return getJdbcOperations()
                .queryForList("SELECT id FROM oauth2_authorization WHERE " + column + " = ? FOR UPDATE",
                        String.class, value)
                .stream().findFirst().map(this::findById);
    }

    /** 로그인 방식이 바뀌어도 저장된 행을 읽을 수 있게 회원 ID와 로그인 세대만 남긴다. */
    private static OAuth2Authorization withPlainPrincipal(OAuth2Authorization authorization) {
        var key = Principal.class.getName();
        if (!(authorization.getAttribute(key) instanceof Authentication principal)) {
            return authorization;
        }
        return OAuth2Authorization.from(authorization)
                .attribute(key, UsernamePasswordAuthenticationToken.authenticated(
                        principal.getName(), null, LoginSessions.generationOf(principal)))
                .build();
    }
}
