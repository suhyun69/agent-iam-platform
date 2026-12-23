package io.agentiam.auth.oauth;

import io.agentiam.auth.contract.AuthAudit;
import io.agentiam.auth.contract.DelegationLifecycle;
import io.agentiam.auth.contract.DelegationLifecycle.AccountNotActiveException;
import io.agentiam.auth.contract.LoginSessions;
import io.agentiam.tla.TlaAction;
import java.util.UUID;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationException;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationConsentAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationConsentAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.stereotype.Component;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * 동의 화면의 답을 처리한다. 동의하면 code, 연결, 위임, grant binding을 한 트랜잭션에 저장한다(R03).
 * 커밋하기 전에 실패하면 code도 남지 않는다.
 */
@Component
class ConsentDecision {

    private final AuthorizationStore store;
    private final DelegationLifecycle lifecycle;
    private final LoginSessions logins;
    private final AuthAudit audit;
    private final TransactionTemplate transaction;
    private final OAuth2AuthorizationConsentAuthenticationProvider library;

    ConsentDecision(AuthorizationStore store, RegisteredClientRepository clients, DelegationLifecycle lifecycle,
            LoginSessions logins, AuthAudit audit, OAuth2AuthorizationConsentService consents,
            TransactionTemplate transaction) {
        this.store = store;
        this.lifecycle = lifecycle;
        this.logins = logins;
        this.audit = audit;
        this.transaction = transaction;
        this.library = new OAuth2AuthorizationConsentAuthenticationProvider(clients, store, consents);
    }

    @TlaAction({"R03.Consent", "R03.Abort"})
    Authentication authenticate(Authentication authentication) {
        var answer = (OAuth2AuthorizationConsentAuthenticationToken) authentication;
        return CommittedOutcome.in(transaction, () -> {
            // 두 번 누른 동의는 여기서 줄을 선다. 뒤의 것은 state가 사라져 거절된다.
            var asked = store.lockByState(answer.getState()).orElse(null);
            OAuth2AuthorizationCodeRequestAuthenticationToken approved;
            try {
                approved = (OAuth2AuthorizationCodeRequestAuthenticationToken) library.authenticate(answer);
            } catch (OAuth2AuthorizationCodeRequestAuthenticationException e) {
                if (asked == null || !e.getError().getErrorCode().equals(OAuth2ErrorCodes.ACCESS_DENIED)) {
                    throw e;
                }
                // 라이브러리가 authorization을 지웠다. 감사와 함께 커밋한다.
                audit.record(new AuthAudit.Event(AuthAudit.Type.CONSENT_DENIED,
                        UUID.fromString(asked.getPrincipalName()), answer.getClientId(), null, null, null));
                return CommittedOutcome.rejected(e);
            }
            grant(approved, asked, (Authentication) answer.getPrincipal());
            return CommittedOutcome.issued(approved);
        });
    }

    private void grant(OAuth2AuthorizationCodeRequestAuthenticationToken approved, OAuth2Authorization asked,
            Authentication login) {
        var member = UUID.fromString(asked.getPrincipalName());
        try {
            // 정지 전의 session으로는 동의할 수 없다(R13). 계정을 잠근 채 위임을 만들므로 그사이에 정지되지 않는다.
            if (!logins.lockIfAccepted(login)) {
                throw new AccountNotActiveException(member);
            }
            if (!approved.getClientId().equals(OAuthClients.WEB)) {
                lifecycle.create(member, asked.getRegisteredClientId(), asked.getId(), approved.getScopes());
            }
        } catch (AccountNotActiveException e) {
            // 로그인한 뒤에 정지되었다. 여기서 던지면 방금 저장한 code도 롤백된다.
            throw AuthorizationRequestRules.redirected(OAuth2ErrorCodes.ACCESS_DENIED, "account", approved);
        }
    }
}
