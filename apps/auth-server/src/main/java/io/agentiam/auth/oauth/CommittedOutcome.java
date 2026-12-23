package io.agentiam.auth.oauth;

import java.util.function.Supplier;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * 거절하면서도 DB에 남길 것이 있는 결과. 트랜잭션 안에서 예외를 던지면 재사용으로 끝낸 위임까지 롤백되므로,
 * 거절을 값으로 돌려주고 커밋한 뒤에 던진다.
 */
record CommittedOutcome(Authentication issued, OAuth2AuthenticationException rejection) {

    static CommittedOutcome issued(Authentication issued) {
        return new CommittedOutcome(issued, null);
    }

    static CommittedOutcome rejected(OAuth2AuthenticationException rejection) {
        return new CommittedOutcome(null, rejection);
    }

    static CommittedOutcome invalidGrant() {
        return rejected(new OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_GRANT));
    }

    static Authentication in(TransactionTemplate transaction, Supplier<CommittedOutcome> work) {
        var outcome = transaction.execute(status -> work.get());
        if (outcome.rejection() != null) {
            throw outcome.rejection();
        }
        return outcome.issued();
    }
}
