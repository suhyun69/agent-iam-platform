package io.agentiam.auth.oauth;

import io.agentiam.auth.contract.DelegationGuard;
import io.agentiam.auth.contract.DelegationGuard.Locked;
import io.agentiam.auth.contract.DelegationLifecycle;
import io.agentiam.auth.contract.EndReason;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.Map;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.stereotype.Component;

/** 토큰을 내줄 근거(위임이나 계정)를 확인하고 끝낸다. 모두 부른 쪽의 트랜잭션 안에서 일한다. */
@Component
class Grants {

    private final DelegationGuard guard;
    private final DelegationLifecycle lifecycle;
    private final OAuthClients clients;
    private final JdbcClient jdbc;

    Grants(DelegationGuard guard, DelegationLifecycle lifecycle, OAuthClients clients, JdbcClient jdbc) {
        this.guard = guard;
        this.lifecycle = lifecycle;
        this.clients = clients;
        this.jdbc = jdbc;
    }

    /** 유효한 위임을 잡아 둔다. 커밋할 때까지 철회, 정지, 만료 처리는 기다린다(R11). */
    Locked requireDelegation(String authorizationId, RegisteredClient client) {
        return guard.lockByAuthorization(authorizationId)
                .filter(Locked::valid)
                .filter(grant -> grant.clientId().equals(client.getClientId()))
                .orElseThrow(() -> new OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_GRANT));
    }

    /** 이 client의 위임일 때만 끝낸다. 남의 토큰으로는 아무것도 바꾸지 못한다. */
    void end(String authorizationId, String clientId, EndReason reason) {
        guard.lockByAuthorization(authorizationId)
                .filter(grant -> grant.clientId().equals(clientId))
                .ifPresent(grant -> lifecycle.end(grant.delegationId(), reason));
    }

    /** ACTIVE 계정을 잡아 둔다. 위임이 없는 웹 client가 쓴다. */
    boolean lockActiveAccount(UUID memberId) {
        return jdbc.sql("SELECT status FROM accounts WHERE member_id = ? FOR NO KEY UPDATE")
                .param(memberId).query(String.class).optional().filter("ACTIVE"::equals).isPresent();
    }

    Instant now() {
        return jdbc.sql("SELECT clock_timestamp()").query(OffsetDateTime.class).single().toInstant();
    }

    /**
     * 토큰 요청의 {@code resource}. 동의받은 대상은 authorize에서 이미 정해졌으므로 없으면 그대로 두고, 다르면 거절한다.
     */
    void requireSameResource(Map<String, Object> parameters, RegisteredClient client) {
        var resource = parameters.get(AuthorizationRequestRules.RESOURCE);
        if (resource != null && !resource.equals(clients.resource(client))) {
            throw new OAuth2AuthenticationException(AuthorizationRequestRules.INVALID_TARGET);
        }
    }

    /** 브라우저 session처럼 client가 아닌 신원으로 온 요청을 거절한다. */
    static RegisteredClient clientOf(Object principal) {
        if (principal instanceof OAuth2ClientAuthenticationToken client && client.isAuthenticated()
                && client.getRegisteredClient() != null) {
            return client.getRegisteredClient();
        }
        throw new OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_CLIENT);
    }

    static RegisteredClient clientOf(Authentication request) {
        return clientOf(request.getPrincipal());
    }
}
