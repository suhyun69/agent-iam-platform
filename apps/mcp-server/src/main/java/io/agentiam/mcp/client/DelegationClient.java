package io.agentiam.mcp.client;

import io.agentiam.api.DelegationLookupRequest;
import io.agentiam.api.DelegationView;
import io.agentiam.api.ErrorCode;
import io.agentiam.security.ActorContext;
import org.springframework.http.HttpMethod;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClientException;

/** Auth의 {@code POST /internal/v1/delegations/lookup}. 유효한 위임일 때만 답이 온다(A1). */
@Component
public class DelegationClient {

    private final BackendHttp http;
    private final AuthTokens tokens;
    private final String url;

    DelegationClient(BackendHttp http, AuthTokens tokens, McpProperties properties) {
        this.http = http;
        this.tokens = tokens;
        this.url = properties.authUrl() + "/internal/v1/delegations/lookup";
    }

    /** 토큰의 네 값을 모두 보내 Auth가 DB 기록과 대조하게 한다(R02). */
    public DelegationView lookup(ActorContext actor) {
        var request = new DelegationLookupRequest(
                actor.memberId(), actor.clientId(), actor.connectionId(), actor.delegationId());
        var token = tokens.service();
        BackendHttp.Reply reply;
        try {
            reply = http.send(HttpMethod.POST, url, token, request, more -> { });
        } catch (RestClientException e) {
            throw new BackendException(ErrorCode.POLICY_UNAVAILABLE, "위임 조회: " + BackendException.kinds(e));
        }
        var view = reply.value(DelegationView.class);
        if (view.isPresent()) {
            return verified(view.get(), actor);
        }
        if (reply.status() == 401) {
            // Auth의 서명 키가 바뀌었을 수 있다. 이 요청은 실패하고 다음 요청이 새 토큰을 받게 한다.
            tokens.discardService();
        }
        throw new BackendException(code(reply), "위임 조회: HTTP " + reply.status());
    }

    private static ErrorCode code(BackendHttp.Reply reply) {
        if (reply.error().filter(ErrorCode.ACCESS_DENIED::equals).isPresent()) {
            return ErrorCode.ACCESS_DENIED;
        }
        // 401이 아닌 4xx는 이 서버의 요청이 잘못된 것이다. 회원의 권한 문제로 알리지 않는다.
        return reply.status() >= 400 && reply.status() < 500 && reply.status() != 401
                ? ErrorCode.INTERNAL_ERROR : ErrorCode.POLICY_UNAVAILABLE;
    }

    private static DelegationView verified(DelegationView view, ActorContext actor) {
        var same = actor.memberId().equals(view.memberId()) && actor.clientId().equals(view.clientId())
                && actor.connectionId().equals(view.connectionId())
                && actor.delegationId().equals(view.delegationId());
        if (!same || view.agentVerified() || view.clientName() == null || view.scopes() == null
                || view.expiresAt() == null) {
            throw new BackendException(ErrorCode.INTERNAL_ERROR, "위임 조회: 응답이 토큰이나 계약과 다르다");
        }
        return view;
    }
}
