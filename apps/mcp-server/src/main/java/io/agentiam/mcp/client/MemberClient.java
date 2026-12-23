package io.agentiam.mcp.client;

import io.agentiam.api.ApiHeaders;
import io.agentiam.api.ErrorCode;
import io.agentiam.api.ProfileResponse;
import io.agentiam.api.UpdateProfileRequest;
import io.agentiam.security.ActorContext;
import io.agentiam.security.Scopes;
import java.util.function.Consumer;
import org.springframework.http.HttpMethod;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;

/** Member API의 {@code /internal/v1}. 부를 때마다 필요한 scope 하나로 토큰을 교환하고 한 번만 쓴다. */
@Component
public class MemberClient {

    private final BackendHttp http;
    private final AuthTokens tokens;
    private final String url;

    MemberClient(BackendHttp http, AuthTokens tokens, McpProperties properties) {
        this.http = http;
        this.tokens = tokens;
        this.url = properties.memberUrl() + "/internal/v1/me";
    }

    /** @param mcpToken {@code actor}를 꺼낸 그 토큰. Auth에만 보낸다 */
    public ProfileResponse read(ActorContext actor, Jwt mcpToken) {
        return call(actor, tokens.exchange(mcpToken, Scopes.MEMBER_READ), HttpMethod.GET, url, null, more -> { });
    }

    /** @param mcpToken {@code actor}를 꺼낸 그 토큰. Auth에만 보낸다 */
    public ProfileResponse rename(ActorContext actor, Jwt mcpToken, String displayName, String idempotencyKey) {
        return call(actor, tokens.exchange(mcpToken, Scopes.MEMBER_PROFILE_UPDATE), HttpMethod.PATCH, url + "/profile",
                new UpdateProfileRequest(displayName),
                more -> more.header(ApiHeaders.IDEMPOTENCY_KEY, idempotencyKey));
    }

    private ProfileResponse call(ActorContext actor, String token, HttpMethod method, String uri, Object body,
            Consumer<RestClient.RequestBodySpec> more) {
        BackendHttp.Reply reply;
        try {
            reply = http.send(method, uri, token, body, more);
        } catch (RestClientException e) {
            // 요청이 닿았는지 모른다. 변경하지 않았다는 뜻의 코드를 쓰지 않는다.
            throw new BackendException(ErrorCode.INTERNAL_ERROR, "Member: " + BackendException.kinds(e));
        }
        var profile = reply.value(ProfileResponse.class);
        if (profile.isPresent()) {
            return verified(profile.get(), actor);
        }
        throw new BackendException(code(reply), "Member: HTTP " + reply.status());
    }

    private static ErrorCode code(BackendHttp.Reply reply) {
        return reply.error().filter(code -> switch (code) {
            case INVALID_REQUEST, INSUFFICIENT_SCOPE, ACCESS_DENIED, IDEMPOTENCY_KEY_REUSED, POLICY_UNAVAILABLE,
                    COMMIT_DEADLINE_EXCEEDED -> true;
            // 내부 토큰이나 경로가 잘못된 것이다. 회원의 토큰이 잘못되었다고 알리지 않는다.
            case UNAUTHENTICATED, NOT_FOUND, RATE_LIMITED, INTERNAL_ERROR -> false;
        }).orElse(ErrorCode.INTERNAL_ERROR);
    }

    private static ProfileResponse verified(ProfileResponse profile, ActorContext actor) {
        if (!actor.memberId().equals(profile.memberId()) || profile.displayName() == null
                || profile.updatedAt() == null) {
            throw new BackendException(ErrorCode.INTERNAL_ERROR, "Member: 응답이 토큰이나 계약과 다르다");
        }
        return profile;
    }
}
