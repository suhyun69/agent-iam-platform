package io.agentiam.mcp.security;

import io.agentiam.security.ActorContext;
import io.agentiam.security.TokenKind;
import io.agentiam.tla.TlaVariable;
import io.modelcontextprotocol.common.McpTransportContext;
import java.util.Map;
import org.springframework.security.oauth2.jwt.Jwt;

/**
 * HTTP 요청 하나를 보낸 쪽. 그 요청의 검증된 토큰에서만 만들고, 요청의 transport context에 담아 도구에 직접 넘긴다.
 * session, 정적 변수, ThreadLocal에 두지 않는다(R02).
 *
 * @param token 토큰 교환에만 쓴다. Member API로 보내지 않는다
 */
@TlaVariable("R02.token")
public record McpCaller(ActorContext actor, Jwt token) {

    private static final String KEY = McpCaller.class.getName();

    static McpCaller of(Jwt token) {
        return new McpCaller(TokenKind.MCP.actor(token), token);
    }

    McpTransportContext toContext() {
        return McpTransportContext.create(Map.of(KEY, this));
    }

    public static McpCaller from(McpTransportContext context) {
        if (context.get(KEY) instanceof McpCaller caller) {
            return caller;
        }
        throw new IllegalStateException("요청에 신원이 없다");
    }

    @Override
    public String toString() {
        return "McpCaller[tokenId=" + actor.tokenId() + "]";
    }
}
