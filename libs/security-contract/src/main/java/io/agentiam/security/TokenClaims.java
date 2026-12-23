package io.agentiam.security;

import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import org.springframework.security.oauth2.jwt.Jwt;

/** 표준 claim 외에 우리가 쓰는 claim의 이름. 종류마다 필요한 claim은 {@link TokenKind}에 있다. */
public final class TokenClaims {

    public static final String PRINCIPAL_TYPE = "principal_type";
    /** 토큰을 받은 OAuth client. 내부 토큰에서는 교환한 서비스다. */
    public static final String CLIENT_ID = "client_id";
    /** 내부 토큰에만 있다. 회원이 연결한 원래 client다. */
    public static final String ORIGIN_CLIENT_ID = "origin_client_id";
    public static final String CONNECTION_ID = "connection_id";
    public static final String DELEGATION_ID = "delegation_id";
    /** 공백으로 나눈 문자열이다. 배열로 넣지 않는다. */
    public static final String SCOPE = "scope";
    /** RFC 8693의 실제 호출자. 내부 토큰에서 {@code {"sub": "svc-mcp"}}다. */
    public static final String ACT = "act";
    /** 인증된 agent가 있을 때만 쓴다. MVP의 토큰에 있으면 거절한다. */
    public static final String AGENT_ID = "agent_id";

    private TokenClaims() {
    }

    public static Set<String> scopes(Jwt jwt) {
        return jwt.getClaims().get(SCOPE) instanceof String scope && !scope.isBlank()
                ? new LinkedHashSet<>(List.of(scope.trim().split(" +")))
                : Set.of();
    }
}
