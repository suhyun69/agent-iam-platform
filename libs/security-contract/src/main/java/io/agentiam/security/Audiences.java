package io.agentiam.security;

/** 고정된 audience. MCP의 audience는 공개 주소라서 설정값 {@code agent-iam.mcp-resource}를 쓴다. */
public final class Audiences {

    public static final String MEMBER_API = "urn:service:member-api";
    public static final String AUTH_SERVER = "urn:service:auth-server";

    private Audiences() {
    }
}
