package io.agentiam.security;

import java.util.Set;

/** 위임할 수 있는 scope 전부. */
public final class Scopes {

    public static final String MEMBER_READ = "member:read";
    public static final String MEMBER_PROFILE_UPDATE = "member:profile:update";

    public static final Set<String> ALL = Set.of(MEMBER_READ, MEMBER_PROFILE_UPDATE);

    /** 서비스 토큰의 scope. 회원이 위임할 수 없다. */
    public static final String POLICY_CHECK = "policy:check";
    public static final String DELEGATION_READ = "delegation:read";

    private Scopes() {
    }
}
