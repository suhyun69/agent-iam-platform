package io.agentiam.api;

/** 인가를 확인하는 단위. 필요한 scope는 하나다. */
public enum Action {
    PROFILE_READ("member:read"),
    PROFILE_UPDATE("member:profile:update");

    private final String requiredScope;

    Action(String requiredScope) {
        this.requiredScope = requiredScope;
    }

    public String requiredScope() {
        return requiredScope;
    }
}
