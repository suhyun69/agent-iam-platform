package io.agentiam.security;

import java.util.Arrays;
import java.util.Optional;

/** 토큰의 {@code principal_type} claim. */
public enum PrincipalType {
    /** 회원이 웹에서 직접 부른다. */
    MEMBER("member"),
    /** 외부 MCP client가 회원의 위임으로 부른다. */
    DELEGATED_CONNECTION("delegated_connection"),
    /** 서비스가 자기 자신으로 부른다. 회원이 없다. */
    SERVICE("service");

    private final String claim;

    PrincipalType(String claim) {
        this.claim = claim;
    }

    public String claim() {
        return claim;
    }

    public static Optional<PrincipalType> fromClaim(String claim) {
        return Arrays.stream(values()).filter(type -> type.claim.equals(claim)).findFirst();
    }
}
