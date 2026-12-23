package io.agentiam.auth.contract;

/** 위임이 끝난 이유. {@code delegations.end_reason}과 감사의 {@code reason_code}에 이름 그대로 남는다. */
public enum EndReason {
    /** 회원이 위임을 철회했다. */
    MEMBER_REVOKED(Status.REVOKED),
    /** 회원이 연결을 해제했다. */
    CONNECTION_DISCONNECTED(Status.REVOKED),
    /** client가 {@code /oauth2/revoke}를 불렀다(Q6). */
    CLIENT_REVOKED(Status.REVOKED),
    /** 이미 쓴 authorization code가 다시 왔다(R19). */
    CODE_REUSED(Status.REVOKED),
    /** 이미 쓴 refresh token이 다시 왔다(R19). */
    REFRESH_TOKEN_REUSED(Status.REVOKED),
    /** 계정이 정지되었다(R13). */
    ACCOUNT_DISABLED(Status.REVOKED),
    /** 위임의 기한이 지났다(R10). */
    EXPIRED(Status.EXPIRED),
    /** 토큰을 받지 않은 채 code가 만료되었다(R20). */
    NEVER_COMPLETED(Status.EXPIRED);

    /** 끝난 위임의 상태. */
    public enum Status {
        REVOKED, EXPIRED
    }

    private final Status status;

    EndReason(Status status) {
        this.status = status;
    }

    public Status status() {
        return status;
    }
}
