package io.agentiam.auth.contract;

import java.util.Set;
import java.util.UUID;

/**
 * 위임의 상태를 바꾸는 유일한 길. 상태와 감사를 함께 저장한다.
 *
 * <p>모든 메서드는 부른 쪽의 트랜잭션에 참여하고, 없으면 새로 시작한다. 예외를 던지면 그 트랜잭션은 롤백된다.
 */
public interface DelegationLifecycle {

    /** @param delegationId 연결 하나에 하나뿐이다(Q4) */
    record Created(UUID connectionId, UUID delegationId) {
    }

    /** 정지되었거나 없는 계정이다. */
    class AccountNotActiveException extends RuntimeException {

        public AccountNotActiveException(UUID memberId) {
            super("ACTIVE 계정이 아니다: " + memberId);
        }
    }

    /**
     * 회원이 동의한 때 연결, 위임, scope, grant binding, 감사를 만든다(R03). 만료는 설정값
     * {@code agent-iam.ttl.delegation}을 DB 시각에 더한다. 부르기 전에 같은 트랜잭션에서
     * {@code oauth2_authorization} 행을 저장해야 하므로, 트랜잭션 없이 부르면 예외를 던진다.
     *
     * @param registeredClientId {@code oauth2_registered_client.id}. 공개 client_id가 아니다
     * @param scopes 회원이 승인한 scope. 비어 있을 수 없다
     * @throws AccountNotActiveException 계정이 ACTIVE가 아닐 때
     */
    Created create(UUID memberId, String registeredClientId, String oauthAuthorizationId, Set<String> scopes);

    /**
     * 위임과 연결을 함께 끝낸다(R12). 이미 끝났거나 없으면 아무것도 바꾸지 않는다(Q15). 소유자는 확인하지 않으므로
     * 부르는 쪽이 먼저 확인한다. 소유자는 바뀌지 않아 미리 읽어도 된다.
     *
     * @return 이 호출이 끝냈으면 참
     */
    boolean end(UUID delegationId, EndReason reason);

    /**
     * 계정을 정지하고 그 회원의 ACTIVE 위임을 모두 끝낸다(R13).
     *
     * @return 이 호출이 정지했으면 참. 이미 정지되었거나 없으면 거짓
     */
    boolean disableAccount(UUID memberId);

    /**
     * 정지를 푼다. 끝난 위임은 되살리지 않는다.
     *
     * @return 이 호출이 풀었으면 참
     */
    boolean enableAccount(UUID memberId);
}
