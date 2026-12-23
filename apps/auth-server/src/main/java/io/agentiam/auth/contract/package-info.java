/**
 * Auth 안의 작업들이 서로 부르는 계약. 다른 패키지의 구현 클래스를 직접 쓰지 않고 여기 있는 인터페이스만 쓴다.
 *
 * <p>행을 잠그는 순서는 모두 같다: oauth2_authorization → accounts → connections → delegations.
 */
package io.agentiam.auth.contract;
