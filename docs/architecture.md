# 구조

원문은 `docs/agent-iam-architecture-v0.1.md`다. 자세한 표와 흐름은 옮기지 않고 해당 절을 가리킨다.

## 원문에서 정해진 것

- 서비스: 서로 독립 실행하는 Spring Boot 앱 4개 (§2)
  - `gateway`(8080): 유일한 외부 진입점. 라우팅, 토큰 기본 검증, rate limit
  - `auth-server`(8081): 계정, 자격증명, OAuth, 연결, 위임, 인가 결정, 인증 감사
  - `member-api`(8082): 프로필, 멱등 처리, 업무 감사
  - `mcp-server`(8083): Streamable HTTP MCP, 도구, 내부 토큰 교환. DB가 없다
- 언어와 프레임워크: Java 21, Spring Boot, Gradle Kotlin DSL monorepo. gateway는 Spring Cloud Gateway WebFlux, auth-server는 Spring Security Authorization Server, mcp-server는 Spring AI MCP Server WebMVC (§2, §3)
- 사용할 수 있는 저장소와 메시징: PostgreSQL 하나를 `iam`과 `member` schema로 나누고 role도 나눈다. 캐시와 메시지 브로커는 쓰지 않는다. Kafka, Kubernetes, Redis는 필수로 만들지 않는다 (§0, §1)

## 정한 것

| 항목 | 결정 | 이유 |
|---|---|---|
| 데이터 소유 | Auth가 계정과 위임, Member가 프로필을 소유한다. schema를 넘는 JOIN과 FK는 금지 | 도메인 경계를 지킨다 (ADR-02, ADR-08) |
| 토큰 | 외부 MCP 토큰을 Member API에 넘기지 않고 RFC 8693으로 교환한다 | audience를 나눈다 (ADR-04) |
| 인가 위치 | Member API가 요청마다 Auth에 온라인으로 확인한다 | JWT만으로는 바로 철회할 수 없다 (ADR-06) |
| 트랜잭션 경계 | Auth 안의 위임 변경과 감사, Member 안의 변경과 멱등 결과와 감사를 각각 한 트랜잭션으로 묶는다. 두 서비스를 묶는 트랜잭션은 없다 | 분산 조정 없이 각자 일관성을 지킨다 (§5, §10) |
| 코드 공유 | 앱끼리 의존하지 않고 `libs/`와 `contracts/`만 공유한다 | 독립 배포를 유지한다 (§3) |
| client 등록 | 미리 등록한 client와 정확한 redirect URI만 받는다 | 공개 동적 등록은 MVP 밖이다 (§0, §6) |
| 식별 단위 | 일반 MCP client는 연결까지만 식별한다 | agent의 정체를 보증할 증거가 없다 (ADR-05) |
| A1. 위임 정보 조회 | Auth에 `svc-mcp`만 부르는 내부 조회 API를 둔다. `whoami`와 `list_my_delegated_permissions`가 쓰며, 네 도구 모두 유효한 위임일 때만 응답한다 | 토큰 claim은 발급 뒤의 철회를 반영하지 못한다 |
| A2. 인스턴스와 rate limit | 앱마다 하나씩 두고 gateway 메모리에서 센다. 한도 값은 P5에서 정한다 | Redis가 필요 없다. 재시작하면 초기화되므로 보안 규칙의 근거로 쓰지 않는다. DB 규칙은 인스턴스가 여러 개여도 지켜지게 만든다 |
| A3. session | 로그인과 MCP session을 서버 메모리에 둔다. host가 지원하면 MCP는 session 없는 방식을 먼저 쓴다 | 다시 로그인하거나 초기화하면 복구된다 |
| A4. 서비스 인증 | MCP와 Member가 서로 다른 client로 Auth에 인증한다. 개발은 secret, 운영은 `private_key_jwt`를 쓴다 | 토큰 교환과 인가 확인이 같은 방식을 쓴다. 허용 목록도 서비스마다 나눈다 |
| A5. DB 접근 | Spring JDBC와 Flyway | SQL, 잠금, 트랜잭션이 드러나 명세의 액션과 대응시키기 쉽다 |
| A6. 호환성 확인 | `docs/plan.md` 0단계의 첫 작업으로 하고, 대상 host는 Claude다. 결과가 다르면 요구사항과 명세를 먼저 고친다 | 1~3단계에는 코드를 쓰지 않는다. 결과에 달린 것은 refresh(R11)와 MCP session(A3)이다 |

A1~A6은 사용자가 2026-12-23에 정했다.

## 정하지 않은 것

- Q21. 화면 없이 API만 쓰는 웹 client가 CSRF 토큰을 얻는 방법. 웹 화면을 만들 때 정하기로 했다(사용자, 2026-12-23). 지금은 로그인 화면의 값을 쓴다.
