# 구현 계획

범위는 설계서의 P0~P5다. 지킬 규칙은 `docs/requirements.md`의 번호로 적는다. Java 패키지의 뿌리는 `io.agentiam`이다.

경로 줄임말: `auth:x`는 `apps/auth-server`의 `io.agentiam.auth.x` 패키지(하위 포함)를 뜻하며 `src/main/java`와 `src/test/java`를 모두 포함한다. `member:x`, `mcp:x`, `gateway:x`도 같다.

## 단계

| 단계 | 작업 | 방식 |
|---|---|---|
| 0 | 0-1 호환성 확인 → 0-2 모듈 뼈대 → 0-3 공통 계약 | 혼자, 순서대로 |
| 1 | 1-1 위임 상태, 1-2 인가 결정, 1-3 Member API, 1-4 Gateway | 병렬 |
| 2 | 2-1 OAuth 발급, 2-2 토큰 교환, 2-3 계정과 연결 화면, 2-4 MCP 서버 | 병렬 |
| 3 (마지막) | 3-1 통합: 문서, 이름 대응 테스트, 전체 TLC, end-to-end | 혼자 |

0단계가 끝나면 공통 계약을 사용자에게 확인받는다. 단계마다 전체 테스트가 통과해야 다음 단계로 간다.

## 작업

### 0-1 호환성 확인

- 구현할 액션: 없음
- 지킬 규칙: 없음. R04, R11, R19를 라이브러리로 지킬 수 있는지 확인한다
- 고칠 파일: `docs/compatibility.md`. 실험 코드는 저장소 밖에 두고 버린다
- 먼저 끝나야 할 작업: 없음
- 확인할 것
  1. Java 21에서 함께 쓸 Spring Boot, Spring Cloud, Spring AI, Spring Security의 버전 조합
  2. Claude Code가 미리 등록한 public client로 로컬 서버에 연결되는지, MCP 스펙 버전은 무엇인지. 문서에 따르면 `--client-id`와 `--callback-port`를 쓰고 redirect URI는 `http://localhost:<port>/callback`이다. claude.ai는 인터넷에 공개된 서버만 연결하므로 배포 전에는 확인하지 않는다
     - 사용자가 쓰려는 곳은 Claude 데스크톱 앱의 Code 탭이다. 여기서 로컬 서버 등록, 브라우저 로그인, 도구 호출까지 되는지 본다. 앱에서 로그인을 시작할 수 없으면 터미널에서 로그인한 뒤 앱의 새 세션에서 쓸 수 있는지 본다
  3. Authorization Server가 public client에 refresh token을 주고 매번 교체하게 할 수 있는지 (Q2)
  4. 정상 client가 refresh를 동시에 또는 다시 보내는 일이 얼마나 있는지. 문서에 따르면 claude.ai는 만료 5분 전부터 미리 refresh하는데 MCP 토큰의 수명도 5분이다. 옛 refresh token이 다시 오면 위임을 끝내므로(R19) 정상 연결이 끊길 수 있다. 문제가 확인되면 Q5와 Q14를 다시 묻는다
  5. code와 refresh token의 사용을 DB 행 잠금으로 한 번만 처리할 수 있는지 (R04, R11, R19)
  6. 토큰 교환에서 audience, resource, scope, 만료를 바꿀 수 있는지 (R05, R06)
  7. session 없는 MCP를 쓸 수 있는지, 도구 처리 스레드까지 신원이 전달되는지 (A3, R02)
- 참고: https://code.claude.com/docs/en/mcp, https://claude.com/docs/connectors/building/authentication.md
- 완료 조건: 항목마다 실제로 돌린 결과와 고정할 버전을 적었다. 요구사항이나 명세와 다르면 멈추고 묻는다. 3번이 안 되면 Q2의 대안(refresh 없이 1시간)으로 바꾸고 R11, R19, 2-1을 고친다

### 0-2 모듈 뼈대

- 구현할 액션: 없음
- 지킬 규칙: 없음
- 고칠 파일
  - `settings.gradle.kts`, `build.gradle.kts`, `gradle/**`, `gradlew`, `gradlew.bat`, `gradle.properties`, `settings-gradle.lockfile`, `build-logic/**`, `.gitignore`, `.dockerignore`, `.github/workflows/ci.yml`
  - `apps/*/build.gradle.kts`, 앱마다 시작 클래스와 기동 테스트, `application.yml`, `application-local.yml`, `apps/*/Dockerfile`
  - gateway의 `ForwardedHeaderRemover`: 밖에서 온 전달 헤더를 지운다. `trusted-proxies` 설정과 짝이다
  - 모든 모듈의 `gradle.lockfile`
  - `libs/*/build.gradle.kts`, `spec-conformance/build.gradle.kts`, `e2e/build.gradle.kts`
  - `infra/compose.yaml`, `infra/postgres/**` (schema와 role 생성), `infra/check.sh`
- 먼저 끝나야 할 작업: 0-1
- 정할 것: 뒤 단계가 빌드 설정을 고치지 않도록 각 앱의 의존성과 설정 키를 모두 넣는다. 버전은 BOM과 lockfile로 고정한다
- 완료 조건: `./gradlew clean check`가 통과하고, Compose로 앱 4개와 PostgreSQL이 떠서 health가 UP이다. `iam` role로 `member` schema를 읽을 수 없고 그 반대도 같다. CI는 빌드, 테스트, 전체 TLC, 의존성 검사, 이미지 빌드를 돌린다

### 0-3 공통 계약

- 구현할 액션: 없음
- 지킬 규칙: 모든 규칙이 쓰는 이름과 제약을 정한다. R14, R17의 유일 제약과 R12의 연결당 위임 하나 제약은 여기서 DB에 넣는다. 로그의 비밀 노출 금지도 맡는다
- 고칠 파일
  - `libs/tla-annotations/**`: `@TlaAction`, `@TlaVariable`, `@TlaConstant`, `@TlaInvariant`
  - `libs/security-contract/**`: claim 이름, scope, audience, `ActorContext`, JWT 검증(오차 5초)
  - `libs/api-contract/**`: 인가 결정, 위임 조회, 프로필, 오류의 DTO
  - `libs/observability/**`: trace ID, 구조화 로그, 토큰과 비밀번호 가리기
  - `libs/test-support/**`: PostgreSQL 컨테이너, 테스트용 JWT 발급, 시계와 장애 주입 도구
  - `contracts/**`: Member와 IAM의 OpenAPI, MCP 도구 스키마와 필요한 scope
  - `apps/auth-server/src/main/resources/db/migration/**`, `apps/member-api/src/main/resources/db/migration/**`: MVP의 모든 테이블
  - `auth:contract`: Auth 안의 작업이 서로 부르는 인터페이스
  - `auth:audit`의 `JdbcAuthAudit`: 1-1과 1-2가 함께 쓰므로 감사 저장을 미리 만든다
  - gateway의 `reactor.context-propagation`, auth-server의 `ttl.service-token` 설정, 기동 테스트가 공용 DB를 쓰게 하는 수정
- 먼저 끝나야 할 작업: 0-2
- 정할 것: `auth:contract`의 인터페이스
  - `DelegationLifecycle`: 위임 생성, 끝내기(이유 포함), 계정 정지와 해제. 부른 쪽의 트랜잭션에 참여한다
  - `DelegationGuard`: 위임, 연결, 계정 행을 정해진 순서로 잠그고 유효한지 확인한다. 순서는 계정 → 연결 → 위임이다
  - `TokenGrantExtension`: 2-2가 토큰 endpoint에 교환 방식을 끼워 넣는 자리
  - `AuthAudit`: 인증 감사 한 건을 부른 쪽의 트랜잭션에 저장한다
- 완료 조건: 두 schema의 migration이 빈 DB에 적용되고, 유일 제약을 어기는 INSERT가 실패한다. 가리기 테스트가 통과한다. **사용자가 계약을 확인했다**
- 확정: 사용자가 2026-12-23에 계약과 아래 값을 확정했다. 바꾸려면 먼저 묻는다
  - 웹 토큰, authorization code, 서비스 토큰의 수명은 5분이다
  - Member의 인가 확인은 연결 1초, 응답 2초, MCP 서버의 내부 호출은 연결 1초, 응답 10초까지 기다린다
  - gateway의 한도는 분당 300회로 시작하고 운영 값은 P5에서 정한다
  - `agents`, `delegation_constraints`, OAuth 동의 테이블은 만들지 않는다
  - 연결 관리 API는 로그인 session과 CSRF 토큰으로만 부른다

### 1-1 위임 상태

- 구현할 액션
  - R08: Revoke
  - R09: Create, Revoke, MarkExpired
  - R10: MarkExpired
  - R12: Create, End
  - R13: Consent, Disable, Enable
  - R16: Create, Revoke
  - R19: Forget (Q22로 나중에 더했다)
  - R20: Consent, Sweep
- 지킬 규칙: R08, R09, R12, R13, R16, R20
- 고칠 파일: `auth:delegation`, `auth:connection`, `auth:audit`
- 먼저 끝나야 할 작업: 0-3
- 구현할 때 주의
  - 생성은 계정 행을 잠그고 확인한 뒤 연결, 위임, 감사를 함께 저장한다 (R13의 `consent_race` 반례)
  - 끝내기는 ACTIVE일 때만 바꾸는 조건부 UPDATE이고, 실제로 바뀐 행에만 감사를 쓴다 (R09, R16)
  - 정리 대상은 매번 DB에서 찾는다 (R20)
- 완료 조건: 규칙마다 `@TlaInvariant` 테스트가 있다. 같은 위임의 철회, 만료, 계정 정지를 동시에 보내도 감사가 한 건이다. 정리 도중 앱을 다시 띄워도 미완료 연결이 끝난다

### 1-2 인가 결정

- 구현할 액션
  - R01: Authorize
  - R07: Decide
  - R08: Decide
  - R10: Decide
  - R13: Decide
  - R18: Allow
- 지킬 규칙: R02의 claim 대조, R07, R08, R10, R13
- 고칠 파일: `auth:policy`
- 먼저 끝나야 할 작업: 0-3
- 맡은 것
  - `POST /internal/v1/delegations/check`: 계정, 연결, 위임, scope를 DB에서 한 번에 읽고 DB 시각으로 판단한다. 캐시를 쓰지 않는다
  - 위임 조회 API: `whoami`와 `list_my_delegated_permissions`가 쓴다. 유효한 위임일 때만 답한다 (A1)
  - 인가는 `member-api`만, 조회는 `svc-mcp`만 부를 수 있다. 이 경로의 보안 설정도 맡는다 (A4)
  - 거절을 감사에 남긴다. 감사 저장에 실패해도 거절한다 (Q8)
- 완료 조건: 규칙마다 `@TlaInvariant` 테스트가 있다. 토큰의 회원, 연결, client 중 하나만 달라도 거절한다. 만료 시각과 같은 순간에 거절한다. 1-1의 코드 없이 테스트 데이터로 통과한다

### 1-3 Member API

- 구현할 액션
  - R01: Execute
  - R05: Execute
  - R07: Ask, Receive, Timeout
  - R08: Execute
  - R14: Replay, Commit
  - R15: Commit, Rollback
  - R17: Ensure, Read, Update
  - R18: Ask, Begin, CheckBeforeCommit, Commit
  - R21: Read, Audit, AuditFails, Respond
- 지킬 규칙: R01, R05, R07, R14, R15, R17, R18, R21
- 고칠 파일: `member:profile`, `member:authorization`, `member:idempotency`, `member:audit`, `member:config`
- 먼저 끝나야 할 작업: 0-3
- 구현할 때 주의
  - 인가 확인은 DB 트랜잭션 밖에서 하고, 요청 직전부터 단조 시계로 5초를 잰다 (R18)
  - 멱등 키의 INSERT, 표시명 변경, 감사, 커밋 직전 확인을 한 트랜잭션에서 한다 (R14, R15, R18)
  - 웹 경로(`/api/v1/**`)와 내부 경로(`/internal/v1/**`)는 서로의 토큰을 거절한다
- 완료 조건: 규칙마다 `@TlaInvariant` 테스트가 있다. 같은 키 20개를 동시에 보내도 변경과 감사가 한 건이다. 잠금 때문에 5초가 넘은 변경은 롤백된다. 가짜 Auth가 시간 초과, 오류, DENY를 주면 조회도 실패한다

### 1-4 Gateway

- 구현할 액션: 없음
- 지킬 규칙: 모델 없이 확인하는 보안 헤더, 내부 경로, 토큰 대상
- 고칠 파일: `gateway:route`, `gateway:security`, `gateway:ratelimit`
- 먼저 끝나야 할 작업: 0-3
- 맡은 것: 설계서 §8의 경로 표, 경로별 토큰 기본 검증, 외부 보안 헤더 제거, `/internal/**` 차단, 메모리 rate limit(한도는 설정값), 401 응답의 `WWW-Authenticate` 보존
- 완료 조건: 가짜 뒷단으로 경로 표의 모든 줄을 확인한다. 인코딩하거나 `..`을 섞은 내부 경로도 막는다. 한도를 넘으면 429를 준다

### 2단계 작업 사이의 약속

2-1~2-4는 동시에 진행하므로 서로의 코드 대신 이 약속과 `contracts/`를 본다.

- 로그인한 session의 principal 이름(`Authentication.getName()`)은 회원 ID(UUID 문자열)다. 2-3이 만들고 2-1이 쓴다
- Auth의 보안 체인: `/internal/**`는 1-2(`@Order(1)`), 라이브러리의 OAuth endpoint와 `/oauth2/consent`는 2-1(`@Order(2)`), `/login`, `/signup`, `/api/v1/me/**`는 2-3(`@Order(3)`), 나머지는 health만 열고 모두 거절하는 체인을 2-1(`@Order(4)`)이 만든다. 로그인이 필요하면 `/login`으로 보내고, 로그인한 뒤 원래 요청으로 돌아온다
- 서명 키: 2-1이 `JWKSource<SecurityContext>` bean 하나를 만들고 RS256으로 서명한다. 2-2는 이 bean만 받아 쓴다
- 등록된 client의 scope: `svc-mcp`는 `member:read`, `member:profile:update`, `delegation:read`, `svc-member`는 `policy:check`다. 앞의 둘은 토큰 교환에만 쓰고 client_credentials로는 주지 않는다
- 서비스 인증: 운영 키 파일은 PKCS#8 PEM 형식의 RSA 개인 키, client assertion의 `aud`는 issuer다. 1-3이 이렇게 보낸다
- 웹 client에는 연결과 위임을 만들지 않고 refresh token을 주지 않는다. 계정이 ACTIVE일 때만 발급한다

### 2-1 OAuth 발급

- 구현할 액션
  - R03: Consent, Abort, IssueToken
  - R04: Exchange
  - R09: Refresh
  - R11: Refresh
  - R19: Rotate, Reuse
  - R20: ExchangeCode
- 지킬 규칙: R03, R04, R11, R19, 모델 없이 확인하는 OAuth 입력과 Agent 표시
- 고칠 파일: `auth:oauth`, `apps/auth-server/src/main/resources/templates/oauth/**`
- 먼저 끝나야 할 작업: 1-1, 1-2
- 맡은 것: 등록된 client, 동의 화면, authorization code와 PKCE, MCP 토큰과 웹 토큰의 claim, refresh 교체, `/oauth2/revoke`(Q6), 메타데이터와 JWKS, 서비스 client 인증(A4)
- 구현할 때 주의
  - authorization, 연결, 위임, binding을 한 트랜잭션에 저장한다 (R03)
  - code와 refresh token을 쓸 때 authorization 행을 잠그고, `DelegationGuard`로 확인한 뒤 같은 트랜잭션에서 발급한다 (R04, R11)
  - 재사용 거절과 위임 철회를 함께 커밋한다. 거절 응답을 만드는 예외가 철회를 롤백하지 않게 한다 (R19)
- 완료 조건: 규칙마다 `@TlaInvariant` 테스트가 있다. 같은 code를 동시에 20번 교환하면 토큰은 한 번만 나온다. 철회와 refresh를 동시에 보내도 철회 뒤 발급이 없다. 옛 refresh token을 쓰면 위임이 REVOKED다. 잘못된 verifier, redirect, resource, client는 거절한다

### 2-2 토큰 교환

- 구현할 액션
  - R05: ExchangeToken
  - R06: ExchangeToken
- 지킬 규칙: R05, R06, R11(교환도 새 발급이다), 모델 없이 확인하는 교환 호출자
- 고칠 파일: `auth:exchange`
- 먼저 끝나야 할 작업: 1-1, 1-2
- 맡은 것: `TokenGrantExtension` 구현. `svc-mcp`만 부를 수 있고 audience는 Member API로 고정한다. 내부 토큰에는 refresh를 주지 않는다
- 완료 조건: 규칙마다 `@TlaInvariant` 테스트가 있다. 네 scope 집합의 모든 조합에서 교집합만 나온다. 만료는 60초, MCP 토큰, 위임 중 가장 이른 것이다. 철회된 위임, public client, 다른 audience, 더 넓은 scope는 거절한다

### 2-3 계정과 연결 관리

- 구현할 액션: 없음. 계정 정지는 1-1의 Disable과 Enable을 부른다
- 지킬 규칙: 모델 없이 확인하는 회원 전용 기능과 이메일
- 고칠 파일: `auth:account`, `auth:management`, `apps/auth-server/src/main/resources/templates/account/**`
- 먼저 끝나야 할 작업: 1-1
- 맡은 것: 가입, 로그인, CSRF와 쿠키 설정, `/api/v1/me/connections`와 `/api/v1/me/delegations`의 조회, 철회, 해제, 운영자용 계정 정지와 해제 명령(Q3)
- 정한 범위: 연결 관리는 API만 만든다. 화면은 가입, 로그인, 동의뿐이다. 철회에 재인증은 요구하지 않는다
- 완료 조건: 대소문자만 다른 이메일로 동시에 가입해도 계정은 하나다. 남의 위임은 없는 것처럼 404를 준다. 위임 토큰으로 관리 API를 부르면 거절한다. 두 번 철회해도 성공한다. CSRF 토큰이 없으면 거절한다

### 2-4 MCP 서버

- 구현할 액션
  - R02: Call
- 지킬 규칙: R02, 모델 없이 확인하는 미인증 MCP 요청과 토큰 대상
- 고칠 파일: `mcp:security`, `mcp:tool`, `mcp:client`
- 먼저 끝나야 할 작업: 1-2, 1-3
- 맡은 것: Protected Resource Metadata, `/mcp`의 토큰 검증, 도구 4개, 토큰 교환과 Member API 호출, 오류 변환
- 구현할 때 주의: 신원은 호출마다 그 요청의 토큰에서 꺼낸다. session이나 정적 변수에 두지 않는다. 내부 토큰을 요청 사이에 재사용하지 않는다. 2-2와는 `contracts/`만 보고 가짜 서버로 맞춘다
- 완료 조건: `@TlaInvariant` 테스트가 있다. 한 session에서 두 회원의 요청을 동시에 섞어도 신원이 섞이지 않는다. 토큰이 없으면 401과 metadata 주소를 준다. 도구 인자의 `member_id`와 `agent_id`는 거부한다. 응답과 로그에 내부 토큰이 없다

### 3-1 통합

- 구현할 액션: R13 Login, Manage (Q20으로 나중에 더했다. `auth:account`, `auth:oauth`, `auth:delegation`을 고친다)
- 지킬 규칙: 모든 규칙을 앱 4개를 합친 상태에서 확인한다
- 고칠 파일: `README.md`, `CLAUDE.md`, `docs/spec-mapping.md`, `docs/threat-model.md`, `docs/operations.md`, `spec-conformance/src/**`, `e2e/src/**`
- 먼저 끝나야 할 작업: 2-1, 2-2, 2-3, 2-4
- 맡은 것
  - 이름 대응 테스트: 아래 표에서 작업이 배정된 액션마다 `@TlaAction`이 있고, 검사하는 규칙마다 `@TlaInvariant` 테스트가 있는지, 없는 이름을 가리키는 애노테이션은 없는지 확인한다
  - end-to-end: 설계서 §13의 통합 테스트 20개를 Compose 위에서 돌린다. 앱과 DB를 도중에 죽이는 경우도 넣는다
  - 실제 Claude Code(데스크톱 앱의 Code 탭)로 연결, 도구 호출, 철회를 확인한다. 로그인과 동의는 사용자가 직접 한다
  - 운영 문서: 백업 복원 뒤 모든 위임 철회(Q18), 키 교체, TLS와 비밀 관리, 배포 전 점검표
- 완료 조건: `./gradlew clean check`, `spec/tlc.sh`, end-to-end가 모두 통과한다. 실행하지 못한 검증은 따로 적는다

## 액션 배정 확인

- **구현 없음 (환경)**: 시간, 장애, 외부의 행동이다. 테스트에서 일으킨다.
- **구현 없음 (대표)**: 다른 명세의 액션을 줄여 나타낸 것이다. 그쪽에서 구현한다.
- **구현 없음 (잘못된 설계)**: 반례를 보이려고 넣은 액션이다. 구현하면 안 된다.

| 명세 | 액션 | 작업 |
|---|---|---|
| R01 | Send | 구현 없음 (환경) |
| R01 | Authorize | 1-2 |
| R01 | Execute | 1-3 |
| R02 | OpenSession | 구현 없음 (환경) |
| R02 | Call | 2-4 |
| R03 | Crash | 구현 없음 (환경) |
| R03 | Consent | 2-1 |
| R03 | SaveCodeFirst | 구현 없음 (잘못된 설계) |
| R03 | SaveGrantLater | 구현 없음 (잘못된 설계) |
| R03 | Abort | 2-1 |
| R03 | IssueToken | 2-1 |
| R04 | Crash | 구현 없음 (환경) |
| R04 | Exchange | 2-1 |
| R04 | Check | 구현 없음 (잘못된 설계) |
| R04 | MarkAndIssue | 구현 없음 (잘못된 설계) |
| R05 | ExchangeToken | 2-2 |
| R05 | Execute | 1-3 |
| R06 | Tick | 구현 없음 (환경) |
| R06 | ExchangeToken | 2-2 |
| R07 | AuthDown | 구현 없음 (환경) |
| R07 | AuthUp | 구현 없음 (환경) |
| R07 | Invalidate | 구현 없음 (대표): R08 Revoke, R12 End, R13 Disable |
| R07 | Ask | 1-3 |
| R07 | Decide | 1-2 |
| R07 | Receive | 1-3 |
| R07 | Timeout | 1-3 |
| R07 | UseCachedAllow | 구현 없음 (잘못된 설계) |
| R08 | Revoke | 1-1 |
| R08 | Decide | 1-2 |
| R08 | Execute | 1-3 |
| R09 | Create | 1-1 |
| R09 | Revoke | 1-1 |
| R09 | MarkExpired | 1-1 |
| R09 | Refresh | 2-1 |
| R09 | Reactivate | 구현 없음 (잘못된 설계) |
| R10 | Tick | 구현 없음 (환경) |
| R10 | MarkExpired | 1-1 |
| R10 | Decide | 1-2 |
| R11 | Invalidate | 구현 없음 (대표): R08 Revoke, R12 End, R13 Disable |
| R11 | BlockRefreshToken | 구현 없음: 발급할 때 위임을 확인하므로 따로 차단하지 않는다. 없어도 규칙을 지킨다 |
| R11 | Crash | 구현 없음 (환경) |
| R11 | Refresh | 2-1 |
| R11 | CheckFirst | 구현 없음 (잘못된 설계) |
| R11 | IssueLater | 구현 없음 (잘못된 설계) |
| R12 | Crash | 구현 없음 (환경) |
| R12 | Create | 1-1 |
| R12 | End | 1-1 |
| R12 | EndFirstHalf | 구현 없음 (잘못된 설계) |
| R12 | EndSecondHalf | 구현 없음 (잘못된 설계) |
| R13 | Disable | 1-1 |
| R13 | Enable | 1-1 |
| R13 | Consent | 1-1 |
| R13 | ConsentCheck | 구현 없음 (잘못된 설계) |
| R13 | ConsentSave | 구현 없음 (잘못된 설계) |
| R13 | Login | 3-1 |
| R13 | Manage | 3-1 |
| R13 | Decide | 1-2 |
| R14 | CrashAndRetry | 구현 없음 (환경) |
| R14 | Replay | 1-3 |
| R14 | Commit | 1-3 |
| R14 | CheckKey | 구현 없음 (잘못된 설계) |
| R14 | CommitChecked | 구현 없음 (잘못된 설계) |
| R14 | ApplyOnly | 구현 없음 (잘못된 설계) |
| R14 | SaveResult | 구현 없음 (잘못된 설계) |
| R15 | Crash | 구현 없음 (환경) |
| R15 | Commit | 1-3 |
| R15 | Rollback | 1-3 |
| R15 | FirstCommit | 구현 없음 (잘못된 설계) |
| R15 | SecondCommit | 구현 없음 (잘못된 설계) |
| R16 | Flush | 구현 없음 (잘못된 설계) |
| R16 | Crash | 구현 없음 (환경) |
| R16 | Create | 1-1 |
| R16 | Revoke | 1-1 |
| R17 | Ensure | 1-3 |
| R17 | LookUp | 구현 없음 (잘못된 설계) |
| R17 | CreateMissing | 구현 없음 (잘못된 설계) |
| R17 | Read | 1-3 |
| R17 | Update | 1-3 |
| R18 | Tick | 구현 없음 (환경) |
| R18 | Ask | 1-3 |
| R18 | Allow | 1-2 |
| R18 | Begin | 1-3 |
| R18 | CheckBeforeCommit | 1-3 |
| R18 | Commit | 1-3 |
| R19 | EndLater | 구현 없음 (잘못된 설계) |
| R19 | Crash | 구현 없음 (환경) |
| R19 | Steal | 구현 없음 (환경) |
| R19 | Rotate | 2-1 |
| R19 | Reuse | 2-1 |
| R19 | Forget | 1-1 |
| R20 | Crash | 구현 없음 (환경) |
| R20 | Restart | 구현 없음 (환경) |
| R20 | Consent | 1-1 |
| R20 | ExchangeCode | 2-1 |
| R20 | CodeExpires | 구현 없음 (환경) |
| R20 | Sweep | 1-1 |
| R21 | Crash | 구현 없음 (환경) |
| R21 | Read | 1-3 |
| R21 | Audit | 1-3 |
| R21 | AuditFails | 1-3 |
| R21 | Respond | 1-3 |
| R21 | AuditLater | 구현 없음 (잘못된 설계) |

모두 101개이며 작업에 배정한 것이 55개, 구현 없음이 46개다. 두 작업에 배정된 액션은 없다.
