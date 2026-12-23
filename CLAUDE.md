# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## 현재 상태

**4단계(구현) 중이다.** 1~3단계의 문서와 명세는 사용자가 확정했다. `docs/plan.md`의 0단계(0-1 호환성, 0-2 모듈 뼈대, 0-3 공통 계약)를 구현했다. 공통 계약은 사용자가 2026-12-23에 확정했다. 1단계(1-1 위임 상태, 1-2 인가 결정, 1-3 Member API, 1-4 Gateway)를 병합했다. 2단계(2-1 OAuth 발급, 2-2 토큰 교환, 2-3 계정과 연결 관리, 2-4 MCP 서버)도 병합해 가입부터 도구 호출과 철회까지 이어진다. 3-1 통합에서 이름 대응 테스트, end-to-end 테스트, 운영 문서를 만들었다. 실제 Claude Code로 연결, 조회, 철회 뒤 거절까지 2026-12-23에 확인했다. 토큰 갱신과 표시명 변경은 end-to-end 테스트로만 확인했다.

공통 계약은 `contracts/`(HTTP, MCP 도구), `libs/security-contract`의 `TokenKind`(토큰 종류와 claim), `apps/auth-server`의 `io.agentiam.auth.contract`(Auth 안의 작업끼리 부르는 인터페이스), 각 앱의 `db/migration`이다. 테스트에는 `libs/test-support`의 `TestDatabase`, `TestTokens`, `StubServer`, `DbFaults`, `Race`, `MutableClock`을 쓴다.

원문은 설계서 [docs/agent-iam-architecture-v0.1.md](docs/agent-iam-architecture-v0.1.md)다. DB 테이블(§5), 토큰 claim(§7), HTTP 경로(§8), MCP tool(§9), 인가 절차(§10), 필수 테스트 케이스(§13)는 관련 작업 전에 해당 절을 읽는다. 아래에서 §는 모두 설계서의 절이다.

## 작업 흐름

요구사항 → 명세(`.tla`) → 모델(`.cfg`) → TLC 통과 → 계획 → 코드 순서다. 단계별 지시와 끝나는 조건은 `docs/prompts/`에 있다. 앞 단계의 조건을 채우고 **사용자에게 확인받기 전에는** 다음 단계로 가지 않는다.

| 단계 | 지시 | 산출물 |
|---|---|---|
| 1 | `docs/prompts/1-requirements.md` | `docs/requirements.md`, `docs/architecture.md` |
| 2 | `docs/prompts/2-spec.md` | `spec/R0N_이름.tla`, 안전/잘못된 설계별 `.cfg`, `spec/tlc.sh` |
| 3 | `docs/prompts/3-plan.md` | `docs/plan.md` |
| 4 | `docs/prompts/4-implement.md` | 코드, `docs/spec-mapping.md`, 이름 대응 테스트 |

- 1~3단계에서는 코드를 쓰지 않는다.
- 정하지 않은 것을 추측하지 않는다. `docs/requirements.md`의 "정하지 않은 것"에 선택지와 추천을 적어 묻고, 답을 받으면 "정한 것"으로 옮긴다. "정한 것"에는 원문에 근거가 있거나 사용자가 답한 것만 적는다.

### 명세

- 요구사항의 규칙은 참/거짓으로 판정되는 한 문장이다. 규칙마다 불변식이나 시간 속성을 하나 이상 둔다.
- 안전한 설계 모델은 통과하고, 잘못된 설계 모델은 의도한 규칙에서 반례가 나와야 한다.
- 명세를 바꾸면 `spec/tlc.sh`로 관련 모델을 다시 검사한다.

### 코드

- 명세의 액션 하나를 메서드나 DB 트랜잭션 하나에 대응시키고 `@TlaAction`을 붙인다. 변수와 상수에는 `@TlaVariable`, `@TlaConstant`를 붙인다.
- 불변식마다 동작을 확인하는 테스트를 쓰고 `@TlaInvariant`를 붙인다.
- 코드가 명세와 다르게 동작해야 하면 코드를 쓰지 말고 보고한다. 명세를 먼저 고친다.

### 병렬 작업

- `docs/plan.md`에서 맡은 파일만 고친다. 다른 파일이 필요하면 멈추고 보고한다.
- 명세와 공통 계약은 고치지 않는다. 틀렸다고 보이면 보고한다.
- `README.md`, `docs/spec-mapping.md`, 이름 대응 테스트는 통합 작업만 고친다.
- end-to-end 검증은 포트가 겹치므로 통합 작업에서 한 번에 하나만 돌린다.
- 테스트가 통과하면 자기 브랜치에 커밋한다.

## 명령

```bash
spec/tlc.sh                        # 모든 TLA+ 모델 (약 20초, Java 필요)
spec/tlc.sh R08                    # 요구사항 하나
spec/tlc.sh -v R08_bad_token_only  # 모델 하나와 반례
```

모델은 요구사항마다 `safe`(통과), `bad_*`(의도한 규칙에서 반례), `reach`(문제 상황이 실제로 생기는지 확인) 세 종류다. 기대 결과는 `.cfg` 첫머리의 `EXPECT:`에 적는다.

```bash
./gradlew clean check                                       # 전체 빌드 + 테스트 (Docker 필요)
./gradlew :apps:member-api:test --tests 'FQCN.method'       # 단일 테스트
docker compose -f infra/compose.yaml up --build --wait      # 전체 로컬 스택. 밖에 여는 앱은 gateway(8080)뿐이다
infra/check.sh                                              # 떠 있는 스택의 health와 schema 격리
docker compose -f infra/compose.yaml up -d --wait postgres  # 앱을 직접 실행할 때 필요한 DB만
./gradlew :apps:auth-server:bootRun                         # 앱 하나 실행 (local 프로필)
./gradlew :e2e:test -Pe2e                                   # 떠 있는 스택을 검사. 컨테이너를 죽였다 켠다. check에는 들어가지 않는다
./gradlew :spec-conformance:test -PwriteSpecMapping         # @Tla*를 바꾼 뒤 docs/spec-mapping.md 갱신
./gradlew resolveAndLockAll --write-locks                   # 의존성을 바꾼 뒤 lockfile 갱신
```

- 버전은 `gradle/libs.versions.toml`에만 적고 나머지는 Spring Boot BOM이 강제한다. 공통 빌드 설정은 `build-logic/`에 있다.
- `application-local.yml`과 Compose의 비밀번호는 공개된 로컬 전용 값이다. `application.yml`에는 비밀의 기본값을 두지 않는다.
- PostgreSQL 초기화 스크립트는 볼륨을 처음 만들 때만 실행된다. 고치면 `docker compose -f infra/compose.yaml down -v`로 볼륨을 지워야 반영된다.

## 아키텍처

회원이 외부 MCP Client에 한정된 권한을 위임하고, 모든 호출에서 subject / client·actor / delegation을 서버가 검증·기록하며, 회원이 철회할 수 있게 하는 Agent IAM이다. Java 21, Spring Boot, Gradle Kotlin DSL monorepo.

| 앱 | 포트 | 소유 |
|---|---:|---|
| `apps/gateway` | 8080 | 유일한 외부 진입점(WebFlux). 라우팅, 토큰 기본 검증, rate limit |
| `apps/auth-server` | 8081 | 계정·자격증명, OAuth, connection/delegation, policy check (`iam` schema) |
| `apps/member-api` | 8082 | 프로필, 멱등 처리, 업무 감사 (`member` schema) |
| `apps/mcp-server` | 8083 | Streamable HTTP MCP, tool → Member API adapter |

### 위임 호출 흐름

1. MCP Client가 MCP audience 토큰으로 gateway를 거쳐 mcp-server를 호출한다.
2. mcp-server가 auth-server에서 RFC 8693 token exchange로 Member API audience의 단명 토큰을 받는다. scope는 외부 토큰 ∩ delegation ∩ caller 허용 ∩ 요청의 교집합이고, 만료는 원 토큰과 위임의 만료를 넘지 않는다.
3. member-api는 그 토큰을 검증한 뒤, 요청마다 auth-server에 위임·계정 활성 여부를 온라인으로 확인한다(JWT만으로는 즉시 철회할 수 없기 때문).
4. 변경, 멱등 결과, 업무 감사를 한 DB transaction에 저장한다.

웹 사용자는 별도 web client로 member audience 토큰(`principal_type=member`)을 받아 Member API를 직접 쓴다. 위임 토큰은 위임 관리, 비밀번호 변경 같은 user-only API에 쓸 수 없다.

### 모듈 경계

- 앱 간 Gradle project 의존은 금지다. `libs/`와 `contracts/`를 통한 계약/DTO만 공유하고, auth의 entity/repository를 다른 앱이 import하지 않는다.
- PostgreSQL은 하나지만 서비스별 schema·role로 나눈다. schema 간 JOIN과 FK는 금지이며 ID 계약으로만 연결한다. migration은 각 앱이 소유한다.

## 설계 제약

설계서에서 뽑은 제약이다. 1단계가 끝나면 `docs/requirements.md`가 기준이 되므로, 겹치는 항목은 여기서 지운다.

- **Connection ≠ Agent ≠ OAuth Client.** 일반 MCP host에서는 연결까지만 식별할 수 있다. 실제로 인증된 agent가 아니면 `agent_id`를 설정하거나 agent를 `act`에 넣지 않는다. 내부 토큰의 `act.sub=svc-mcp`는 인증된 교환 호출자를 뜻하므로 별개다.
- 외부 MCP 토큰을 Member API로 그대로 전달하지 않는다. 각 서비스는 자기 audience만 받는다.
- 신원은 검증된 JWT와 DB 레코드에서만 얻는다. tool 인자나 `X-Member-Id` 류의 헤더로 받은 ID는 신뢰하지 않고, gateway는 그런 헤더를 제거한다.
- REVOKED/EXPIRED 위임은 terminal이다. refresh나 재연결로 되살리지 않고, 재승인은 새 ID를 만든다.
- 정책 확인이 실패하거나 timeout이면 조회까지 포함해 fail-closed다.
- 멱등 재호출도 인가를 먼저 확인한다. 같은 key에 다른 payload면 오류다.
- 철회 직전에 허용된 진행 중 요청은 완료될 수 있다. MVP가 의도적으로 문서화한 경계이므로, 더 강한 보장을 한다고 쓰지 않는다.
- MCP session ID는 인증이 아니다. gateway와 mcp-server 양쪽에서 매 요청 토큰을 검사하고, security context가 tool handler thread로 자동 전파된다고 가정하지 않는다.
- `/internal/**`은 gateway에 노출하지 않는다.

## 범위와 버전

- 설계서의 로드맵은 P0(호환성 스파이크) → P1(회원 인증) → P2(위임) → P3(MCP) → P4(변경·멱등) → P5(강화)이고 P6는 MVP 밖이다. 완료 기준은 §12에 있다. `docs/plan.md`의 단계 번호(0, 1, …)는 병렬 작업 묶음이며 P0~P6와 다르다.
- Spring과 MCP의 버전은 `docs/compatibility.md`에서 확정했고 BOM과 lockfile로 고정한다. SNAPSHOT은 금지다.
- MVP 제외 범위: 결제·원장, 공개 동적 client 등록(DCR), 재위임, Kafka/Kubernetes/Redis 필수화.
