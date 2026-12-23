# Agent IAM Platform — 구현 설계서 v0.1
작성일: 2026-12-23 · 상태: Proposed (구현 전)
대상: Java 21 / Spring Framework / Gradle multi-project monorepo

## 0. 요약

목표는 회원의 로그인 기능에 도구 호출을 붙이는 것으로 끝나지 않는다. 회원이 외부 MCP Client에 한정된 권한을 위임하고, 모든 API 호출에서 **권한 소유자(subject), 인증된 호출 주체(client/actor), 연결 및 위임(delegation)** 을 서버가 검증·기록하며, 회원이 위임을 철회할 수 있어야 한다.

첫 번째 제품은 결제 시스템이 아닌 Agent IAM(Identity and Access Management)이다. 회원 프로필 조회와 표시명 변경이라는 실제 동작으로 위임, 최소권한, 감사, 취소를 입증한다.

### 범위
- 회원 가입/로그인, OAuth 2.1 스타일 Authorization Code + PKCE(S256), OAuth 동의 화면
- HTTP MCP 연결 및 Tool 호출, 연결별 ID와 scope/만료/철회
- 회원 자신의 프로필 조회 및 승인된 표시명 변경
- 대상 서버별 access token, MCP → Member API 내부 token exchange, 감사 기록
- 명시적 식별 기능이 없는 외부 클라이언트는 '연결' 단위만 식별한다.
- 추후 등록된 Agent의 별도 인증과 거래/금액 정책 확장

제외: 자체 LLM 실행, 실제 결제·원장, 공개 무제한 OAuth 동적 등록, 에이전트 위임의 재위임, Kafka/Kubernetes/Redis 필수화, 금융 인가. 실제 배포 전 보안 검토·침투 테스트 필요.

## 1. 설계 결정(ADR)

| ID | 결정 | 근거 / 대안 |
|---|---|---|
| ADR-01 | 하나의 Git repo, 4개의 독립 실행 Spring Boot 앱 | 서비스별 배포·테스트, 도메인 경계 유지. 초기 단일 프로세스로 합칠 수 있지만 네트워크 인증 검증을 위해 분리 선택 |
| ADR-02 | Auth가 계정/자격증명/OAuth/위임 소유 | Member API는 프로필 소유. 비밀번호 복제 금지 |
| ADR-03 | OAuth 표준 기반, 별도 MCP 로그인 프로토콜 없음 | MCP는 확장된 OAuth 경계, login session과 access token 분리 |
| ADR-04 | 외부 토큰과 내부 토큰 audience 분리 | MCP용 토큰 그대로 Member API에 전달하지 않음 |
| ADR-05 | Connection ≠ Agent ≠ OAuth Client | 일반 MCP host 내부 런타임 정체를 임의로 보증하지 않음 |
| ADR-06 | 위임 상태 DB를 요청마다 온라인 확인(초기) | JWT만으로 즉시 철회 불가. 캐시는 후속 최적화 |
| ADR-07 | 조회 + 저위험 변경을 MVP로 | 주문/금액 제한은 추후 트랜잭션 모듈에서 구현 |
| ADR-08 | DB는 로컬 PostgreSQL 하나, 서비스별 schema·role | 운영 독립성 우선; 타 서비스 테이블 직접 JOIN 금지 |
| ADR-09 | 불변 감사 + 요청 ID + 멱등 처리 | 장애 후 중복 실행 및 책임 추적 가능 |
| ADR-10 | 프로토콜/버전은 호환성 스파이크 후 잠금 | 최신 버전끼리 무조건 호환된다고 가정하지 않음 |

## 2. 시스템 구성도

```mermaid
flowchart TB
    U[회원 브라우저] --> G[API Gateway]
    C[외부 OAuth MCP Client] --> G
    G -->|로그인 / OAuth / 동의 / 연결 관리| A[Auth Server]
    G -->|Web access token / api/v1/me| M[Member API]
    G -->|MCP access token /mcp| P[MCP Server]
    P -->|RFC 8693 token exchange / 인증된 서비스| A
    P -->|내부 access token| M
    M -->|위임·계정 활성 상태 확인| A
    A --> AD[(iam schema)]
    M --> MD[(member schema)]
    A --> AL[인증·위임 감사]
    M --> ML[업무 감사]
```

### 런타임 경계

| 앱 | Port(local) | 역할 | 기술 |
|---|---:|---|---|
| gateway | 8080 | 라우팅, TLS 종단, 토큰 기본 검증, rate limit, correlation ID | Spring Cloud Gateway WebFlux, Actuator |
| auth-server | 8081 | 회원 계정 등록, 암호 인증, 세션, OAuth client/consent/token, delegation, policy check | Spring Security Authorization Server, MVC, JDBC/JPA |
| member-api | 8082 | 프로필 조회/변경, 리소스 권한 검증, 멱등/감사 | Spring MVC, Security Resource Server, JDBC/JPA |
| mcp-server | 8083 | Streamable HTTP MCP, tool schema, context extraction, 내부 토큰 교환, API adapter | Spring AI MCP Server WebMVC, Security Resource Server, RestClient |

운영에서는 gateway만 외부 노출. Auth는 gateway를 통한 공개 OAuth endpoint를 제공하고 issuer 및 메타데이터는 외부 HTTPS URL을 사용한다. 내부 Member/MCP 포트는 private network(로컬 개발 예외).

MCP HTTP endpoint는 Spring AI starter만으로 인증되지 않는다. gateway와 MCP 애플리케이션 자체의 Spring Security 보안 경계를 모두 적용한다.

## 3. Monorepo 구조

```text
agent-iam-platform/
├── settings.gradle.kts
├── build.gradle.kts
├── gradle/
│   ├── libs.versions.toml
│   └── wrapper/
├── gradlew
├── build-logic/                       # Java/format/test/conventions
├── apps/
│   ├── gateway/
│   ├── auth-server/
│   │   └── src/main/java/.../auth/
│   │       ├── account/                # login, account
│   │       ├── oauth/                  # clients, consent, token, metadata
│   │       ├── connection/             # connector instance lifecycle
│   │       ├── delegation/             # grant, revoke, policy
│   │       ├── agent/                  # registry, optional next stage
│   │       └── audit/
│   ├── member-api/
│   │   └── src/main/java/.../member/
│   │       ├── profile/
│   │       ├── authorization/
│   │       ├── idempotency/
│   │       └── audit/
│   └── mcp-server/
│       └── src/main/java/.../mcp/
│           ├── security/
│           ├── tool/
│           └── client/
├── libs/
│   ├── security-contract/              # claim keys, ActorContext, validation contract
│   ├── api-contract/                   # stable DTO/error contracts
│   └── test-support/                   # fixtures/testcontainers
├── contracts/
│   ├── member-api.openapi.yaml
│   ├── iam-api.openapi.yaml
│   └── mcp-tools/                      # JSON Schema + policy mapping
├── spec/
│   └── delegation/                     # TLA+ model / cfg, 후속 구현
├── infra/
│   ├── compose.yaml
│   ├── postgres/                       # schema/role init; migrations are app-owned
│   └── observability/
├── docs/
│   ├── architecture.md
│   ├── adr/
│   └── threat-model.md
└── .github/workflows/ci.yml
```

Gradle root는 executable jar가 아니다. apps는 각각 bootJar; libs는 java-library. 앱 간 Gradle project 의존 금지. contracts/DTO까지만 공용. auth repository/entity를 member/mcp가 import하지 않는다.

### 빌드·의존성
- Java 21 toolchain, Gradle Wrapper, Gradle Kotlin DSL(애플리케이션 코드는 Java).
- 지원 중인 Spring Boot / Spring Cloud release train / Spring AI BOM / Security의 조합을 P0에서 공식 호환표와 실제 resolve/build로 확정한다. BOM과 lockfile로 고정하고 SNAPSHOT 금지.
- gateway: Cloud Gateway + Resource Server
- auth: Spring Security Authorization Server + Security + Web + DB migration
- member: Web + Resource Server + data JDBC/JPA + Flyway
- mcp: Spring AI MCP Server WebMVC + Resource Server + OAuth Client
- 공통: JUnit 5, Spring Security Test, Testcontainers PostgreSQL, Micrometer, ArchUnit(선택)
- MCP endpoint 스펙 revision과 client 호환성도 P0에 명시한다. 초기 후보는 Streamable HTTP; 대상 MCP host가 지원하는 프로토콜 버전을 검증.

## 4. 식별 모델

| 개념 | 예 | 의미 |
|---|---|---|
| Account/Member | member-1001 | 로그인하고 위임하는 사람 |
| Registered OAuth Client | client-claude-demo | OAuth 애플리케이션 등록 식별자. 공개 client_id 자체는 인증 비밀이 아니다 |
| Connection | conn-501 | 회원이 연결한 OAuth 권한 부여 인스턴스; 서비스가 발급한 식별자 |
| Agent (선택) | agt-77 | 인증된 독립 런타임 또는 신뢰할 수 있는 증명을 갖춘 agent |
| Delegation | dlg-901 | 해당 회원→연결→허용권한 및 조건 |
| Service principal | svc-mcp | 내부 토큰 교환을 요청하는 MCP 서버 |

일반 MCP Client를 연동하면 member, OAuth client registration, connection, delegation까지는 검증할 수 있다. Claude의 특정 대화/작업 에이전트나 실제 모델 인스턴스까지 확인하는 것은 별개다. 신뢰 가능한 Agent 인증 증거가 없으면 agent_id 및 JWT act는 설정하지 않는다. 클라이언트가 tool arguments에 임의로 보낸 agent_id/member_id는 거부 또는 무시한다.

같은 회원과 OAuth client라도 독립 연결을 허용하려면 OAuth authorization마다 별도 connection_id 및 grant ID를 보존해야 한다. OAuth consent는 기존에 동의한 scope를 기록하는 것이고, 우리 서비스의 실행 가능한 delegation과 동일하지 않다. 동일 client 재연결 시 기존 grant와 혼동하지 않는다. refresh 시 기존 connection/delegation을 유지하며 철회된 위임을 절대 재활성화하지 않는다.

### ERD

```mermaid
erDiagram
  ACCOUNT ||--o{ CONNECTION : owns
  OAUTH_CLIENT ||--o{ CONNECTION : connects
  AGENT o|--o{ CONNECTION : optional_verified_identity
  CONNECTION ||--o{ DELEGATION : authorizes
  DELEGATION ||--o{ DELEGATION_SCOPE : permits
  DELEGATION ||--o{ GRANT_BINDING : binds
  ACCOUNT ||--o| MEMBER_PROFILE : logical_same_id
  DELEGATION ||--o{ AUDIT_EVENT : referenced_by
```

## 5. DB 계약

PK는 UUID, 시간은 timestamptz UTC, 모든 write에 DB constraint 및 transaction. 상이한 schema 간 FK/직접 SQL 대신 안정적인 ID 계약 사용.

### iam schema (Auth 소유)
| 테이블 | 핵심 컬럼과 제약 |
|---|---|
| accounts | member_id PK, email UNIQUE(normalized), password_hash, status, created_at, updated_at |
| agents | agent_id PK, name, key_reference, verified_at, status; 등록된 Agent 확장 시 사용 |
| connections | connection_id PK, member_id FK, registered_client_id FK(프레임워크의 내부 PK), agent_id nullable FK, status, created_at, disconnected_at |
| delegations | delegation_id PK, connection_id FK, status, version, expires_at, revoked_at, created_at |
| delegation_scopes | delegation_id FK + scope PK(복합), grant 정책이 승인한 scope만 |
| delegation_constraints | delegation_id PK/FK, policy_json JSONB, version; MVP는 빈 제한 + 만료 |
| grant_bindings | oauth_authorization_id PK, delegation_id FK; OAuth grant/refresh family와 위임의 결합 |
| auth_audit_events | event_id PK, type, member_id, connection_id, agent_id nullable, delegation_id, client_id, trace_id, reason_code, occurred_at |

권한 서버의 registered client/authorization/consent 등 프레임워크 표준 persistence는 별도로 사용하고, 토큰 저장은 구현 버전의 공식 JDBC 저장소 스키마에 맞춘다(원문 토큰 노출·로그 금지, DB 접근 통제). OAuth authorization를 저장할 때 동일 Auth DB transaction에서 connection/delegation/grant binding을 관리하도록 검증한다. 실패 시 토큰 발급 금지, 미완료 grant는 만료 및 정리.

권장 인덱스: connections(member_id,status), delegations(connection_id,status), delegations(expires_at), auth_audit_events(member_id,occurred_at desc).
상태는 connection ACTIVE/DISCONNECTED, delegation ACTIVE/REVOKED/EXPIRED, account ACTIVE/DISABLED. 유효 조건은 ACTIVE AND now < expires_at. REVOKED/EXPIRED는 terminal, 다시 승인하면 신규 ID.

### member schema (Member 소유)
| 테이블 | 핵심 컬럼과 제약 |
|---|---|
| member_profiles | member_id PK(동일 논리 ID), display_name, version, created_at, updated_at |
| idempotency_requests | member_id, principal_key, operation, idempotency_key 복합 unique; request_hash, result_code/result_ref, created_at |
| member_audit_events | event_id PK, action, member_id, oauth_client_id, actor_kind, agent_id nullable, connection_id nullable, delegation_id nullable, target_id, trace_id, token_jti optional, outcome, occurred_at |

초기 profile은 가입 후 idempotent bootstrap(내부 서비스 요청) 또는 최초 인증된 프로필 조회 시 idempotent 생성. 본 설계는 가입/프로필 동기 생성의 분산 원자성을 약속하지 않는다. credentials와 프로필이 따로 저장되므로 장애 재시도·유일키 적용.

## 6. 최초 연결 흐름

```mermaid
sequenceDiagram
  participant U as Member
  participant C as MCP Client
  participant P as MCP Server
  participant A as Auth Server
  C->>P: MCP HTTP request (no bearer)
  P-->>C: 401 WWW-Authenticate resource_metadata
  C->>P: GET Protected Resource Metadata
  P-->>C: resource + authorization_servers
  C->>A: GET Authorization Server Metadata
  A-->>C: authorize/token endpoints + supported capabilities
  Note over C,A: Registered/approved client, code_challenge S256, state, resource
  C->>A: /oauth2/authorize
  A->>U: 로그인 + client identity/scope/expiration consent
  U->>A: 권한 동의
  A->>A: create Connection + Delegation + grant binding
  A-->>C: authorization_code via registered redirect URI
  C->>A: /oauth2/token + code_verifier
  A->>A: code + binding + redirect + policy 검증
  A-->>C: short-lived MCP access token (+ supported refresh)
  C->>P: authenticated MCP request
  P-->>C: result
```

- 외부 MCP endpoint 예시: https://api.example.test/mcp
- Issuer 예시: https://api.example.test (gateway를 거쳐 Auth에 라우팅)
- Resource metadata: /.well-known/oauth-protected-resource/mcp 또는 명세에 따른 canonical metadata endpoint.
- Authorization server metadata: /.well-known/oauth-authorization-server; OIDC를 선택하면 OIDC discovery도 제공.
- authorization_code와 token 발급 시 resource indicator 검증/RFC 8707 연계 및 정확히 해당 MCP audience를 부여.
- 초기 allowlist client와 정확한 redirect URI 사전등록 사용. 대상 MCP host가 요구하는 client registration(CIMD/DCR 등)은 후속 호환성 작업; arbitrary host 연결을 처음부터 약속하지 않는다.
- Auth session cookie는 로그인/동의 화면용, MCP token은 bearer API용. PKCE S256, state, CSRF, secure/HttpOnly/SameSite cookie 적용.
- public client refresh 발급/회전은 구현 라이브러리와 host 지원 여부 확인. 없다면 재승인. refresh 재사용 탐지, 철회, session 정책을 별도 테스트.

## 7. 토큰 계약 및 내부 호출

### 외부 MCP Access Token 예시 (서명 전 payload)
```json
{
  "iss": "https://api.example.test",
  "sub": "member-1001",
  "aud": ["https://api.example.test/mcp"],
  "client_id": "client-claude-demo",
  "principal_type": "delegated_connection",
  "connection_id": "conn-501",
  "delegation_id": "dlg-901",
  "scope": "member:read member:profile:update",
  "jti": "at-123",
  "iat": 1797984000,
  "exp": 1797984300
}
```
예시 값은 설명용이며 실제 UUID/발급시간은 서버 생성. 등록된 agent를 확실히 인증한 이후에만 RFC 8693의 act.sub에 그 agent ID를 넣는다. 'MCP client label'은 agent의 증거가 아니다.

### Token Exchange (MCP → Auth → Member)

```mermaid
sequenceDiagram
  participant C as MCP Client
  participant P as MCP Server
  participant A as Auth Server
  participant M as Member API
  C->>P: tools/call + MCP access token
  P->>P: issuer/signature/aud/expiry/scope/claim 검사
  P->>A: RFC8693 exchange (MCP token, member audience, narrow scope, authenticated svc-mcp)
  A->>A: grant 활성 + caller/target/scope allowlist 검증
  A-->>P: short-lived downstream token
  P->>M: request + downstream bearer
  M->>M: token audience, subject, operation authorization
  M->>A: authenticated policy check (grant/identity/action)
  A-->>M: ALLOW or DENY
  M->>M: transaction + idempotency + audit
  M-->>P: result
  P-->>C: sanitized tool result
```

표준 grant_type = urn:ietf:params:oauth:grant-type:token-exchange. subject_token = MCP token; subject_token_type = urn:ietf:params:oauth:token-type:access_token; resource = internal Member API resource ID, scope = 현재 tool의 최소권한. client 인증은 private_key_jwt 또는 개발 환경 confidential-client secret(비밀관리), 서비스별 allowlist. 런타임 actor를 별도 인증하는 기능은 이후. token exchange 지원 자체는 Spring Authorization Server에 있지만 사용자 정의 delegation/actor/aud/resource 및 scope 축소 규칙은 반드시 구현 및 검증한다.

내부 토큰 예시(개념): iss 동일, sub=member-1001, aud=urn:service:member-api, client_id=svc-mcp, origin_client_id=client-claude-demo, connection_id=conn-501, delegation_id=dlg-901, principal_type=delegated_connection, act.sub=svc-mcp(교환 호출자로 인증된 서비스인 경우), scope=member:read, 짧은 exp. agent_id를 진짜 agent 인증 없이 생성하지 않는다. act는 실제 actor를, origin metadata는 출처를 표현한다.

내부 토큰 scope는 외부 token scope ∩ delegation scope ∩ caller가 허용된 scope ∩ 요청 scope로 제한. 만료는 원 토큰/위임 만료를 넘지 않음. 내부 토큰은 refresh 없음. MVP 제안 TTL: MCP 5분, 내부 30~60초, 위임 30일(예시이며 사용자 정책으로 확정). 교환을 허용한 confidential service만 호출 가능, browser/MCP public client의 직접 exchange 거절.

웹 사용자는 별도의 web client로 member audience access token을 받는다. principal_type=member, sub=member-id. Agent token을 user-only API(권한 관리, 비밀번호 변경, 가입)에 사용할 수 없다.

## 8. Gateway 및 공개 HTTP 경로

| Path / Method | 목적지 | 인증/권한 |
|---|---|---|
| GET/POST /login; GET/POST /signup | Auth | browser session, CSRF 보호 |
| GET/POST /oauth2/authorize | Auth | 로그인 및 consent; POST는 동의 제출, CSRF 보호 |
| GET /oauth2/consent | Auth | 동의 화면; 로그인 session |
| POST /oauth2/token | Auth | OAuth grant/client rules; public PKCE와 private service 구분 |
| POST /oauth2/revoke | Auth | OAuth client/grant rules |
| GET /.well-known/oauth-authorization-server | Auth | public |
| GET /oauth2/jwks | Auth | public keys only |
| GET /.well-known/oauth-protected-resource/mcp | MCP | public discovery |
| /mcp (protocol별 허용 method) | MCP | MCP용 access token; 미인증 401 + metadata |
| GET /api/v1/me | Member | web member token |
| PATCH /api/v1/me/profile | Member | web member token + scope |
| GET /api/v1/me/connections | Auth | owner-only web token/session |
| GET /api/v1/me/delegations | Auth | owner-only web token/session |
| POST /api/v1/me/delegations/{id}/revoke | Auth | owner-only; 필요 시 재인증 |
| POST /api/v1/me/connections/{id}/disconnect | Auth | owner-only; 하위 위임 전부 철회 |

내부: Member /internal/v1/me, /internal/v1/me/profile 등은 private 네트워크에서만 받고 member audience token과 svc-mcp 경로를 구별. Auth /internal/v1/delegations/check는 인증된 resource server만. API gateway에서 /internal/** 노출 금지. Gateway는 경로별 aud/scope 검증 정책 및 401 discovery header를 보존한다. 사용자 제공 X-Member-Id, X-Agent-Id, X-Delegation-Id 등 보안 헤더 제거. 인증 판단은 검증된 token/DB만 신뢰.

## 9. MCP Tool 계약

| Tool | Input | Scope | 효과 |
|---|---|---|---|
| whoami | 없음 | 연결 인증 | member id, client, connection/delegation, verified agent 여부 확인 |
| get_my_profile | 없음 | member:read | 본인 프로필 조회 |
| update_my_display_name | display_name, idempotency_key | member:profile:update | 본인 표시명 변경 |
| list_my_delegated_permissions | 없음 | 연결 인증 | 현재 연결에 위임된 scope/만료 조회; 다른 연결 관리 불가 |

일반 MCP client가 소유자나 agent ID를 지정하는 매개변수는 제공하지 않는다.
Tool 목록 필터링은 편의 기능이며 보안 경계가 아니다. 호출 시 매번 검사. MCP security context가 tool handler/async thread에 올바르게 전달되는지 실제 transport 통합 테스트 필요; ThreadLocal가 자동 유지된다고 가정 금지. MCP session ID는 authentication이 아님; 모든 HTTP 요청의 토큰 검사, 다중 사용자일 때 session isolation 확인.

MCP protocol 오류/도메인 오류 mapping: transport 미인증 401, OAuth scope 부족 403/insufficient_scope (명세 버전에 따름), 인증된 tool 실행의 정책 거절은 스펙의 적절한 tool error 구조와 안전한 code. JSON-RPC와 HTTP status를 임의로 혼용하지 않는다.

## 10. 인가 엔진 및 도메인 실행

```java
public record ActorContext(
    String memberId,
    String clientId,
    String principalType,
    String connectionId,
    String delegationId,
    String verifiedAgentId
) {}
// 요청 payload가 아니라 Resource Server가 검증한 JWT와
// authoritative connection/delegation 레코드에서 구축한다.
```

```text
authorize(context, action, target):
  verify issuer/signature/audience/expiry and token type
  reject malformed or missing mandatory claims
  require current account active
  require target owned by context.memberId (or explicit allowed resource)
  if delegated:
      load delegation by trusted delegation_id
      require active, not expired and connection active
      require connection.member_id == subject
      require connection registration == originating client registration
      require connection id and verified agent evidence match
      require action allowed by token scope AND DB scope AND resource policy
  else:
      require member-only access is intended and required scope
  return decision (default deny)
```

Auth policy response에 decision_id와 policy_version, reason_code 제공(토큰/비밀/PII 제외). 정책 서버 오류 시 변경 요청 fail-closed; MVP는 조회도 fail-closed. 내부 API가 외부 호출인지 허용된 서비스 호출인지 검증한다.

### 철회 의미와 경쟁 조건

철회 요청 처리: delegated owner 검증 → Auth DB transaction에서 status=REVOKED, revoked_at/version 변경 및 audit → 연결된 OAuth authorization/refresh 접근 차단. 기존 JWT가 유효해도 online policy check 이후 처리하는 다음 요청은 거절된다. Auth→Member 간 분산 경계로 인해 철회 직전에 이미 허용된 진행 중 요청은 완료될 수 있다. MVP에서는 이 경계를 문서화한다. '철회 성공 응답 뒤 어떤 변경도 커밋되지 않음'이라는 강한 보장이 필요해지면 별도의 fencing/commit coordinator 또는 정책과 상태 변경을 동일 트랜잭션 경계로 재배치해야 한다.

### 멱등성
member_id + principal_key(connection_id 또는 web principal) + operation + idempotency_key UNIQUE. 같은 key+hash는 최초 결과 돌려주고 다른 hash이면 409 또는 도메인 오류. 재호출도 인가를 먼저 확인하고, 변경/결과/업무 audit를 한 DB transaction에 저장. 동일 요청이 병렬로 들어와도 업무 변경 1회. 외부 side effect가 생기면 transactional outbox 추가.

## 11. 보안 및 위협 모델

| 위협 | 제어 |
|---|---|
| 회원 A가 B의 ID를 입력 | /me 기반, subject 서버 추출, ownership 검증 |
| 위조 agent/connection ID | trusted issuer signed claim + DB grant mapping; 임의 식별자 무시/거부 |
| token 재사용/탈취 | TLS, short TTL, secret rotation; bearer는 소지자 증명만, 실제 runtime 보증 아님. 향후 proof-of-possession(DPoP/mTLS) 검토 |
| 권한 확대/혼동된 대리인 | client 등록 allowlist, redirect exact-match, 최소 scope 및 downscope, target aud, MFA/재인증 옵션 |
| Token audience 혼용·compromised service | strict audience/issuer 검증, 교환 caller/target allowlist, internal network, 서비스별 인증 |
| 권한 철회 후 JWT 사용 | online checks, refresh disable, 짧은 TTL, in-flight 정책 명시 |
| 사용자 동의 없는 연결 | PKCE/state/CSRF, 동의 및 취소 감사, consent 재사용 정책 |
| Prompt injection/오용 | 도구 입력 신뢰 금지, 서버 policy, 민감 행위 별도 사용자 승인 |
| 교차 session 정보 노출 | 매 요청 bearer 검증, session과 principal 결합 테스트 |
| 로그에 credential 노출 | Authorization/header/token/password redaction, 감사 데이터 최소 수집 |

JWT 키는 개발 중에만 로컬 생성, 운영 key store/KMS 사용, 키 회전 및 JWKS 관리. 정상적인 access token으로 인증되었다는 사실은 모델이 누구인지, 사람이 직접 클릭했는지 증명하지 않는다.

## 12. 구현 로드맵

| Phase | 목적/작업 | 완료 기준 |
|---|---|---|
| P0 / 기술 스파이크 | BOM 호환, Gradle multi-project, Compose, PostgreSQL role/schema, 외부 client 선택, MCP revision 선택 | 4개 bootJar/health; smoke build, 실제 client OAuth 지원 확인 |
| P1 / 회원 인증 | Auth 가입/로그인, 계정 ID, issuer/JWKS, web OAuth PKCE, Member API /me, profile bootstrap | 가입→로그인→/me; A/B 회원 격리; 비인증 401 |
| P2 / OAuth 위임 | 사전등록 client, consent, connections/delegations/scopes, grant binding, revoked 상태/DB | 승인 scope만 token; 연결 목록/철회; refresh가 철회된 권한 복구하지 못함 |
| P3 / MCP 연결 | Protected Resource Metadata, discovery, Streamable HTTP, whoami/get_my_profile, MCP audience, exchange | 실제 외부 MCP client가 authorize→tool 성공; 잘못된 token/aud/agent 거절 |
| P4 / 실제 변경 | update_my_display_name, online policy, deterministic idempotency, atomic audit, revoke race test | 1회만 변경, scope 부족 거절, 철회 후 신규 요청 거절, 추적 가능 |
| P5 / 강화 | TLS 운영 구성을 준비, rate limit, key rotation, Observability, threat model, security tests | 실패 시 fail-closed, token leakage 0, CI green, 운영 체크리스트 |
| P6 / 확장 | Agent Registry와 key binding, DPoP/mTLS 검토, DCR/CIMD 호환성, transaction authorization | 제3자 런타임 식별이 실제 검증된 경우만 act/agent_id 발급 |

개발 순서는 P0 → P1 → P2 → P3 → P4 → P5. P6는 MVP 밖. 단계별 PR, ADR 업데이트, migration은 각 서비스 자산으로 독립 관리.

### 포트폴리오용 Git 이슈
- IAM-01~03: multi-project/compose/CI, auth foundation, member profile.
- IAM-04~06: clients, consent UI, delegation lifecycle + binding.
- IAM-07~09: auth discovery/resource metadata, MCP adapter, token exchange/downscope.
- IAM-10~12: actor context/authorization, mutating tool + idempotency, audit + tracing.
- IAM-13~15: integration/performance/security tests, revoke/refresh, formal specification.

## 13. 검증 계획

### 통합 테스트
| 케이스 | 기대 결과 |
|---|---|
| 비인증 MCP 호출 | 401 + 올바른 resource metadata |
| PKCE verifier 불일치 / code replay | 발급 거절 |
| 잘못된 redirect/resource/client | 거절 |
| MCP token을 Member API에 직접 사용 | invalid audience |
| web token을 MCP에 사용 | invalid audience |
| 권한 없는 client가 token exchange | 거절 |
| exchange scope 확대 또는 다른 audience | 거절 |
| 승인된 read | 본인 profile만 조회 |
| read-only delegation에서 update | 권한 거절 |
| 다른 회원 대상 요청 | 권한 거절 |
| agent_id/subject/connection_id 위조 | 거절 |
| unknown agent from host | 연결 식별만; agent ID를 보증하지 않음 |
| 계정 정지 또는 위임 만료·철회 | 신규 정책 검사에서 거절 |
| 철회된 grant refresh | 실패 |
| 동일 key 2회 / 동시 재시도 | 변경 및 감사 1회, 동일 결과 |
| 동일 key 다른 payload | 오류 |
| DB 변경 트랜잭션 rollback | 업무 감사도 rollback |
| Auth policy timeout | fail-closed |
| 서로 다른 사용자 MCP session 호출 | 정보 노출 없음 |
| 정책 검사 후 철회 race | 정의한 in-flight semantics 검증 |

JUnit + Security Test + Testcontainers + 실제 protocol client E2E. CI에서 모든 앱 컴파일, unit/integration, dependency/SBOM/security scan, Docker image build. 로컬 기본 명령(구현 완료 후): ./gradlew clean check, ./gradlew :apps:auth-server:bootRun, docker compose -f infra/compose.yaml up --build.

### TLA+ 검증 대상(후속 spec 구현, 아직 TLC 실행하지 않음)
Variables: accountStatus, connectionStatus, delegationStatus, scope, grantBinding, tokenClaims, authorizationDecision, executedRequests, auditRecords.
Actions: CreateConnection, Grant, IssueToken, ExchangeToken, Authorize, Execute, Revoke, Refresh, Retry.
Safety invariants:
- NoCrossMemberExecution: executed resource owner equals the authorized subject.
- NoPrivilegeEscalation: internal/executed scope is a subset of grant and input authorization.
- NoRefreshAfterRevocation: revoked delegation cannot authorize new refresh issuance.
- AtMostOnceEffect: one logical idempotency key produces at most one committed effect.
- AuditMatchesEffect: every committed mutation has matching audit record.
- NoAuthorizationAfterRevocation: new authorization decision after revoked state cannot allow.
- 실행 시작과 커밋 사이 철회는 별도 모델로 검증(강한 revocation 보장과 혼동 금지).

TLA+는 설계 모델의 안전성을 검증한다. 실제 Java 코드를 자동으로 증명한다고 주장하지 않고, state/transition mapping과 통합 테스트로 구현-명세 간 일치 여부를 검증.

## 14. 운영·관측
- request_id / trace_id, OAuth client ID, connection/delegation ID, action, policy decision, result와 latency를 structured log/trace에 기록.
- /actuator/health 및 readiness, metrics: auth failure rate, policy latency/error, token exchange failure, tool invocation, revoked denial, idempotency conflict.
- 감사 이벤트는 일반 운영 로그와 분리, append-only role 및 보존기간 정책. 원문 bearer token/login password/민감 tool input 로깅 금지.
- 로컬 Compose: gateway/auth/member/mcp/postgres. 운영에서는 TLS/secret storage/private network/backup/restore 검증 후 배포.

## 15. 공식 참고자료 및 검증 필요사항

- MCP Authorization: https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization
- Spring AI MCP Server: https://docs.spring.io/spring-ai/reference/mcp/server/index.html
- Spring AI MCP Streamable HTTP: https://docs.spring.io/spring-ai/reference/mcp/server/streamable-http.html
- Spring Authorization Server protocol endpoints: https://docs.spring.io/spring-authorization-server/reference/protocol-endpoints.html
- Spring Security Resource Server JWT: https://docs.spring.io/spring-security/reference/servlet/oauth2/resource-server/jwt.html
- Spring Authorization Server custom JWT claims: https://docs.spring.io/spring-authorization-server/reference/guides/how-to-custom-claims-authorities.html
- RFC 8693 OAuth 2.0 Token Exchange: https://www.rfc-editor.org/rfc/rfc8693
- GitHub App vs OAuth App: https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/differences-between-github-apps-and-oauth-apps
- Spring Cloud BOM compatibility: https://spring.io/projects/spring-cloud/
- Spring AI project setup: https://docs.spring.io/spring-ai/reference/get-started/project-setup.html

기술 버전 및 MCP host의 실제 호환성, RFC 8707 resource handling, token exchange 커스터마이징, public client refresh 처리, security context 전달은 구현 스파이크에서 검증할 사항이다. 이 문서는 아키텍처/계획이며 실제 Java 코드나 배포 상태, 모델 검사 통과 결과를 제공하지 않는다.
