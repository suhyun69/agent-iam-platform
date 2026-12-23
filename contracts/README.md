# 계약

서비스 사이와 외부에 약속한 형식이다. `libs/api-contract`의 `ContractFilesTest`가 DTO와 어긋나는지 확인한다. 바꾸려면 먼저 묻는다.

| 파일 | 내용 |
|---|---|
| `member-api.openapi.yaml` | 프로필 조회와 변경 (웹, 내부) |
| `iam-api.openapi.yaml` | 연결 관리, 인가 결정, 위임 조회, 토큰 교환 |
| `mcp-tools/*.json` | MCP 도구. `requiredScope`는 우리 필드이며 client에 보내지 않는다 |

토큰의 claim은 `libs/security-contract`의 `TokenKind`에 있다.

## MCP 도구의 오류

- 토큰이 없거나 유효하지 않으면 도구를 실행하기 전에 HTTP 401과 `WWW-Authenticate`(resource metadata 주소)를 준다.
- 그 밖의 실패는 HTTP 200에 `isError: true`인 도구 결과로 준다. `structuredContent`는 없고, 글은 `코드: 설명` 한 줄이다. 코드는 `ApiError`의 `code`와 같다.
  - scope가 모자라면 `INSUFFICIENT_SCOPE`다. 위임의 scope는 늘릴 수 없으므로 다시 연결하라고 알린다.
  - 위임이 끝났으면 `ACCESS_DENIED`다.
  - 처리하는 동안 MCP 토큰이 만료되면 `UNAUTHENTICATED`다. 실행하지 않았으므로 다시 부르라고 알린다.
  - Auth나 Member가 답하지 않거나 5xx를 주면 `POLICY_UNAVAILABLE`, `COMMIT_DEADLINE_EXCEEDED`, `INTERNAL_ERROR` 중 하나다. 변경 여부를 모를 수 있으므로 같은 키로 다시 부르라고 알린다.
- 스키마에 없는 인자(`member_id`, `agent_id` 등)가 있으면 `INVALID_REQUEST`로 거절한다.
- 뒷단의 응답 본문, 내부 토큰, 내부 주소는 결과에 넣지 않는다.
