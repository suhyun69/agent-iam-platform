package io.agentiam.mcp.tool;

import io.modelcontextprotocol.json.McpJsonDefaults;
import io.modelcontextprotocol.spec.McpSchema.Tool;
import io.modelcontextprotocol.spec.McpSchema.ToolAnnotations;

/** client에 알리는 도구의 정의. {@code contracts/mcp-tools/*.json}과 같은지 {@code ToolContractTest}가 확인한다. */
final class ToolDefinitions {

    private static final String NO_INPUT = """
            {"type": "object", "additionalProperties": false, "properties": {}, "required": []}""";

    private static final String PROFILE = """
            {
              "type": "object",
              "additionalProperties": false,
              "properties": {
                "member_id": {"type": "string", "format": "uuid"},
                "display_name": {"type": "string"},
                "version": {"type": "integer"},
                "updated_at": {"type": "string", "format": "date-time"}
              },
              "required": ["member_id", "display_name", "version", "updated_at"]
            }""";

    static final Tool WHOAMI = tool("whoami", "연결 정보 확인",
            "이 연결이 어떤 회원, client, 위임으로 인증되었는지 확인한다.", true, NO_INPUT, """
            {
              "type": "object",
              "additionalProperties": false,
              "properties": {
                "member_id": {"type": "string", "format": "uuid"},
                "client_id": {"type": "string"},
                "client_name": {"type": "string"},
                "connection_id": {"type": "string", "format": "uuid"},
                "delegation_id": {"type": "string", "format": "uuid"},
                "agent_verified": {
                  "const": false,
                  "description": "이 서버는 어떤 agent가 부르는지 확인하지 못한다."
                }
              },
              "required": [
                "member_id", "client_id", "client_name", "connection_id", "delegation_id", "agent_verified"
              ]
            }""");

    static final Tool LIST_MY_DELEGATED_PERMISSIONS = tool("list_my_delegated_permissions", "위임된 권한 조회",
            "이 연결에 허용된 권한과 만료 시각을 조회한다.", true, NO_INPUT, """
            {
              "type": "object",
              "additionalProperties": false,
              "properties": {
                "delegation_id": {"type": "string", "format": "uuid"},
                "scopes": {"type": "array", "items": {"type": "string"}},
                "expires_at": {"type": "string", "format": "date-time"}
              },
              "required": ["delegation_id", "scopes", "expires_at"]
            }""");

    static final Tool GET_MY_PROFILE = tool("get_my_profile", "내 프로필 조회",
            "위임한 회원 본인의 프로필을 조회한다.", true, NO_INPUT, PROFILE);

    static final Tool UPDATE_MY_DISPLAY_NAME = tool("update_my_display_name", "내 표시명 변경",
            "위임한 회원 본인의 표시명을 바꾼다. 실패하거나 응답을 받지 못해 다시 부를 때는 같은 idempotency_key를 쓴다.",
            false, """
            {
              "type": "object",
              "additionalProperties": false,
              "properties": {
                "display_name": {
                  "type": "string",
                  "minLength": 1,
                  "maxLength": 50,
                  "description": "새 표시명. 앞뒤 공백 없이 1~50자."
                },
                "idempotency_key": {
                  "type": "string",
                  "pattern": "^[A-Za-z0-9._:-]{1,128}$",
                  "description": "변경 하나마다 새로 만드는 고유한 값(예: UUID)."
                }
              },
              "required": ["display_name", "idempotency_key"]
            }""", PROFILE);

    private ToolDefinitions() {
    }

    private static Tool tool(
            String name, String title, String description, boolean readOnly, String input, String output) {
        var json = McpJsonDefaults.getMapper();
        return Tool.builder(name, json, input)
                .title(title)
                .description(description)
                .outputSchema(json, output)
                .annotations(ToolAnnotations.builder().readOnlyHint(readOnly).destructiveHint(false)
                        .idempotentHint(true).openWorldHint(false).build())
                .build();
    }
}
