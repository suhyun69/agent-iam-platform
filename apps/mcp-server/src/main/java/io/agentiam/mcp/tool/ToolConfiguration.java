package io.agentiam.mcp.tool;

import com.fasterxml.jackson.annotation.JsonInclude;
import io.agentiam.api.ErrorCode;
import io.agentiam.api.ProfileResponse;
import io.agentiam.mcp.client.BackendException;
import io.agentiam.mcp.client.DelegationClient;
import io.agentiam.mcp.client.MemberClient;
import io.agentiam.mcp.security.McpCaller;
import io.agentiam.tla.TlaAction;
import io.modelcontextprotocol.common.McpTransportContext;
import io.modelcontextprotocol.json.McpJsonDefaults;
import io.modelcontextprotocol.json.schema.JsonSchemaValidator;
import io.modelcontextprotocol.server.McpServer.StatelessSyncSpecification;
import io.modelcontextprotocol.server.McpStatelessServerFeatures.SyncToolSpecification;
import io.modelcontextprotocol.spec.McpSchema.CallToolRequest;
import io.modelcontextprotocol.spec.McpSchema.CallToolResult;
import io.modelcontextprotocol.spec.McpSchema.ServerCapabilities;
import io.modelcontextprotocol.spec.McpSchema.Tool;
import java.util.List;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.ai.mcp.customizer.McpServerCustomizer;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import tools.jackson.databind.SerializationFeature;
import tools.jackson.databind.json.JsonMapper;

/** 도구 4개. 신원은 언제나 {@link McpCaller}에서만 얻고, 인자로 받지 않는다(R02). */
@Configuration(proxyBeanMethods = false)
class ToolConfiguration {

    /** 돌려주는 값은 도구의 출력 스키마를 따르는 {@code structuredContent}다. */
    private interface Handler {

        Map<String, Object> handle(McpCaller caller, Map<String, Object> arguments);
    }

    private static final Logger log = LoggerFactory.getLogger(ToolConfiguration.class);

    private final DelegationClient delegations;
    private final MemberClient members;
    private final JsonSchemaValidator schemas = McpJsonDefaults.getSchemaValidator();

    ToolConfiguration(DelegationClient delegations, MemberClient members) {
        this.delegations = delegations;
        this.members = members;
    }

    @Bean
    List<SyncToolSpecification> tools() {
        return List.of(
                tool(ToolDefinitions.WHOAMI, this::whoami),
                tool(ToolDefinitions.GET_MY_PROFILE, this::getMyProfile),
                tool(ToolDefinitions.UPDATE_MY_DISPLAY_NAME, this::updateMyDisplayName),
                tool(ToolDefinitions.LIST_MY_DELEGATED_PERMISSIONS, this::listMyDelegatedPermissions));
    }

    @Bean
    McpServerCustomizer<StatelessSyncSpecification> onlyTools() {
        return server -> server
                .capabilities(ServerCapabilities.builder().tools(false).build())
                .validateToolInputs(false); // SDK의 오류는 계약의 형식이 아니다. call()이 확인한다.
    }

    /**
     * 라이브러리의 기본값은 값이 null인 인자를 조용히 지운다. {@code "member_id": null}도 거절하도록 남겨 둔다.
     * HTTP API가 쓰는 mapper와 섞이지 않게 이름으로만 찾는다.
     */
    @Bean(defaultCandidate = false)
    JsonMapper mcpServerJsonMapper() {
        return JsonMapper.builder()
                .disable(SerializationFeature.FAIL_ON_EMPTY_BEANS)
                .changeDefaultPropertyInclusion(
                        ignored -> JsonInclude.Value.construct(JsonInclude.Include.NON_NULL, JsonInclude.Include.ALWAYS))
                .build();
    }

    private SyncToolSpecification tool(Tool tool, Handler handler) {
        return new SyncToolSpecification(tool, (context, request) -> call(tool, handler, context, request));
    }

    /** 신원은 이 HTTP 요청의 토큰에서 온다. DB 기록과의 대조는 뒷단이 부르는 Auth가 한다. */
    @TlaAction("R02.Call")
    private CallToolResult call(Tool tool, Handler handler, McpTransportContext context, CallToolRequest request) {
        var changes = !tool.annotations().readOnlyHint();
        try {
            Map<String, Object> arguments = request.arguments() == null ? Map.of() : request.arguments();
            if (!schemas.validate(tool.inputSchema(), arguments).valid()) {
                return ToolErrors.result(ErrorCode.INVALID_REQUEST, changes);
            }
            return CallToolResult.builder()
                    .structuredContent(handler.handle(McpCaller.from(context), arguments)).build();
        } catch (BackendException e) {
            log.warn("{} 실패: {} ({})", tool.name(), e.code(), e.getMessage());
            return ToolErrors.result(e.code(), changes);
        } catch (RuntimeException e) {
            // SDK에 넘기면 예외 메시지가 client에 간다.
            log.error("{}에서 예상하지 못한 오류", tool.name(), e);
            return ToolErrors.result(ErrorCode.INTERNAL_ERROR, changes);
        }
    }

    private Map<String, Object> whoami(McpCaller caller, Map<String, Object> arguments) {
        var delegation = delegations.lookup(caller.actor());
        return Map.of(
                "member_id", delegation.memberId().toString(),
                "client_id", delegation.clientId(),
                "client_name", delegation.clientName(),
                "connection_id", delegation.connectionId().toString(),
                "delegation_id", delegation.delegationId().toString(),
                "agent_verified", delegation.agentVerified());
    }

    private Map<String, Object> listMyDelegatedPermissions(McpCaller caller, Map<String, Object> arguments) {
        var delegation = delegations.lookup(caller.actor());
        return Map.of(
                "delegation_id", delegation.delegationId().toString(),
                "scopes", delegation.scopes(),
                "expires_at", delegation.expiresAt().toString());
    }

    private Map<String, Object> getMyProfile(McpCaller caller, Map<String, Object> arguments) {
        return profile(members.read(caller.actor(), caller.token()));
    }

    private Map<String, Object> updateMyDisplayName(McpCaller caller, Map<String, Object> arguments) {
        return profile(members.rename(caller.actor(), caller.token(),
                (String) arguments.get("display_name"), (String) arguments.get("idempotency_key")));
    }

    private static Map<String, Object> profile(ProfileResponse profile) {
        return Map.of(
                "member_id", profile.memberId().toString(),
                "display_name", profile.displayName(),
                "version", profile.version(),
                "updated_at", profile.updatedAt().toString());
    }
}
