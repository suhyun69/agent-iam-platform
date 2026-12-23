package io.agentiam.api;

import static org.assertj.core.api.Assertions.assertThat;

import io.agentiam.api.PolicyDecision.Decision;
import io.agentiam.api.PolicyDecision.Reason;
import io.agentiam.security.Scopes;
import io.agentiam.test.TestDatabase;
import java.io.IOException;
import java.lang.reflect.RecordComponent;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.yaml.snakeyaml.Yaml;

/** {@code contracts/}의 파일과 DTO가 같은 이름을 쓰는지 확인한다. */
class ContractFilesTest {

    static final Path CONTRACTS = TestDatabase.repositoryRoot().resolve("contracts");
    static final String MEMBER = "member-api.openapi.yaml";
    static final String IAM = "iam-api.openapi.yaml";

    @Test
    void schemasMatchTheDtos() {
        assertProperties(MEMBER, ProfileResponse.class);
        assertProperties(MEMBER, UpdateProfileRequest.class);
        assertProperties(MEMBER, ApiError.class);
        assertProperties(IAM, PolicyCheckRequest.class);
        assertProperties(IAM, PolicyDecision.class);
        assertProperties(IAM, DelegationLookupRequest.class);
        assertProperties(IAM, DelegationView.class);
    }

    @Test
    void enumsMatch() {
        assertThat(property(MEMBER, "ApiError", "code")).isEqualTo(names(ErrorCode.values()));
        assertThat(property(IAM, "PolicyDecision", "reason")).isEqualTo(names(Reason.values()));
        assertThat(property(IAM, "PolicyDecision", "decision")).isEqualTo(names(Decision.values()));
        assertThat(property(IAM, "PolicyCheckRequest", "action")).isEqualTo(names(Action.values()));
    }

    @ParameterizedTest
    @ValueSource(strings = {MEMBER, IAM})
    void referencesResolve(String file) {
        assertThat(references(load(file))).isNotEmpty().allSatisfy(reference -> {
            var parts = reference.split("#/", 2);
            Object node = load(parts[0].isEmpty() ? file : parts[0]);
            for (var key : parts[1].split("/")) {
                node = map(node).get(key);
            }
            assertThat(node).isNotNull();
        });
    }

    @Test
    void scopesAreKnown() {
        assertThat(Arrays.stream(Action.values()).map(Action::requiredScope))
                .containsExactlyInAnyOrderElementsOf(Scopes.ALL);
        var used = Pattern.compile("(?:webToken|internalToken|serviceToken): \\[\"([^\"]+)\"]");
        for (var file : List.of(MEMBER, IAM)) {
            assertThat(used.matcher(read(file)).results().map(match -> match.group(1))).isNotEmpty()
                    .isSubsetOf(Scopes.MEMBER_READ, Scopes.MEMBER_PROFILE_UPDATE, Scopes.POLICY_CHECK,
                            Scopes.DELEGATION_READ);
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"whoami", "get_my_profile", "update_my_display_name", "list_my_delegated_permissions"})
    void toolsTakeNoIdentity(String name) {
        var tool = load("mcp-tools/" + name + ".json");
        var input = map(tool.get("inputSchema"));

        assertThat(tool.get("name")).isEqualTo(name);
        assertThat(input.get("additionalProperties")).isEqualTo(false);
        assertThat(map(input.get("properties")).keySet()).isSubsetOf("display_name", "idempotency_key");
        assertThat(tool.get("requiredScope")).isEqualTo(switch (name) {
            case "get_my_profile" -> Scopes.MEMBER_READ;
            case "update_my_display_name" -> Scopes.MEMBER_PROFILE_UPDATE;
            default -> null;
        });
    }

    @Test
    void displayNamePatternMatchesTheContract() {
        for (var good : List.of("a", "홍 길동", "가".repeat(50), "😀".repeat(50))) {
            assertThat(good).matches(UpdateProfileRequest.DISPLAY_NAME);
        }
        for (var bad : List.of("", " ", " a", "a ", "a\n", "a\nb", "a\u0000b", "\u200Ba", "\u3000a", "가".repeat(51))) {
            assertThat(bad).doesNotMatch(UpdateProfileRequest.DISPLAY_NAME);
        }
        assertThat(read(MEMBER)).contains("\"^" + ApiHeaders.IDEMPOTENCY_KEY_PATTERN + "$\"")
                .contains("name: " + ApiHeaders.IDEMPOTENCY_KEY);
        assertThat(read("mcp-tools/update_my_display_name.json"))
                .contains("\"^" + ApiHeaders.IDEMPOTENCY_KEY_PATTERN + "$\"");
    }

    private static void assertProperties(String file, Class<? extends Record> dto) {
        assertThat(map(schema(file, dto.getSimpleName()).get("properties")).keySet()).as(dto.getSimpleName())
                .containsExactlyInAnyOrderElementsOf(
                        Arrays.stream(dto.getRecordComponents()).map(RecordComponent::getName).toList());
    }

    private static Object property(String file, String schema, String property) {
        return map(map(schema(file, schema).get("properties")).get(property)).get("enum");
    }

    private static Map<String, Object> schema(String file, String name) {
        return map(map(map(load(file).get("components")).get("schemas")).get(name));
    }

    private static List<String> references(Object node) {
        return switch (node) {
            case Map<?, ?> map when map.get("$ref") instanceof String reference -> List.of(reference);
            case Map<?, ?> map -> map.values().stream().flatMap(value -> references(value).stream()).toList();
            case Collection<?> list -> list.stream().flatMap(value -> references(value).stream()).toList();
            case null, default -> List.of();
        };
    }

    private static List<String> names(Enum<?>[] values) {
        return Arrays.stream(values).map(Enum::name).toList();
    }

    private static Map<String, Object> load(String file) {
        return map(new Yaml().load(read(file)));
    }

    private static String read(String file) {
        try {
            return Files.readString(CONTRACTS.resolve(file));
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> map(Object node) {
        assertThat(node).isInstanceOf(Map.class);
        return (Map<String, Object>) node;
    }
}
