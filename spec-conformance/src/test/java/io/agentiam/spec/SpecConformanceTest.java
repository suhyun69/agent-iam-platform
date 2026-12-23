package io.agentiam.spec;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;

/** 명세, 계획, 코드의 이름이 서로 맞는지 본다. 이름이 맞는 것일 뿐, 코드가 명세대로 동작한다는 증명은 아니다. */
class SpecConformanceTest {

    private static final Spec SPEC = Spec.read();
    private static final Code CODE = Code.read();

    @Test
    void 계획은_명세의_모든_액션을_다룬다() {
        assertThat(SPEC.actions()).isNotEmpty();
        assertThat(SPEC.plan().keySet()).containsExactlyInAnyOrderElementsOf(SPEC.actions());
    }

    /** 잘못된 설계와 환경의 액션을 구현했다고 적은 곳도 여기서 걸린다. */
    @Test
    void 배정된_액션만_모두_구현되어_있다() {
        assertThat(CODE.actions().keySet()).containsExactlyInAnyOrderElementsOf(SPEC.assigned());
    }

    @Test
    void 모든_규칙에_실행되는_테스트가_있다() {
        assertThat(SPEC.rules()).isNotEmpty();
        assertThat(CODE.rules().keySet()).containsExactlyInAnyOrderElementsOf(SPEC.rules());
        assertThat(CODE.notTests()).isEmpty();
    }

    @Test
    void 변수와_상수는_명세에_있는_이름만_가리킨다() {
        assertThat(CODE.variables()).isNotEmpty();
        assertThat(CODE.constants()).isNotEmpty();
        assertThat(Code.unknown(CODE.variables(), SPEC.variables())).isEmpty();
        assertThat(Code.unknown(CODE.constants(), SPEC.constants())).isEmpty();
    }

    /** 고칠 때는 {@code ./gradlew :spec-conformance:test -PwriteSpecMapping}으로 다시 만든다. */
    @Test
    void 대응표가_코드와_같다() throws IOException {
        var file = Path.of(System.getProperty("spec.mapping"));
        if (Boolean.getBoolean("spec.mapping.write")) {
            Files.writeString(file, mapping());
        }
        assertThat(file).as("./gradlew :spec-conformance:test -PwriteSpecMapping").hasContent(mapping());
    }

    private static String mapping() {
        var text = new StringBuilder("""
                # 명세와 코드의 대응

                코드의 `@Tla*` 애노테이션에서 만든 표다. 직접 고치지 말고 `./gradlew :spec-conformance:test -PwriteSpecMapping`으로 다시 만든다. `SpecConformanceTest`가 코드와 같은지 확인한다.

                이름이 대응한다는 뜻이며, 코드가 명세대로 동작한다는 증명은 아니다. 동작은 규칙마다 적힌 테스트와 end-to-end가 확인한다.
                """);
        SPEC.titles().forEach((id, title) -> {
            text.append("\n## ").append(title).append("\n\n| 액션 | 구현 |\n|---|---|\n");
            SPEC.plan().forEach((name, assignment) -> {
                if (name.startsWith(id + ".")) {
                    var places = CODE.actions().get(name);
                    row(text, name, places == null ? assignment : code(places));
                }
            });
            text.append("\n| 규칙 | 테스트 |\n|---|---|\n");
            rows(text, id, CODE.rules());
            if (has(id, CODE.variables()) || has(id, CODE.constants())) {
                text.append("\n| 변수와 상수 | 코드 |\n|---|---|\n");
                rows(text, id, CODE.variables());
                rows(text, id, CODE.constants());
            }
        });
        return text.toString();
    }

    private static boolean has(String id, Map<String, Set<String>> names) {
        return names.keySet().stream().anyMatch(name -> name.startsWith(id + "."));
    }

    private static void rows(StringBuilder text, String id, Map<String, Set<String>> names) {
        names.forEach((name, places) -> {
            if (name.startsWith(id + ".")) {
                row(text, name, code(places));
            }
        });
    }

    private static void row(StringBuilder text, String name, String value) {
        text.append("| ").append(name.substring(4)).append(" | ").append(value).append(" |\n");
    }

    private static String code(Set<String> places) {
        return places.stream().map(place -> "`" + place + "`").collect(Collectors.joining(", "));
    }
}
