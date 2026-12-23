package io.agentiam.spec;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.MatchResult;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * {@code spec/}과 {@code docs/plan.md}에 적힌 이름. 모두 {@code R08.Revoke} 형식이다.
 *
 * @param actions {@code Next}에서 일어나는 액션
 * @param rules 안전한 설계의 모델이 검사하는 불변식과 시간 속성. {@code TypeOK}는 뺀다
 * @param plan 계획의 액션 배정표. 값은 작업 번호나 {@code 구현 없음}으로 시작하는 이유다
 */
record Spec(Map<String, String> titles, Set<String> actions, Set<String> rules, Set<String> variables,
        Set<String> constants, Map<String, String> plan) {

    private static final Pattern DEFINITION = Pattern.compile(
            "^(\\w+)(?:\\([^)]*\\))? *==(.*?)(?=^\\w+(?:\\([^)]*\\))? *==|\\z)", Pattern.MULTILINE | Pattern.DOTALL);
    private static final Pattern NEXT = Pattern.compile("^Next ==(.*?)^\\w+ ==", Pattern.MULTILINE | Pattern.DOTALL);
    private static final Pattern WORD = Pattern.compile("\\w+");
    private static final Pattern CHECKED =
            Pattern.compile("^(?:INVARIANTS?|PROPERT(?:Y|IES))\\s+(.*)$", Pattern.MULTILINE);
    private static final Pattern ASSIGNMENT = Pattern.compile("^\\| (R\\d\\d) \\| (\\w+) \\| (.*) \\|$", Pattern.MULTILINE);

    static Spec read() {
        var titles = new TreeMap<String, String>();
        var actions = new TreeSet<String>();
        var rules = new TreeSet<String>();
        var variables = new TreeSet<String>();
        var constants = new TreeSet<String>();
        for (var file : files(Path.of(System.getProperty("spec.dir")))) {
            var name = file.getFileName().toString();
            var id = name.substring(0, 3);
            if (name.endsWith(".tla")) {
                var source = read(file);
                titles.put(id, name.substring(0, name.length() - ".tla".length()));
                var module = withoutComments(source);
                // 다음 상태를 정하지 않는 정의(집합, 보조 식)는 액션이 아니다.
                var defined = matches(DEFINITION, module)
                        .filter(m -> m.group(2).contains("'") || m.group(2).contains("UNCHANGED"))
                        .map(m -> m.group(1)).collect(Collectors.toSet());
                var next = matches(NEXT, module).findFirst().orElseThrow().group(1);
                matches(WORD, next).map(MatchResult::group).filter(defined::contains)
                        .forEach(action -> actions.add(id + "." + action));
                declared(module, "VARIABLES").forEach(each -> variables.add(id + "." + each));
                declared(module, "CONSTANTS").forEach(each -> constants.add(id + "." + each));
            } else if (name.endsWith("_safe.cfg")) {
                matches(CHECKED, read(file)).flatMap(m -> Arrays.stream(m.group(1).trim().split("\\s+")))
                        .filter(rule -> !rule.equals("TypeOK")).forEach(rule -> rules.add(id + "." + rule));
            }
        }
        var plan = new TreeMap<String, String>();
        matches(ASSIGNMENT, read(Path.of(System.getProperty("spec.plan")))).forEach(m -> {
            if (plan.put(m.group(1) + "." + m.group(2), m.group(3)) != null) {
                throw new IllegalStateException("두 번 배정된 액션: " + m.group());
            }
        });
        return new Spec(titles, actions, rules, variables, constants, plan);
    }

    /** 작업에 배정된 액션. 나머지는 환경, 다른 명세가 대표하는 것, 일부러 넣은 잘못된 설계다. */
    Set<String> assigned() {
        return plan.entrySet().stream().filter(each -> !each.getValue().startsWith("구현 없음"))
                .map(Map.Entry::getKey).collect(Collectors.toCollection(TreeSet::new));
    }

    /** 선언은 빈 줄이나 다음 정의에서 끝난다. */
    private static List<String> declared(String module, String keyword) {
        return matches(Pattern.compile("^" + keyword + "\\s+(.*?)(?=\\n\\s*\\n|^\\w+ ==)",
                Pattern.MULTILINE | Pattern.DOTALL), module)
                .flatMap(m -> matches(WORD, m.group(1)).map(MatchResult::group)).toList();
    }

    private static String withoutComments(String source) {
        return source.replaceAll("(?s)\\(\\*.*?\\*\\)", "").replaceAll("\\\\\\*[^\\n]*", "");
    }

    private static Stream<MatchResult> matches(Pattern pattern, String text) {
        return pattern.matcher(text).results();
    }

    private static List<Path> files(Path directory) {
        try (var files = Files.list(directory)) {
            return files.filter(Files::isRegularFile).filter(file -> file.getFileName().toString().startsWith("R"))
                    .sorted().toList();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private static String read(Path file) {
        try {
            return Files.readString(file);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}
