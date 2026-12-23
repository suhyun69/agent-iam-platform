package io.agentiam.e2e;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;
import javax.sql.DataSource;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;

/** {@code infra/compose.yaml}로 띄운 스택. 컨테이너를 멈추고 죽이며, DB를 들여다본다. 비밀번호는 공개된 로컬 값이다. */
final class Stack {

    static final DataSource IAM_DB = db("iam");
    static final DataSource MEMBER_DB = db("member");
    static final JdbcTemplate IAM = new JdbcTemplate(IAM_DB);
    static final JdbcTemplate MEMBER = new JdbcTemplate(MEMBER_DB);

    record Result(int exit, String output) {
    }

    private Stack() {
    }

    private static DataSource db(String role) {
        var port = System.getenv().getOrDefault("POSTGRES_PORT", "5432");
        return new DriverManagerDataSource(
                "jdbc:postgresql://localhost:" + port + "/agentiam?currentSchema=" + role, role, "local-only-" + role);
    }

    static Result compose(String... arguments) {
        var command = new ArrayList<>(List.of("docker", "compose", "-f", "infra/compose.yaml"));
        command.addAll(List.of(arguments));
        try {
            var output = File.createTempFile("compose", ".txt");
            try {
                var process = new ProcessBuilder(command).directory(new File(".."))
                        .redirectErrorStream(true).redirectOutput(output).start();
                process.getOutputStream().close();
                if (!process.waitFor(120, TimeUnit.SECONDS)) {
                    process.destroyForcibly();
                    throw new IllegalStateException("끝나지 않는다: " + command);
                }
                return new Result(process.exitValue(),
                        new String(Files.readAllBytes(output.toPath()), StandardCharsets.UTF_8));
            } finally {
                output.delete();
            }
        } catch (IOException e) {
            throw new IllegalStateException(e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(e);
        }
    }

    private static void must(String... arguments) {
        var result = compose(arguments);
        assertThat(result.exit()).as(result.output()).isZero();
    }

    /** 응답하지 않게 한다. 연결은 받지만 답이 없다. */
    static void pause(String service) {
        must("pause", service);
    }

    static void unpause(String service) {
        must("unpause", service);
    }

    /** SIGKILL. 하던 일을 마칠 틈이 없다. */
    static void kill(String service) {
        must("kill", service);
    }

    /** 다시 켜고 모두 healthy가 될 때까지 기다린다. */
    static void restore() {
        must("up", "-d", "--no-build", "--no-recreate", "--wait", "--wait-timeout", "90");
    }

    /** 운영자의 계정 명령. {@code disable}이나 {@code enable}이다. */
    static void account(String command, String email) {
        must("exec", "-T", "auth-server", "java", "-Dspring.profiles.active=local",
                "-Dloader.main=io.agentiam.auth.account.AccountCommand", "-cp", "/app/app.jar",
                "org.springframework.boot.loader.launch.PropertiesLauncher", command, email);
    }

    /** gateway를 거치지 않고 내부망에서 부른다. HTTP 상태를 준다. */
    static int inside(String url, String token) {
        var output = compose("exec", "-T", "gateway", "wget", "-S", "-qO-", "--header",
                "Authorization: Bearer " + token, url).output();
        var status = Pattern.compile("HTTP/1\\.1 (\\d{3})").matcher(output);
        assertThat(status.find()).as(output).isTrue();
        return Integer.parseInt(status.group(1));
    }

    static int count(JdbcTemplate db, String sql, Object... arguments) {
        return db.queryForObject("SELECT count(*) FROM " + sql, Integer.class, arguments);
    }
}
