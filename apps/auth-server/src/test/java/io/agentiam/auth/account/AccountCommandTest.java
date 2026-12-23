package io.agentiam.auth.account;

import static io.agentiam.auth.account.MemberBrowser.newEmail;
import static org.assertj.core.api.Assertions.assertThat;

import io.agentiam.auth.contract.DelegationLifecycle;
import io.agentiam.auth.delegation.DelegationFixture;
import io.agentiam.test.TestDatabase;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.ScheduledAnnotationBeanPostProcessor;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.context.WebApplicationContext;

@SpringBootTest
@ActiveProfiles("local")
@Import(TestDatabase.Iam.class)
class AccountCommandTest {

    @Autowired
    JdbcTemplate jdbc;

    @Autowired
    TransactionTemplate transaction;

    @Autowired
    DelegationLifecycle lifecycle;

    @Value("${spring.datasource.url}")
    String url;

    @Value("${spring.datasource.password}")
    String password;

    DelegationFixture fixture;

    @BeforeEach
    void setUp() {
        fixture = new DelegationFixture(jdbc, transaction, lifecycle);
    }

    @Test
    void disableEndsEveryDelegationAndEnableRevivesNone() {
        var member = fixture.member();
        var first = fixture.consent(member);
        var second = fixture.consent(member);

        assertThat(run("disable", member.toString())).isEqualTo(AccountCommand.OK);

        assertThat(status(member)).isEqualTo("DISABLED");
        fixture.assertEnded(first, "REVOKED", "ACCOUNT_DISABLED");
        fixture.assertEnded(second, "REVOKED", "ACCOUNT_DISABLED");

        assertThat(run("enable", member.toString())).isEqualTo(AccountCommand.OK);

        assertThat(status(member)).isEqualTo("ACTIVE");
        assertThat(fixture.activeDelegations(member)).isZero();
        assertThat(fixture.audits(member)).contains("ACCOUNT_DISABLED", "ACCOUNT_ENABLED");
    }

    @Test
    void repeatingSucceedsWithoutAnotherAudit() {
        var member = fixture.member();
        assertThat(run("enable", member.toString())).isEqualTo(AccountCommand.OK);
        assertThat(run("disable", member.toString())).isEqualTo(AccountCommand.OK);
        assertThat(run("disable", member.toString())).isEqualTo(AccountCommand.OK);
        assertThat(fixture.audits(member)).containsExactly("ACCOUNT_DISABLED");
    }

    @Test
    void acceptsEmailInAnyCase() {
        var member = fixture.member();
        assertThat(run("disable", (member + "@example.test").toUpperCase(Locale.ROOT))).isEqualTo(AccountCommand.OK);
        assertThat(status(member)).isEqualTo("DISABLED");
    }

    @Test
    void exitCodeTellsWhatWentWrong() {
        assertThat(run("disable", UUID.randomUUID().toString())).isEqualTo(AccountCommand.NOT_FOUND);
        assertThat(run("disable", newEmail())).isEqualTo(AccountCommand.NOT_FOUND);
        assertThat(run("disable", "아무개")).isEqualTo(AccountCommand.NOT_FOUND);
        assertThat(run("disable")).isEqualTo(AccountCommand.USAGE);
        assertThat(run("delete", UUID.randomUUID().toString())).isEqualTo(AccountCommand.USAGE);
        assertThat(run(Map.of("DB_URL", "jdbc:postgresql://localhost:1/none", "DB_PASSWORD", "x"),
                "disable", UUID.randomUUID().toString())).isEqualTo(AccountCommand.FAILED);
    }

    @Test
    void startsNeitherWebServerNorScheduledJobsNorMigrations() {
        try (var context = AccountCommand.start(database())) {
            assertThat(context).isNotInstanceOf(WebApplicationContext.class);
            assertThat(context.getBeansOfType(ScheduledAnnotationBeanPostProcessor.class)).isEmpty();
            assertThat(context.getBeansOfType(Flyway.class)).isEmpty();
        }
    }

    /** 실제 프로세스의 종료 코드. */
    @Test
    void processExitsWithTheResult() throws Exception {
        var member = fixture.member();
        assertThat(exec("disable", member.toString())).isEqualTo(AccountCommand.OK);
        assertThat(status(member)).isEqualTo("DISABLED");
        assertThat(exec("enable", UUID.randomUUID().toString())).isEqualTo(AccountCommand.NOT_FOUND);
    }

    private int exec(String... args) throws Exception {
        var command = new ArrayList<>(List.of(
                Path.of(System.getProperty("java.home"), "bin", "java").toString(),
                "-cp", System.getProperty("java.class.path"), AccountCommand.class.getName()));
        command.addAll(List.of(args));
        var process = new ProcessBuilder(command).redirectErrorStream(true)
                .redirectOutput(ProcessBuilder.Redirect.DISCARD);
        process.environment().putAll(Map.of("DB_URL", url, "DB_PASSWORD", password));
        return process.start().waitFor();
    }

    private int run(String... args) {
        return run(database(), args);
    }

    private static int run(Map<String, Object> properties, String... args) {
        return AccountCommand.run(args, properties,
                new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8));
    }

    private Map<String, Object> database() {
        return Map.of("DB_URL", url, "DB_PASSWORD", password);
    }

    private String status(UUID member) {
        return jdbc.queryForObject("SELECT status FROM accounts WHERE member_id = ?", String.class, member);
    }
}
