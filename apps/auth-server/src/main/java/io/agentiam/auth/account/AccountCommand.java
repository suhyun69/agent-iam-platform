package io.agentiam.auth.account;

import io.agentiam.auth.contract.DelegationLifecycle;
import io.agentiam.observability.TraceIds;
import io.micrometer.tracing.Tracer;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.springframework.boot.Banner;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.autoconfigure.ImportAutoConfiguration;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.jdbc.autoconfigure.DataSourceAutoConfiguration;
import org.springframework.boot.jdbc.autoconfigure.DataSourceTransactionManagerAutoConfiguration;
import org.springframework.boot.jdbc.autoconfigure.JdbcClientAutoConfiguration;
import org.springframework.boot.jdbc.autoconfigure.JdbcTemplateAutoConfiguration;
import org.springframework.boot.transaction.autoconfigure.TransactionAutoConfiguration;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.ComponentScan;
import org.springframework.context.annotation.FilterType;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.scheduling.annotation.EnableScheduling;

/**
 * 운영자가 계정을 정지하고 푸는 명령(Q3). HTTP로는 열지 않는다. 서버와 다른 시작 클래스라 웹 서버, migration, 주기 작업이
 * 돌지 않는다. {@code DB_URL}과 {@code DB_PASSWORD}만 있으면 된다.
 *
 * <pre>
 * java -Dloader.main=io.agentiam.auth.account.AccountCommand -cp app.jar \
 *     org.springframework.boot.loader.launch.PropertiesLauncher disable 회원ID나_이메일
 * </pre>
 */
public final class AccountCommand {

    /** 계정이 요청한 상태다. 이미 그 상태였어도 같으므로 다시 실행해도 된다. */
    static final int OK = 0;
    /** 실행하지 못했거나 결과를 모른다. 다시 실행한다. */
    static final int FAILED = 1;
    static final int USAGE = 2;
    static final int NOT_FOUND = 3;

    /** stereotype 애노테이션을 붙이지 않는다. 붙이면 서버의 component scan이 가져간다. */
    @ImportAutoConfiguration({DataSourceAutoConfiguration.class, DataSourceTransactionManagerAutoConfiguration.class,
            TransactionAutoConfiguration.class, JdbcTemplateAutoConfiguration.class, JdbcClientAutoConfiguration.class})
    @ComponentScan(basePackages = {"io.agentiam.auth.delegation", "io.agentiam.auth.audit"},
            excludeFilters = @ComponentScan.Filter(type = FilterType.ANNOTATION, classes = EnableScheduling.class))
    static class Context {

        @Bean
        TraceIds traceIds() {
            return new TraceIds(Tracer.NOOP);
        }
    }

    private AccountCommand() {
    }

    public static void main(String[] args) {
        // 컨테이너의 locale이 POSIX여도 한글이 깨지지 않게 한다.
        var out = new PrintStream(System.out, true, StandardCharsets.UTF_8);
        System.exit(run(args, Map.of(), out));
    }

    /** @param properties 우선순위가 가장 낮은 설정 */
    static int run(String[] args, Map<String, Object> properties, PrintStream out) {
        if (args.length != 2 || !(args[0].equals("disable") || args[0].equals("enable"))) {
            out.println("사용법: (disable|enable) <회원 ID 또는 이메일>");
            return USAGE;
        }
        try (var context = start(properties)) {
            var member = find(context.getBean(JdbcClient.class), args[1]);
            if (member.isEmpty()) {
                out.println("계정이 없다");
                return NOT_FOUND;
            }
            out.println(change(context.getBean(DelegationLifecycle.class), args[0].equals("disable"), member.get())
                    + ": member=" + member.get());
            return OK;
        } catch (RuntimeException e) {
            out.println("실행하지 못했다. 상태가 바뀌었는지 알 수 없으므로 다시 실행한다: " + e);
            return FAILED;
        }
    }

    static ConfigurableApplicationContext start(Map<String, Object> properties) {
        return new SpringApplicationBuilder(Context.class)
                .web(WebApplicationType.NONE)
                .bannerMode(Banner.Mode.OFF)
                .logStartupInfo(false)
                .properties("logging.level.root=warn")
                .properties(properties)
                .run();
    }

    private static String change(DelegationLifecycle lifecycle, boolean disable, UUID member) {
        if (disable) {
            return lifecycle.disableAccount(member) ? "계정을 정지하고 모든 위임을 끝냈다" : "이미 정지된 계정이다";
        }
        return lifecycle.enableAccount(member) ? "정지를 풀었다" : "정지되지 않은 계정이다";
    }

    private static Optional<UUID> find(JdbcClient jdbc, String idOrEmail) {
        if (idOrEmail.contains("@")) {
            return Email.normalize(idOrEmail).flatMap(email -> jdbc
                    .sql("SELECT member_id FROM accounts WHERE email = ?").param(email).query(UUID.class).optional());
        }
        try {
            return jdbc.sql("SELECT member_id FROM accounts WHERE member_id = ?")
                    .param(UUID.fromString(idOrEmail)).query(UUID.class).optional();
        } catch (IllegalArgumentException e) {
            return Optional.empty();
        }
    }
}
