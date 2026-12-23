package io.agentiam.observability;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.slf4j.LoggerFactory;
import org.slf4j.MDC;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.logging.LoggingSystem;
import org.springframework.boot.test.json.JsonContentAssert;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;

/** 앱이 실제로 쓰는 로그 설정을 띄워 콘솔에 나온 글자를 확인한다. */
@ExtendWith(OutputCaptureExtension.class)
class LoggingTest {

    static final List<String> SECRETS = List.of("hunter2", "opaque-refresh", "opaque-mdc", "opaque-cause");

    @AfterEach
    void resetLogging() {
        LoggingSystem.get(getClass().getClassLoader()).cleanUp();
    }

    @ParameterizedTest
    @ValueSource(strings = {"local", "prod"})
    void messageExceptionAndMdcAreMasked(String profile, CapturedOutput output) {
        MDC.put("token", "opaque-mdc");
        try (var context = new SpringApplicationBuilder(Object.class).web(WebApplicationType.NONE)
                .profiles(profile).run()) {
            assertThat(context.isRunning()).isTrue();
            LoggerFactory.getLogger("test").warn("login password={} refresh_token={}, 회원", "hunter2",
                    "opaque-refresh", new IllegalStateException("bad token=opaque-cause"));
        } finally {
            MDC.clear();
        }

        var lines = output.getAll().lines().filter(line -> line.contains("login password=")).toList();
        assertThat(lines).hasSize(1);
        assertThat(lines.getFirst()).contains("***", "회원").startsWith(profile.equals("prod") ? "{" : "");
        if (profile.equals("prod")) {
            // 가린 뒤에도 읽을 수 있는 JSON이어야 한다.
            new JsonContentAssert(LoggingTest.class, lines.getFirst())
                    .extractingJsonPathStringValue("$.token").isEqualTo("***");
        }
        assertThat(output.getAll()).contains("IllegalStateException").doesNotContain(SECRETS);
    }
}
