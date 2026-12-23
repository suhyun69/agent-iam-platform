package io.agentiam.observability;

import static org.assertj.core.api.Assertions.assertThat;

import io.micrometer.tracing.Tracer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.slf4j.LoggerFactory;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;

@ExtendWith(OutputCaptureExtension.class)
class TraceIdsTest {

    @EnableAutoConfiguration
    static class App {
    }

    /** {@code @SpringBootTest}는 tracing을 끄므로 앱을 직접 띄운다. */
    @Test
    void traceIdIsAvailableAndLogged(CapturedOutput output) {
        try (var context = new SpringApplicationBuilder(App.class).web(WebApplicationType.NONE)
                .profiles("local").run()) {
            var traceIds = context.getBean(TraceIds.class);
            assertThat(traceIds.current()).isEmpty();

            var tracer = context.getBean(Tracer.class);
            var span = tracer.nextSpan().start();
            try (var scope = tracer.withSpan(span)) {
                assertThat(traceIds.current()).hasValueSatisfying(id -> assertThat(id).matches("[0-9a-f]{32}"));
                LoggerFactory.getLogger("test").info("hello");
                assertThat(output.getAll()).contains("[" + traceIds.current().orElseThrow() + "]");
            } finally {
                span.end();
            }
        }
    }
}
