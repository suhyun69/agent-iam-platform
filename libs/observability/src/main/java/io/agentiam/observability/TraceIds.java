package io.agentiam.observability;

import io.micrometer.tracing.Tracer;
import java.util.Optional;

/** 지금 요청의 trace ID. 오류 응답과 감사에 넣는다. 추적용일 뿐 신원이나 권한의 근거로 쓰지 않는다. */
public class TraceIds {

    private final Tracer tracer;

    public TraceIds(Tracer tracer) {
        this.tracer = tracer;
    }

    public Optional<String> current() {
        return Optional.ofNullable(tracer.currentSpan())
                .map(span -> span.context().traceId())
                .filter(id -> !id.isBlank());
    }
}
