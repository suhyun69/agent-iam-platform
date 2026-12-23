package io.agentiam.auth.exchange;

import io.agentiam.api.PolicyDecision.Reason;

/** MCP 토큰은 맞지만 위임이 교환을 허용하지 않는다. 이유는 감사에만 남긴다. */
final class ExchangeDeniedException extends RuntimeException {

    private final Reason reason;

    ExchangeDeniedException(Reason reason) {
        super(reason.name(), null, false, false);
        this.reason = reason;
    }

    Reason reason() {
        return reason;
    }
}
