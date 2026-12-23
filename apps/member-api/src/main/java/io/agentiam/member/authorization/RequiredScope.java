package io.agentiam.member.authorization;

import io.agentiam.api.Action;
import io.agentiam.tla.TlaAction;
import java.util.function.Supplier;
import org.springframework.security.authorization.AuthorizationManager;
import org.springframework.security.authorization.AuthorizationResult;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.access.intercept.RequestAuthorizationContext;

/** 검증된 토큰에 이 작업의 scope가 있는지 본다. 위임의 scope는 뒤이어 Auth가 DB에서 확인한다(R05). */
record RequiredScope(Action action) implements AuthorizationManager<RequestAuthorizationContext> {

    /** 거절될 때 {@link SecurityConfiguration}이 어떤 작업이었는지 감사에 남긴다. */
    record Result(Action action, boolean isGranted) implements AuthorizationResult {
    }

    @Override
    @TlaAction("R05.Execute")
    public Result authorize(Supplier<? extends Authentication> caller, RequestAuthorizationContext request) {
        var authentication = caller.get();
        return new Result(action, authentication != null && authentication.isAuthenticated()
                && authentication.getAuthorities().stream()
                        .anyMatch(scope -> action.requiredScope().equals(scope.getAuthority())));
    }
}
