package io.agentiam.member.profile;

import io.agentiam.api.Action;
import io.agentiam.api.ApiHeaders;
import io.agentiam.api.ProfileResponse;
import io.agentiam.api.UpdateProfileRequest;
import io.agentiam.member.authorization.Authorizer;
import io.agentiam.security.ActorContext;
import io.agentiam.tla.TlaAction;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Pattern;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RestController;

/** 웹 경로와 내부 경로는 받는 토큰만 다르고 하는 일은 같다. 인가를 받은 뒤에 DB 트랜잭션을 연다. */
@RestController
class ProfileController {

    private final Authorizer authorizer;
    private final ProfileService profiles;

    ProfileController(Authorizer authorizer, ProfileService profiles) {
        this.authorizer = authorizer;
        this.profiles = profiles;
    }

    @GetMapping({"/api/v1/me", "/internal/v1/me"})
    @TlaAction("R21.Respond")
    ProfileResponse read(@AuthenticationPrincipal ActorContext actor) {
        return profiles.read(authorizer.authorize(actor, Action.PROFILE_READ));
    }

    @PatchMapping({"/api/v1/me/profile", "/internal/v1/me/profile"})
    ProfileResponse update(
            @AuthenticationPrincipal ActorContext actor,
            @RequestHeader(ApiHeaders.IDEMPOTENCY_KEY) @Pattern(regexp = ApiHeaders.IDEMPOTENCY_KEY_PATTERN) String key,
            @RequestBody @Valid UpdateProfileRequest request) {
        var authorization = authorizer.authorize(actor, Action.PROFILE_UPDATE);
        return profiles.update(authorization, key, request.displayName());
    }
}
