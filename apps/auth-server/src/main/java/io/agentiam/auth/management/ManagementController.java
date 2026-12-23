package io.agentiam.auth.management;

import io.agentiam.api.ApiError;
import io.agentiam.api.ErrorCode;
import io.agentiam.auth.contract.DelegationLifecycle;
import io.agentiam.auth.contract.EndReason;
import io.agentiam.auth.management.MemberGrants.Connection;
import io.agentiam.auth.management.MemberGrants.Delegation;
import io.agentiam.observability.TraceIds;
import java.security.Principal;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.method.annotation.MethodArgumentTypeMismatchException;

/**
 * 회원이 자기 연결과 위임을 관리한다. 회원은 로그인한 session에서만 얻는다. 로그인, 계정 상태, CSRF는
 * {@code auth.account}의 보안 체인이 먼저 확인한다.
 */
@RestController
@RequestMapping("/api/v1/me")
class ManagementController {

    private static final Logger log = LoggerFactory.getLogger(ManagementController.class);

    private final MemberGrants grants;
    private final DelegationLifecycle lifecycle;
    private final TraceIds traceIds;

    ManagementController(MemberGrants grants, DelegationLifecycle lifecycle, TraceIds traceIds) {
        this.grants = grants;
        this.lifecycle = lifecycle;
        this.traceIds = traceIds;
    }

    @GetMapping("/connections")
    List<Connection> connections(Principal session) {
        return grants.activeConnections(member(session));
    }

    @GetMapping("/delegations")
    List<Delegation> delegations(Principal session) {
        return grants.delegations(member(session));
    }

    @PostMapping("/delegations/{id}/revoke")
    ResponseEntity<Object> revoke(Principal session, @PathVariable UUID id) {
        return end(grants.ownDelegation(member(session), id), EndReason.MEMBER_REVOKED);
    }

    @PostMapping("/connections/{id}/disconnect")
    ResponseEntity<Object> disconnect(Principal session, @PathVariable UUID id) {
        return end(grants.delegationOfOwnConnection(member(session), id), EndReason.CONNECTION_DISCONNECTED);
    }

    /** 이미 끝난 위임이어도 성공이다(Q15). 남의 것과 없는 것은 똑같이 404다. */
    private ResponseEntity<Object> end(Optional<UUID> ownDelegation, EndReason reason) {
        if (ownDelegation.isEmpty()) {
            return notFound();
        }
        lifecycle.end(ownDelegation.get(), reason);
        return ResponseEntity.noContent().build();
    }

    /** 계약에 없는 경로나 메서드, UUID가 아닌 ID. */
    @RequestMapping("/**")
    @ExceptionHandler(MethodArgumentTypeMismatchException.class)
    ResponseEntity<Object> notFound() {
        return error(ErrorCode.NOT_FOUND, "없는 대상이다");
    }

    @ExceptionHandler
    ResponseEntity<Object> unexpected(Exception e) {
        log.error("관리 요청을 처리하지 못했다", e);
        return error(ErrorCode.INTERNAL_ERROR, "요청을 처리하지 못했다");
    }

    private static UUID member(Principal session) {
        return UUID.fromString(session.getName());
    }

    private ResponseEntity<Object> error(ErrorCode code, String detail) {
        return ResponseEntity.status(code.status()).contentType(MediaType.parseMediaType(ApiError.MEDIA_TYPE))
                .body(ApiError.of(code, detail, traceIds.current().orElse(null)));
    }
}
