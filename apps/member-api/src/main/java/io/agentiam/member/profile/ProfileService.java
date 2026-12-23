package io.agentiam.member.profile;

import io.agentiam.api.Action;
import io.agentiam.api.ProfileResponse;
import io.agentiam.member.audit.MemberAudit;
import io.agentiam.member.authorization.Authorization;
import io.agentiam.member.authorization.CommitDeadline;
import io.agentiam.member.idempotency.IdempotencyKey;
import io.agentiam.member.idempotency.IdempotencyStore;
import io.agentiam.tla.TlaAction;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/** 허용된 요청의 실행. 소유자는 언제나 인가된 회원이다. 메서드 하나가 DB 트랜잭션 하나다. */
@Service
class ProfileService {

    private final ProfileStore profiles;
    private final IdempotencyStore results;
    private final MemberAudit audit;
    private final CommitDeadline deadline;

    ProfileService(ProfileStore profiles, IdempotencyStore results, MemberAudit audit, CommitDeadline deadline) {
        this.profiles = profiles;
        this.results = results;
        this.audit = audit;
        this.deadline = deadline;
    }

    /** 감사까지 커밋된 뒤에 돌아간다. 커밋하지 못하면 예외가 나가 프로필을 응답하지 않는다. */
    @Transactional
    @TlaAction({"R01.Execute", "R08.Execute"})
    public ProfileResponse read(Authorization authorization) {
        var member = authorization.actor().memberId();
        profiles.ensure(member);
        var profile = profiles.read(member);
        audit.read(authorization.actor(), authorization.decisionId());
        return profile;
    }

    /** 멱등 기록, 변경, 감사가 함께 커밋되거나 모두 롤백된다. 저장된 결과가 있으면 아무것도 바꾸지 않는다. */
    @Transactional
    @TlaAction({"R01.Execute", "R08.Execute", "R14.Commit", "R15.Commit", "R15.Rollback", "R18.Commit"})
    public ProfileResponse update(Authorization authorization, String idempotencyKey, String displayName) {
        deadline.begin(authorization);
        var actor = authorization.actor();
        var key = IdempotencyKey.of(actor, Action.PROFILE_UPDATE, idempotencyKey);
        var first = results.claim(key, displayName, ProfileResponse.class);
        if (first.isPresent()) {
            return first.get();
        }
        profiles.ensure(actor.memberId());
        var profile = profiles.rename(actor.memberId(), displayName);
        audit.updated(actor, authorization.decisionId(), profile.version());
        results.save(key, profile);
        deadline.checkBeforeCommit(authorization);
        return profile;
    }
}
