package io.agentiam.member.authorization;

import io.agentiam.api.ErrorCode;
import io.agentiam.member.config.ApiException;
import io.agentiam.member.config.MemberProperties;
import io.agentiam.tla.TlaAction;
import io.agentiam.tla.TlaConstant;
import java.time.Duration;
import java.util.function.LongSupplier;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

/**
 * 허용된 변경의 시간 상한(R18). 결정은 요청한 뒤에 내려지므로 요청 직전부터 자기 단조 시계로 재면 Auth의 시계와
 * 달라도 상한이 늘어나지 않는다.
 */
@Component
public class CommitDeadline {

    @TlaConstant("R18.Limit")
    private final Duration limit;
    private final LongSupplier nanoTime;

    @Autowired
    CommitDeadline(MemberProperties properties) {
        this(properties.policy().maxAgeAtCommit(), System::nanoTime);
    }

    CommitDeadline(Duration limit, LongSupplier nanoTime) {
        this.limit = limit;
        this.nanoTime = nanoTime;
    }

    long now() {
        return nanoTime.getAsLong();
    }

    /** 변경 트랜잭션의 첫 일. 이미 늦었으면 잠금을 기다리지 않는다. */
    @TlaAction("R18.Begin")
    public void begin(Authorization authorization) {
        requireInTime(authorization);
    }

    /** 변경 트랜잭션의 마지막 일. 잠금을 기다린 시간까지 센다. 이 확인과 커밋 사이의 짧은 틈은 남는다(Q1). */
    @TlaAction("R18.CheckBeforeCommit")
    public void checkBeforeCommit(Authorization authorization) {
        requireInTime(authorization);
    }

    private void requireInTime(Authorization authorization) {
        if (now() - authorization.askedAt() > limit.toNanos()) {
            throw new ApiException(ErrorCode.COMMIT_DEADLINE_EXCEEDED,
                    "인가 후 시간이 지나 변경하지 않았다. 같은 키로 다시 시도한다");
        }
    }
}
