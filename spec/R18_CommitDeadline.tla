------------------------- MODULE R18_CommitDeadline -------------------------
(* R18: 커밋된 모든 변경은 커밋 직전의 확인에서 인가 결정 후 Limit가 지나지 않았다.
   now는 실제 시각이다. Auth의 시계는 Skew만큼 빠르다. *)
EXTENDS Naturals
CONSTANTS MaxTime, Limit, Skew,
          Design         \* "ownclock": 요청 직전부터 자기 시계로 재고 커밋 직전에 확인한다
                         \* "atbegin": 트랜잭션을 시작할 때만 확인한다
                         \* "authclock": Auth가 준 결정 시각과 자기 시계를 비교한다

VARIABLES now, pc,       \* new, asked, allowed, waiting(DB 잠금 대기), ready, committed, failed
          askedAt, decidedAt,
          readyAt        \* 커밋 직전 확인을 통과한 실제 시각
vars == <<now, pc, askedAt, decidedAt, readyAt>>

TypeOK ==
  /\ now \in 0..MaxTime
  /\ pc \in {"new", "asked", "allowed", "waiting", "ready", "committed", "failed"}
  /\ askedAt \in 0..MaxTime /\ decidedAt \in 0..MaxTime /\ readyAt \in 0..MaxTime

Init == now = 0 /\ pc = "new" /\ askedAt = 0 /\ decidedAt = 0 /\ readyAt = 0

Tick == now < MaxTime /\ now' = now + 1 /\ UNCHANGED <<pc, askedAt, decidedAt, readyAt>>

Ask ==
  /\ pc = "new" /\ pc' = "asked" /\ askedAt' = now
  /\ UNCHANGED <<now, decidedAt, readyAt>>

Allow ==
  /\ pc = "asked" /\ pc' = "allowed" /\ decidedAt' = now
  /\ UNCHANGED <<now, askedAt, readyAt>>

InTime ==
  IF Design = "authclock" THEN now <= decidedAt + Skew + Limit
  ELSE now <= askedAt + Limit

Begin ==
  /\ pc = "allowed"
  /\ pc' = IF InTime THEN "waiting" ELSE "failed"
  /\ UNCHANGED <<now, askedAt, decidedAt, readyAt>>

\* 잠금을 얻고 변경을 적용한 뒤, 커밋 직전에 다시 확인한다.
CheckBeforeCommit ==
  /\ pc = "waiting"
  /\ IF Design = "atbegin" \/ InTime
     THEN pc' = "ready" /\ readyAt' = now
     ELSE pc' = "failed" /\ UNCHANGED readyAt
  /\ UNCHANGED <<now, askedAt, decidedAt>>

\* 확인과 커밋 사이에도 시간이 흐를 수 있다. 이 틈은 규칙이 허용한다.
Commit ==
  /\ pc = "ready" /\ pc' = "committed"
  /\ UNCHANGED <<now, askedAt, decidedAt, readyAt>>

Next == Tick \/ Ask \/ Allow \/ Begin \/ CheckBeforeCommit \/ Commit
Spec == Init /\ [][Next]_vars

CommittedWithinLimit == pc = "committed" => readyAt <= decidedAt + Limit

\* 도달 확인이자 보장하지 않는 것: 실제 커밋은 상한을 조금 넘을 수 있다.
CommitInstantWithinLimit == pc = "ready" => now <= decidedAt + Limit
=============================================================================
