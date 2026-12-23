------------------------ MODULE R20_AbandonedCleanup ------------------------
(* R20: 토큰으로 바뀌지 않은 채 code가 만료된 위임은 언젠가 끝난 상태가 된다. *)
EXTENDS Naturals
CONSTANTS Dlgs,
          SweepFrom,     \* "db": 정리할 때마다 DB에서 찾는다 / "memory": 만들 때 등록한 타이머
          MaxCrashes

VARIABLES up,
          dlg,           \* none, waiting(ACTIVE이고 토큰 없음), tokened(ACTIVE), ended
          codeExpired,
          timers,        \* 메모리에 등록한 정리 대상
          crashes
vars == <<up, dlg, codeExpired, timers, crashes>>

TypeOK ==
  /\ up \in BOOLEAN
  /\ dlg \in [Dlgs -> {"none", "waiting", "tokened", "ended"}]
  /\ codeExpired \in [Dlgs -> BOOLEAN]
  /\ timers \subseteq Dlgs
  /\ crashes \in 0..MaxCrashes

Init ==
  /\ up = TRUE
  /\ dlg = [d \in Dlgs |-> "none"] /\ codeExpired = [d \in Dlgs |-> FALSE]
  /\ timers = {} /\ crashes = 0

Consent(d) ==
  /\ up /\ dlg[d] = "none"
  /\ dlg' = [dlg EXCEPT ![d] = "waiting"]
  /\ timers' = timers \cup {d}
  /\ UNCHANGED <<up, codeExpired, crashes>>

ExchangeCode(d) ==
  /\ up /\ dlg[d] = "waiting" /\ ~codeExpired[d]
  /\ dlg' = [dlg EXCEPT ![d] = "tokened"]
  /\ UNCHANGED <<up, codeExpired, timers, crashes>>

\* 시간은 Auth가 죽어 있어도 흐른다.
CodeExpires(d) ==
  /\ dlg[d] = "waiting" /\ ~codeExpired[d]
  /\ codeExpired' = [codeExpired EXCEPT ![d] = TRUE]
  /\ UNCHANGED <<up, dlg, timers, crashes>>

Sweep(d) ==
  /\ up /\ dlg[d] = "waiting" /\ codeExpired[d]
  /\ SweepFrom = "db" \/ d \in timers
  /\ dlg' = [dlg EXCEPT ![d] = "ended"]
  /\ timers' = timers \ {d}
  /\ UNCHANGED <<up, codeExpired, crashes>>

Crash ==
  /\ up /\ crashes < MaxCrashes
  /\ up' = FALSE /\ crashes' = crashes + 1
  /\ timers' = {}
  /\ UNCHANGED <<dlg, codeExpired>>

Restart ==
  /\ ~up /\ up' = TRUE
  /\ UNCHANGED <<dlg, codeExpired, timers, crashes>>

Next ==
  \/ Crash \/ Restart
  \/ \E d \in Dlgs : Consent(d) \/ ExchangeCode(d) \/ CodeExpires(d) \/ Sweep(d)

\* Auth는 언젠가 다시 뜨고, 주기 작업은 계속 돈다.
Spec == Init /\ [][Next]_vars /\ WF_vars(Restart) /\ \A d \in Dlgs : WF_vars(Sweep(d))

AbandonedEventuallyEnds ==
  \A d \in Dlgs : (dlg[d] = "waiting" /\ codeExpired[d]) ~> (dlg[d] = "ended")

\* 도달 확인: 죽었다 살아난 뒤 정리된 위임과, 토큰을 받아 남은 위임이 함께 있다.
NeverCleanedAfterCrash ==
  ~(crashes = 1 /\ up /\ \E d, e \in Dlgs : dlg[d] = "ended" /\ dlg[e] = "tokened")
=============================================================================
