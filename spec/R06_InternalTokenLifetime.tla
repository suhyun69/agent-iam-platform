--------------------- MODULE R06_InternalTokenLifetime ---------------------
(* R06: 발급된 모든 내부 토큰의 만료 시각은 원래 MCP 토큰과 위임의
   만료 시각 중 어느 것보다도 늦지 않다. *)
EXTENDS Naturals
CONSTANTS MaxTime,
          Ttl,           \* 내부 토큰의 최대 수명
          Bound          \* "both" / "none": 고정 수명 / "mcponly": 위임 만료를 빠뜨림

VARIABLES now, mcpExp, dlgExp,
          issued         \* 발급된 내부 토큰의 만료 시각
vars == <<now, mcpExp, dlgExp, issued>>

Min(a, b) == IF a < b THEN a ELSE b

TypeOK ==
  /\ now \in 0..MaxTime /\ mcpExp \in 1..MaxTime /\ dlgExp \in 1..MaxTime
  /\ issued \subseteq 0..(MaxTime + Ttl)

Init == now = 0 /\ mcpExp \in 1..MaxTime /\ dlgExp \in 1..MaxTime /\ issued = {}

Tick == now < MaxTime /\ now' = now + 1 /\ UNCHANGED <<mcpExp, dlgExp, issued>>

ExchangeToken ==
  /\ now < mcpExp /\ now < dlgExp
  /\ issued' = issued \cup
       {CASE Bound = "both"    -> Min(now + Ttl, Min(mcpExp, dlgExp))
          [] Bound = "mcponly" -> Min(now + Ttl, mcpExp)
          [] Bound = "none"    -> now + Ttl}
  /\ UNCHANGED <<now, mcpExp, dlgExp>>

Next == Tick \/ ExchangeToken
Spec == Init /\ [][Next]_vars

InternalNotLongerThanSource == \A e \in issued : e <= mcpExp /\ e <= dlgExp

\* 도달 확인: 원래 만료 때문에 수명이 짧아진 토큰이 있다.
NeverShortened == ~ \E e \in issued : e = Min(mcpExp, dlgExp) /\ e < Ttl
=============================================================================
