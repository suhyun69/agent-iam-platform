#!/usr/bin/env bash
# 모든 TLA+ 모델을 돌려 .cfg 첫머리의 "EXPECT:"와 비교한다.
#
#   spec/tlc.sh                      모든 모델
#   spec/tlc.sh R08                  요구사항 하나
#   spec/tlc.sh R08_bad_token_only   모델 하나
#   spec/tlc.sh -v R08_safe          TLC 출력(반례 포함)도 보여 준다
#
# 모델의 종류
#   R0N_safe.cfg   안전한 설계. 통과해야 한다
#   R0N_bad_*.cfg  잘못된 설계. 적어 둔 규칙에서 반례가 나와야 한다
#   R0N_reach.cfg  안전한 설계에서 중요한 상황이 실제로 생기는지 본다.
#                  "생기지 않는다"는 식이 깨져야 한다. 안 깨지면 safe의 통과는 의미가 없다
set -u
cd "$(dirname "$0")" || exit 2

VERSION=v1.8.0
SHA256=b6cd3c359d6b9f5ee8af6699fb8e0e87606cbbff644954fbe79fd8f4b68da6f7
JAR=.tools/tla2tools.jar

verbose=0
if [ "${1:-}" = "-v" ]; then verbose=1; shift; fi
filter=${1:-}

command -v java >/dev/null || { echo "java가 필요합니다" >&2; exit 2; }
if [ ! -f "$JAR" ]; then
  mkdir -p .tools
  curl -fsSL -o "$JAR.part" "https://github.com/tlaplus/tlaplus/releases/download/$VERSION/tla2tools.jar" \
    && mv "$JAR.part" "$JAR" || { echo "TLC를 내려받지 못했습니다" >&2; exit 2; }
fi
echo "$SHA256  $JAR" | shasum -a 256 -c - >/dev/null 2>&1 \
  || { echo "$JAR의 SHA-256이 $VERSION과 다릅니다" >&2; exit 2; }

work=$(mktemp -d) || exit 2
trap 'rm -rf "$work"' EXIT

total=0; failed=0
for cfg in R[0-9][0-9]_*.cfg; do
  model=${cfg%.cfg}
  case "$filter" in
    "") ;;
    R[0-9][0-9]) [ "${model%%_*}" = "$filter" ] || continue ;;
    *) [ "$model" = "${filter%.cfg}" ] || continue ;;
  esac
  total=$((total + 1))
  module=$(ls "${model%%_*}"_*.tla)
  expect=$(sed -n 's/^\\\* EXPECT: //p' "$cfg")
  out="$work/$model.txt"
  java -XX:+UseParallelGC -cp "$JAR" tlc2.TLC -workers 1 -deadlock -noGenerateSpecTE \
    -metadir "$work/states" -config "$cfg" "$module" >"$out" 2>&1

  # 처음 깨진 규칙의 이름을 찾는다.
  broken=$(sed -nE 's/^Error: (Invariant|Action property|Temporal property|Property) ([A-Za-z0-9_]+) (is|was) violated.*/\2/p' "$out" | head -1)
  if [ -z "$broken" ] && grep -q '^Error: Temporal properties were violated' "$out"; then
    broken=$(sed -n 's/^PROPERTIES //p' "$cfg")   # TLC가 이름을 주지 않는다. 속성은 모델마다 하나다
  fi
  if grep -q 'Model checking completed. No error has been found' "$out"; then actual=pass
  elif [ -n "$broken" ]; then actual="violate $broken"
  else actual="error"; fi

  states=$(sed -nE 's/^[0-9,]+ states generated, ([0-9,]+) distinct states found.*/\1/p' "$out" | tail -1)
  if [ "$actual" = "$expect" ]; then mark="OK  "; else mark="FAIL"; failed=$((failed + 1)); fi
  printf '%s %-32s %-42s 상태 %s\n' "$mark" "$model" "$actual" "${states:-?}"
  [ "$actual" = "$expect" ] || printf '     기대: %s\n' "$expect"
  if [ $verbose = 1 ] || [ "$actual" = error ]; then sed 's/^/     | /' "$out"; fi
done

[ $total -gt 0 ] || { echo "맞는 모델이 없습니다: $filter" >&2; exit 2; }

# 전체를 돌릴 때는 요구사항마다 명세와 두 종류의 모델이 있는지도 본다.
if [ -z "$filter" ]; then
  for id in $(sed -nE 's/^## (R[0-9][0-9]) .*/\1/p' ../docs/requirements.md); do
    for f in "$id"_*.tla "$id"_safe.cfg "$id"_bad_*.cfg "$id"_reach.cfg; do
      [ -f "$f" ] || { echo "FAIL $id: $f 없음"; failed=$((failed + 1)); }
    done
  done
fi

echo "모델 ${total}개 중 문제 ${failed}개"
[ $failed -eq 0 ]
