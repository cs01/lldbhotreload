#!/usr/bin/env bash
# Runs each case in tests/cases under a real lldb session:
# build, stop at checkpoint(), edit lib.cpp, hotreload it, continue, compare output.
# Usage: tests/run.sh [case...]
set -u
root=$(cd "$(dirname "$0")/.." && pwd)
CXX=${CXX:-clang++}
LLDB=${LLDB:-lldb}
fail=0
ran=0
cases=("$@")
[ ${#cases[@]} -eq 0 ] && cases=($(ls "$root/tests/cases"))
for name in "${cases[@]}"; do
  src="$root/tests/cases/$name"
  work=$(mktemp -d)
  cp "$src"/*.cpp "$work"/
  ls "$src"/*.h > /dev/null 2>&1 && cp "$src"/*.h "$work"/
  (
    cd "$work" || exit 1
    for f in *.cpp; do
      $CXX -std=c++17 -g -O0 -c "$f" -o "${f%.cpp}.o" || exit 1
    done
    $CXX -g -rdynamic *.o -o prog || exit 1
    {
      echo "["
      sep=""
      for f in *.cpp; do
        printf '%s{"directory":"%s","command":"%s -std=c++17 -g -O0 -c %s","file":"%s"}' "$sep" "$work" "$CXX" "$f" "$f"
        sep=","
      done
      echo "]"
    } > compile_commands.json
    cat > cmds <<EOF
settings set target.disable-aslr false
command script import $root/src/hotreload.py
breakpoint set -n checkpoint
run
platform shell sed -i.bak -f $src/edit.sed $work/lib.cpp
hotreload $work/lib.cpp
continue
EOF
    timeout 180 $LLDB --batch -s cmds ./prog > out.txt 2>&1
  )
  ran=$((ran + 1))
  ok=1
  while IFS= read -r line; do
    [ -z "$line" ] && continue
    grep -qxF -- "$line" "$work/out.txt" || { ok=0; echo "  missing: $line"; }
  done < "$src/expect.txt"
  if [ $ok = 1 ]; then
    echo "PASS $name"
  else
    echo "FAIL $name"
    sed 's/^/    | /' "$work/out.txt" | tail -60
    fail=$((fail + 1))
  fi
  rm -rf "$work"
done
echo "$ran cases, $fail failed"
# Zero cases run is a failure too, so an empty case list can't pass.
[ "$ran" -gt 0 ] && [ "$fail" = 0 ]
