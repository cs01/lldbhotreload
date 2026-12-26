#!/usr/bin/env bash
# Runs each case in tests/cases under a real lldb session:
# build, stop at checkpoint(), edit lib.cpp and lib.h, hotreload lib.cpp,
# continue, then look for each line of expect.txt in the session's output.
# Optional per case: pre.lldb (commands before the reload), post.lldb (after
# it, before the last continue), second.sed (a second edit and reload, done
# at the stop that post.lldb arranges).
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
    edit="sed -i.bak -f $src/edit.sed $work/lib.cpp"
    [ -e lib.h ] && edit="$edit $work/lib.h"
    {
      echo "settings set target.disable-aslr false"
      echo "command script import $root/src/hotreload.py"
      echo "breakpoint set -n checkpoint"
      echo "run"
      [ -e "$src/pre.lldb" ] && cat "$src/pre.lldb"
      echo "platform shell $edit"
      echo "hotreload $work/lib.cpp"
      [ -e "$src/post.lldb" ] && cat "$src/post.lldb"
      echo "continue"
      if [ -e "$src/second.sed" ]; then
        echo "platform shell sed -i.bak -f $src/second.sed $work/lib.cpp"
        echo "hotreload $work/lib.cpp"
        echo "continue"
      fi
    } > cmds
    timeout 180 $LLDB --batch -s cmds ./prog 2>&1 | tr -d '\r' > out.txt
  )
  ran=$((ran + 1))
  ok=1
  # expect.<system>.txt pins what a platform does differently.
  expect="$src/expect.txt"
  [ -e "$src/expect.$(uname -s).txt" ] && expect="$src/expect.$(uname -s).txt"
  while IFS= read -r line; do
    [ -z "$line" ] && continue
    grep -qF -- "$line" "$work/out.txt" || { ok=0; echo "  missing: $line"; }
  done < "$expect"
  if [ $ok = 1 ]; then
    echo "PASS $name"
  else
    echo "FAIL $name"
    sed 's/^/    | /' "$work/out.txt" | tail -70
    fail=$((fail + 1))
  fi
  rm -rf "$work"
done
echo "$ran cases, $fail failed"
# Zero cases run is a failure too, so an empty case list can't pass.
[ "$ran" -gt 0 ] && [ "$fail" = 0 ]
