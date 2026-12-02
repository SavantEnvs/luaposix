#!/usr/bin/env bash
#
# mayhem/build.sh — build the luaposix fuzz harnesses and the known-answer test runner.
#
# luaposix's own build (luke/luarocks) produces one shared object per Lua module; here we compile
# upstream's amalgamation ext/posix/posix.c (it #includes every module) into a single object that
# defines all 28 luaopen_posix_* entry points, and link it with Lua 5.4 (apt liblua5.4-dev, static).
#   - fuzz build: posix.c with $SANITIZER_FLAGS $DEBUG_FLAGS -> mayhem/out/fuzz_<t> (+ -standalone)
#   - test build: posix.c with normal flags -> mayhem/out/lp_selftest (run by mayhem/test.sh)
# Re-runnable and offline: every input is in the tree or the image; outputs go to the gitignored
# mayhem/out/.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${STANDALONE_FUZZ_MAIN:=/opt/mayhem/StandaloneFuzzTargetMain.c}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${SRC:=/mayhem}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"
OUT=mayhem/out
mkdir -p "$OUT"

LUA_INC=/usr/include/lua5.4
LUA_LIB=/usr/lib/x86_64-linux-gnu/liblua5.4.a
[ -f "$LUA_LIB" ] || LUA_LIB="$(ls /usr/lib/*/liblua5.4.a | head -1)"

# What luke's configure step would detect on Linux/glibc (see lukefile + ext/posix/*.c).
DEFS=(-DPACKAGE='"luaposix"' -DVERSION='"mayhem"' -D_GNU_SOURCE
      -DHAVE_NET_IF_H -DHAVE_LINUX_NETLINK_H -DHAVE_LINUX_IF_PACKET_H
      -DHAVE_SYS_MSG_H -DHAVE_MSGRCV -DHAVE_MSGSND -DHAVE_SYSV_MESSAGING
      -DHAVE_STATVFS -DHAVE_SCHED_H -DHAVE_SCHED_GETSCHEDULER -DHAVE_SCHED_SETSCHEDULER
      -DHAVE_POSIX_FADVISE -DHAVE_FUTIMENS -DHAVE_UTIMENSAT -DHAVE_STAT_ST_MTIM
      -DHAVE_TM_GMTOFF -DHAVE_TM_ZONE -DHAVE_CLOCK_GETTIME -DHAVE_CRYPT -DHAVE_CRYPT_H
      -DHAVE_DECL_FDATASYNC -DHAVE_FDATASYNC -DHAVE_GETHOSTID -DHAVE_SETGROUPS
      -DHAVE_TERMIOS_H -DHAVE_WS_XPIXEL -DHAVE_WS_YPIXEL)
INCS=(-I"$LUA_INC" -Iext/include -Iext/posix)
LIBS=("$LUA_LIB" -lm -ldl -lcrypt)

# 1) luaposix itself, instrumented. Two object sets: with SanitizerCoverage for the libFuzzer
#    binaries (-fsanitize=fuzzer-no-link), and without it for the standalone reproducers (which
#    must link without the libFuzzer runtime, also when SANITIZER_FLAGS is empty).
COV_FLAGS="${LIB_FUZZING_ENGINE/-fsanitize=fuzzer/-fsanitize=fuzzer-no-link}"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS $COV_FLAGS -O1 "${DEFS[@]}" "${INCS[@]}" -w -c ext/posix/posix.c -o "$OUT/posix_fuzz.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -O1 "${DEFS[@]}" "${INCS[@]}" -w -c ext/posix/posix.c -o "$OUT/posix_sa.o"
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.cc -o "$OUT/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$OUT/standalone_main.o"

# 2) one libFuzzer binary + one standalone reproducer per harness
for h in mayhem/harnesses/fuzz_*.c; do
  t="$(basename "$h" .c)"
  $CC $SANITIZER_FLAGS $DEBUG_FLAGS $COV_FLAGS -O1 -D_GNU_SOURCE -I"$LUA_INC" -c "$h" -o "$OUT/$t.o"
  $CC $SANITIZER_FLAGS $DEBUG_FLAGS -O1 -D_GNU_SOURCE -I"$LUA_INC" -c "$h" -o "$OUT/$t-sa.o"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$OUT/$t.o" "$OUT/posix_fuzz.o" "$OUT/lsan_off.o" \
       "${LIBS[@]}" -o "$OUT/$t"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS "$OUT/$t-sa.o" "$OUT/standalone_main.o" "$OUT/posix_sa.o" "$OUT/lsan_off.o" \
       "${LIBS[@]}" -o "$OUT/$t-standalone"
done

# 3) the known-answer test runner, with normal flags (no sanitizers)
$CC -O2 $COVERAGE_FLAGS "${DEFS[@]}" "${INCS[@]}" -w -c ext/posix/posix.c -o "$OUT/posix_test.o"
$CC -O2 $COVERAGE_FLAGS -I"$LUA_INC" mayhem/test/lp_selftest.c "$OUT/posix_test.o" "${LIBS[@]}" -o "$OUT/lp_selftest"
echo "build.sh: built $(ls mayhem/harnesses/fuzz_*.c | wc -l) harnesses and lp_selftest"
