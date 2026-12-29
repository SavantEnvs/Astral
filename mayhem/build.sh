#!/usr/bin/env bash
#
# mayhem/build.sh — build this repo's fuzz harness(es). EDIT per repo.
#
# Runs inside the commit image (mayhem/Dockerfile) as `mayhem` in /mayhem. The base image
# (ghcr.io/savantenvs/base) already exports the build contract — use these, don't redefine:
#   CC, CXX             stock clang / clang++
#   LIB_FUZZING_ENGINE  -fsanitize=fuzzer   (link into each harness that has a LLVMFuzzer entry)
#   SANITIZER_FLAGS     -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer
#                       (ASan + UBSan, both set to HALT — so Mayhem catches memory AND UB defects)
#   DEBUG_FLAGS         -g -gdwarf-3   (DWARF debug info — always on for fuzz/standalone builds,
#                       independent of the sanitizer off-switch; DWARF version must be < 4)
#   RUST_DEBUG_FLAGS    -C debuginfo=2 -C force-frame-pointers=yes -C llvm-args=-gdwarf-3
#                       (thread through RUSTFLAGS on every cargo-fuzz build)
#   GO_DEBUG_FLAGS      -gcflags=all=-N -l
#                       (thread through go build / go-fuzz-build so the linked ELF keeps symbols)
#   SRC                 /mayhem (the repo source)
#
# Contract: build EVERYTHING here — one runnable binary per fuzz harness, AND the project's test
# suite (so mayhem/test.sh only has to RUN it, never compile). Keep it ADDITIVE (build upstream as
# upstream documents; don't edit upstream files). IMPORTANT: build the PROJECT ITSELF with
# $SANITIZER_FLAGS and $DEBUG_FLAGS (not just the harness) so the fuzzed code is instrumented
# AND carries DWARF < 4 symbols — otherwise ASan/UBSan only see the harness, not the library
# you're trying to find bugs in, and backtraces won't resolve project source lines. Build the TEST
# suite with the project's NORMAL flags (a clean, independent build) so test.sh stays an honest
# functional oracle and won't false-fail on benign UB. Leave the test binary/runner where test.sh
# expects it.
set -euo pipefail

# clang rejects SOURCE_DATE_EPOCH='' (empty) — it must be unset or a valid integer.
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

# Build knobs come from the ENVIRONMENT (overridable), with sane defaults — no if-statements,
# just parameter-expansion fallbacks. Default sanitizers are the base's ASan+UBSan (halting); override
# per build via the Dockerfile's `--build-arg SANITIZER_FLAGS="..."`.
# NB: SANITIZER_FLAGS uses `=` (no colon) on purpose — `=` only fills when the var is UNSET, so an
# explicit EMPTY value (`--build-arg SANITIZER_FLAGS=`) is honored and builds with NO sanitizers
# (useful when you want the program's natural crash / full backtrace, not an ASan report). The other
# knobs use `:=` (default on empty too). MAYHEM_JOBS sets build parallelism (falls back to nproc).
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
# DEBUG_FLAGS carries DWARF debug info INDEPENDENTLY of the sanitizer off-switch (so an empty
# SANITIZER_FLAGS still yields DWARF symbols). DWARF MUST be < 4 (Mayhem triage can't read >=4); clang-19's
# plain `-g` emits DWARF-5, so `-gdwarf-3` is explicit. Apply $DEBUG_FLAGS to the fuzz/harness/standalone
# builds (NOT the test/oracle build). Rust/Go carry the same intent via their language flags below.
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${RUST_DEBUG_FLAGS:=-C debuginfo=2 -C force-frame-pointers=yes -C llvm-args=-gdwarf-3}"
: "${GO_DEBUG_FLAGS:=-gcflags=all=-N -l}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
# COVERAGE_FLAGS: empty by default → no effect on the normal oracle build. Set it via the Dockerfile's
# `--build-arg COVERAGE_FLAGS="-fprofile-instr-generate -fcoverage-mapping"` to instrument the TEST
# build for source-coverage measurement (how much of the project the test suite actually exercises —
# a quality signal for the oracle; complements the anti-reward-hack sabotage check). APPEND it to the
# test build's compile+link flags in step 3 (NOT the fuzz build); after `test.sh` runs, merge with
# `llvm-profdata` and report with `llvm-cov`. Empty value is honored (`=`, not `:=`).
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS RUST_DEBUG_FLAGS GO_DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"

# Astral is a bootable x86-64 kernel (built by jinx into an image); it has no host build. Each harness
# compiles the real kernel parser source (kernel-src/...) on the host together with small stand-ins for
# the kernel services it calls (mayhem/stubs/*.h for the generated limine.h/printf.h headers,
# mayhem/kstubs_common.c for panic/locks/%gs, and the vfs calls inside each harness).
# Nothing is fetched, so the build is air-gapped and re-runnable.
INC="-I$SRC/mayhem/stubs -I$SRC/kernel-src/include -I$SRC/kernel-src/include/x86-64"
CFLAGS_COMMON="-ffreestanding -std=gnu17 -w $INC"
OUT=/mayhem

# leak sanitizer off (docs/rules/c.md): linked into every fuzz and standalone binary
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.cc" -o "$OUT/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$OUT/standalone_main.o"

# The filesystem drivers also link the real iovec, hashtable and ringbuffer code, plus fs_stubs.c (the
# kernel services they call). The kernel free()/realloc() are renamed so fs_stubs.c can track and
# release every allocation after each input.
FS_LIBS="$SRC/mayhem/fs_stubs.c $SRC/kernel-src/io/iovec.c $SRC/kernel-src/lib/hashtable.c $SRC/kernel-src/lib/ringbuffer.c"
FAT_SRCS="$SRC/kernel-src/fs/fat/fatfs_dir.c $SRC/kernel-src/fs/fat/fatfs_fat.c $SRC/kernel-src/fs/fat/fatfs_rw.c"
FS_DEFS="-Dfree=mayhem_free -Drealloc=mayhem_realloc"

build_target() { # <name> <extra cflags> <extra sources...>
  local t=$1 extra=$2; shift 2
  $CC $SANITIZER_FLAGS $DEBUG_FLAGS $CFLAGS_COMMON $extra $LIB_FUZZING_ENGINE \
      "$SRC/mayhem/$t.c" "$SRC/mayhem/kstubs_common.c" "$@" "$OUT/lsan_off.o" -o "$OUT/$t"
  $CC $SANITIZER_FLAGS $DEBUG_FLAGS $CFLAGS_COMMON $extra \
      "$SRC/mayhem/$t.c" "$SRC/mayhem/kstubs_common.c" "$@" "$OUT/standalone_main.o" "$OUT/lsan_off.o" -o "$OUT/$t-standalone"
}
NET_SRCS="$SRC/mayhem/net_stubs.c $SRC/kernel-src/io/net/eth.c $SRC/kernel-src/io/net/ipv4.c $SRC/kernel-src/io/net/raw.c $SRC/kernel-src/io/iovec.c $SRC/kernel-src/lib/ringbuffer.c"
# the 802.11 stack is a self-contained library behind a small kernel interface (host version: u80211_host.c)
U80211=$SRC/kernel-src/io/net/u80211
U80211_SRCS="$SRC/mayhem/u80211_host.c $(ls $U80211/src/*.c)"
U80211_INC="-I$U80211/include"
build_target fuzz_kernel_args ""
build_target fuzz_initrd ""
build_target fuzz_u80211 "$U80211_INC" $U80211_SRCS
build_target fuzz_net "" $NET_SRCS
build_target fuzz_ext2 "$FS_DEFS" $FS_LIBS
build_target fuzz_fat "$FS_DEFS" $FS_LIBS $FAT_SRCS

# Test suite: known-answer selftests over the same parsers, project's NORMAL flags (no sanitizers).
for t in kernel_args initrd; do
  $CC -O1 -g $COVERAGE_FLAGS $CFLAGS_COMMON "$SRC/mayhem/selftest_$t.c" "$SRC/mayhem/kstubs_common.c" \
      -o "$OUT/selftest_$t"
done
$CC -O1 -g $COVERAGE_FLAGS $CFLAGS_COMMON $U80211_INC "$SRC/mayhem/selftest_u80211.c" $U80211_SRCS -o "$OUT/selftest_u80211"
$CC -O1 -g $COVERAGE_FLAGS $CFLAGS_COMMON "$SRC/mayhem/selftest_net.c" "$SRC/mayhem/kstubs_common.c" \
    $NET_SRCS -o "$OUT/selftest_net"
$CC -O1 -g $COVERAGE_FLAGS $CFLAGS_COMMON $FS_DEFS "$SRC/mayhem/selftest_fat.c" "$SRC/mayhem/kstubs_common.c" \
    $FS_LIBS $FAT_SRCS -o "$OUT/selftest_fat"
$CC -O1 -g $COVERAGE_FLAGS $CFLAGS_COMMON $FS_DEFS "$SRC/mayhem/selftest_ext2.c" "$SRC/mayhem/kstubs_common.c" \
    $FS_LIBS -o "$OUT/selftest_ext2"
