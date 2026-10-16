# Build the dynamic-algo reference verifiers and test fixtures.
# See README.md. Not part of the bitmarkd build: these are reference/debug tools.
#
#   make              build the .wasm modules
#   make selftest     build + run each algo's self-test (native and wasm32)
#   make aot          compile the .wasm to .aot with the in-tree wamrc
#   make harness      build the standalone bridge/store harnesses
#   make keccak_grind native nonce grinder for keccak, driven by mine_solution.py
#   make clean

CLANG     ?= clang
WASMTIME  ?= wasmtime
# The companion compiler built by the main tree (src/Makefile.am), and the runtime
# static lib the harnesses link against.
WAMRC     ?= ../../src/wamr/build-wamrc/wamrc
SRCROOT   ?= ../../src

# Freestanding wasm32: no libc, no start function. The algos export what they need
# via __attribute__((export_name(...))), so no --export flags are required.
WASMFLAGS := --target=wasm32 -O2 -nostdlib -Wl,--no-entry

# Pinned per-arch AOT target, mirroring dynamicalgo::PinnedAotTarget() (doc sec 8.3).
# -mcpu=native is FORBIDDEN: an +avx2 .aot SIGILLs on a non-AVX2 host.
AOTFLAGS  := --target=x86_64 --cpu=x86-64-v2 --opt-level=3 --size-level=3

ALGOS     := keccak_algo whirlpool_algo
FIXTURES  := chain_probe
WASM      := $(addsuffix .wasm,$(ALGOS) $(FIXTURES))

.PHONY: all selftest aot harness check clean
all: $(WASM)

# The real test suite: asserts every documented ABI behaviour against the node's own
# RunAlgoVerify and ModuleStore. Builds whatever it needs first.
check: $(WASM) aot harness
	@./run-tests.sh

%.wasm: %.c
	$(CLANG) $(WASMFLAGS) -o $@ $<

# Each algo self-tests twice: natively against published hash vectors, and in wasm32
# through its exported selftest() (which also exercises verify()'s ABI). A non-zero
# return from selftest() is a failure; the native build prints its vectors.
selftest:
	@for a in $(ALGOS); do \
	  printf '%-18s native  : ' $$a; \
	  $(CLANG) -O2 -DTEST -o /tmp/$$a.native $$a.c 2>/dev/null && /tmp/$$a.native >/dev/null && echo 'vectors OK' || echo FAIL; \
	  printf '%-18s wasm32  : ' $$a; \
	  $(CLANG) $(WASMFLAGS) -DWASM_SELFTEST -o /tmp/$$a.st.wasm $$a.c 2>/dev/null && \
	    test "`$(WASMTIME) run --invoke selftest /tmp/$$a.st.wasm 2>/dev/null | tail -1`" = 0 \
	    && echo 'selftest 0' || echo FAIL; \
	done

aot: $(WASM)
	@test -x $(WAMRC) || { echo "no wamrc at $(WAMRC) -- build the main tree first"; exit 1; }
	@for w in $(WASM); do \
	  echo "wamrc $(AOTFLAGS) -o $${w%.wasm}.aot $$w"; \
	  $(WAMRC) $(AOTFLAGS) -o $${w%.wasm}.aot $$w >/dev/null || exit 1; \
	done

# The harnesses link the node's own bridge and runtime, so the main tree must be
# built first (they need libbitcoin_util.a et al).
harness:
	$(CXX) -std=c++20 -O1 -DHAVE_CONFIG_H -I $(SRCROOT) -I $(SRCROOT)/config \
	  -I $(SRCROOT)/univalue/include -I $(SRCROOT)/wamr/core/iwasm/include \
	  aot_harness.cpp $(SRCROOT)/dynamicalgo/wasmexec.cpp \
	  $(SRCROOT)/wamr/build/libvmlib.a -lpthread -o aot_harness
	$(CXX) -std=c++20 -O1 -DHAVE_CONFIG_H -I $(SRCROOT) -I $(SRCROOT)/config \
	  -I $(SRCROOT)/univalue/include -I $(SRCROOT)/wamr/core/iwasm/include \
	  store_harness.cpp $(SRCROOT)/dynamicalgo/modulestore.cpp \
	  $(SRCROOT)/dynamicalgo/wasmexec.cpp $(SRCROOT)/uint256.cpp \
	  $(SRCROOT)/libbitcoin_util.a $(SRCROOT)/libbitcoin_common.a \
	  -Wl,--start-group $(wildcard $(SRCROOT)/crypto/.libs/libbitcoin_crypto_*.a) -Wl,--end-group \
	  $(SRCROOT)/wamr/build/libvmlib.a $(SRCROOT)/.libs/libunivalue.a \
	  -lpthread -o store_harness

# The nonce grinder #includes keccak_algo.c to reuse its verify() verbatim, so a nonce
# it accepts is accepted by the on-chain module by construction. -Wno-unknown-attributes
# silences the export_name attributes, which mean nothing to a native target.
keccak_grind: keccak_grind.c keccak_algo.c
	$(CLANG) -O2 -Wno-unknown-attributes -o $@ $<

clean:
	-rm -f *.wasm *.aot aot_harness store_harness keccak_grind
