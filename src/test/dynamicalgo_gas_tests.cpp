// Copyright (c) 2026 The Bitmark developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

//! Offline per-class GAS MEASUREMENT for a dynamic-algo verifier module.
//!
//! WHY THIS IS COMMITTED AND NOT A SCRATCH FILE. The previous measurement of the LLM
//! trunk algo -- "SIMD 96%, SIMD_MEM 89% for two forwards" -- was taken with a throwaway
//! harness on 2026-10-27. The algo's geometry then shrank on 2026-11-04 (L 12->8, E
//! 32->16, K 4->3, H 384->192), which changes the forward cost by about 1.8x, and the
//! stale figure went on being quoted as a live constraint for eleven days -- including as
//! the reason multi-window scoring was "gas-infeasible", which is the documented fix for
//! the gate's noise floor. A measurement that cannot be re-run is a measurement that
//! silently expires.
//!
//! SKIPPED BY DEFAULT. It needs a built wasm module and a ~280 MB state blob, which have
//! no business in the test fixtures. Point it at them and it runs:
//!
//!     # in llm.c: build the module and split the chain into per-record files
//!     make eval_gpt2_btm_trunk_f32_algo.wasm
//!     make btm_split_chain && ./btm_split_chain btm-cp-trunk.bin /tmp/slot btm-trunk-state.bin
//!
//!     # THE MODULE MUST BE INSTRUMENTED FIRST, or every opcode class reads zero.
//!     # gasinstrument.cpp is a standalone offline tool and is in no Makefile:
//!     g++ -O2 -std=c++20 -I src/dynamicalgo -o gas_instrument src/dynamicalgo/gasinstrument.cpp
//!     ./gas_instrument eval_gpt2_btm_trunk_f32_algo.wasm algo-metered.wasm
//!
//!     # here (one line: a trailing backslash inside a // comment is -Wcomment)
//!     BTM_GAS_MODULE=~/git/llm.c/eval_gpt2_btm_trunk_f32_algo.wasm BTM_GAS_SLOT=/tmp/slot
//!       src/test/test_bitmark --run_test=dynamicalgo_gas_tests --log_level=message
//!
//! THE SLOT DIRECTORY must hold rec-00000.bin .. rec-NNNNN.bin (00000 oldest) and
//! state.bin. The newest record is the CANDIDATE passed as the solution; the rest are the
//! slot's previous blocks, index 0 being the newest of those -- which is where the module
//! reads prev_head from. state.bin must be the state AFTER those previous records and
//! BEFORE the candidate, i.e. the state the candidate was mined against; btm_split_chain
//! prints the cache tip so that pairing can be checked.
//!
//! meter_uncapped is true here, so a module OVER its budget still completes and reports
//! what it used. That is the entire point: a capped run tells you only that it failed.
//!
//! BTM_GAS_MODULE IS THE .wasm, NOT AN .aot. The runtime is AOT-only (modulestore.h), so
//! handing RunAlgoVerify raw wasm gets "magic header not detected". This compiles through
//! ModuleStore::GetOrCompile rather than invoking wamrc by hand, because the AOT
//! arguments are a CONSENSUS parameter (the pinned per-arch target, doc sec 8.3) and
//! different flags would generate different code and therefore different gas counts. The
//! store is keyed by a hash of the wasm, so rebuilding the module cannot silently reuse a
//! previous .aot.

#include <dynamicalgo/gasclasses.h>
#include <dynamicalgo/modulestore.h>
#include <dynamicalgo/wasmexec.h>

#include <hash.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <util/fs.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <cstdlib>
#include <fstream>
#include <string>
#include <vector>

using namespace dynamicalgo;

namespace {

std::vector<unsigned char> ReadFile(const fs::path& p)
{
    std::ifstream f(p, std::ios::binary);
    BOOST_REQUIRE_MESSAGE(f.good(), "cannot open " << fs::PathToString(p));
    return std::vector<unsigned char>(std::istreambuf_iterator<char>(f),
                                      std::istreambuf_iterator<char>());
}

//! Serves the slot's previous records from files. Index 0 is the NEWEST previous record.
class FileBlockSource final : public SlotBlockSource
{
public:
    explicit FileBlockSource(std::vector<std::vector<unsigned char>> newest_first)
        : m_recs(std::move(newest_first)) {}

    uint32_t Count() const override { return static_cast<uint32_t>(m_recs.size()); }

    //! The module under measurement reads solutions, not blocks. Returning the record
    //! bytes here too would be a lie about what a block is, so this reports the local
    //! fault instead: if a module ever calls it, the run fails loudly rather than
    //! measuring a fiction.
    bool Read(uint32_t, std::vector<unsigned char>&) const override { return false; }

    bool SolutionValid(uint32_t index, bool& out) const override
    {
        if (index >= m_recs.size()) return false;
        out = true;   // every record in this chain was accepted when it was mined
        return true;
    }

    bool Solution(uint32_t index, std::vector<unsigned char>& out) const override
    {
        if (index >= m_recs.size()) return false;
        out = m_recs[index];
        return true;
    }

private:
    std::vector<std::vector<unsigned char>> m_recs;
};

class FileStateSource final : public SlotStateSource
{
public:
    explicit FileStateSource(std::vector<unsigned char> blob) : m_blob(std::move(blob)) {}

    uint64_t Size() const override { return m_blob.size(); }

    bool Read(uint64_t offset, Span<unsigned char> out) const override
    {
        if (offset > m_blob.size() || out.size() > m_blob.size() - offset) return false;
        std::copy(m_blob.begin() + offset, m_blob.begin() + offset + out.size(), out.begin());
        return true;
    }

private:
    std::vector<unsigned char> m_blob;
};

const char* kClassName[GC_COUNT_N] = {
    "NOP", "ICONST", "VAR", "BRANCH", "CALL", "INT", "IMUL", "IDIV",
    "FADD", "FDIV", "FCVT", "MEM", "SIMD", "SIMD_DIV", "SIMD_MEM",
};

//! Left-pad a label so the printed table lines up without <iomanip> gymnastics.
std::string Pad(const std::string& s, size_t w = 14)
{
    return s + std::string(s.size() < w ? w - s.size() : 1, ' ');
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(dynamicalgo_gas_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(measure_algo_gas)
{
    const char* mod_env = std::getenv("BTM_GAS_MODULE");
    const char* slot_env = std::getenv("BTM_GAS_SLOT");
    if (!mod_env || !slot_env) {
        BOOST_TEST_MESSAGE("dynamicalgo_gas_tests: skipped. Set BTM_GAS_MODULE and "
                           "BTM_GAS_SLOT to measure (see the header of this file).");
        return;
    }

    const std::vector<unsigned char> wasm = ReadFile(fs::PathFromString(mod_env));
    BOOST_REQUIRE(!wasm.empty());

    // wasm -> .aot through the node's own pipeline and pinned target.
    const ModuleStore store(m_args.GetDataDirBase() / "algomodules",
                            FindWamrc(""));
    std::string store_err;
    if (!store.ProbeCompiler(store_err)) {
        BOOST_TEST_MESSAGE("dynamicalgo_gas_tests: skipped, no usable wamrc: " << store_err);
        BOOST_TEST_MESSAGE("  reproduce by hand with: "
                           << store.ManualCommand(Hash(wasm), fs::PathFromString(mod_env)));
        return;
    }
    std::vector<unsigned char> module_bytes;
    BOOST_REQUIRE_MESSAGE(store.GetOrCompile(Hash(wasm), wasm, module_bytes, store_err),
                          "AOT compile failed: " << store_err);
    BOOST_REQUIRE(!module_bytes.empty());
    BOOST_TEST_MESSAGE("aot target " << PinnedAotTarget().tag
                                     << "  (" << module_bytes.size() << " bytes from "
                                     << wasm.size() << " of wasm)");

    // Collect rec-*.bin in name order: 00000 is the oldest.
    std::vector<fs::path> recs;
    for (const auto& e : fs::directory_iterator(fs::PathFromString(slot_env))) {
        const std::string name = fs::PathToString(e.path().filename());
        if (name.rfind("rec-", 0) == 0 && name.size() > 4) recs.push_back(e.path());
    }
    std::sort(recs.begin(), recs.end());
    BOOST_REQUIRE_MESSAGE(recs.size() >= 2,
                          "need at least two records: previous blocks plus a candidate");

    const std::vector<unsigned char> candidate = ReadFile(recs.back());
    std::vector<std::vector<unsigned char>> prev_newest_first;
    for (auto it = recs.rbegin() + 1; it != recs.rend(); ++it) {
        prev_newest_first.push_back(ReadFile(*it));
    }

    const fs::path state_path = fs::PathFromString(slot_env) / "state.bin";
    const bool have_state = fs::exists(state_path);
    std::vector<unsigned char> state_blob;
    if (have_state) state_blob = ReadFile(state_path);

    uint32_t nbits = 0x1d00ffffu;
    if (const char* nb = std::getenv("BTM_GAS_NBITS")) nbits = std::stoul(nb, nullptr, 16);

    BOOST_TEST_MESSAGE("module     " << mod_env << " (" << wasm.size() << " bytes of wasm)");
    BOOST_TEST_MESSAGE("candidate  " << fs::PathToString(recs.back().filename())
                                     << " (" << candidate.size() << " bytes)");
    BOOST_TEST_MESSAGE("prev blocks " << prev_newest_first.size()
                                      << " (index 0 = newest = "
                                      << fs::PathToString((*(recs.rbegin() + 1)).filename()) << ")");
    BOOST_TEST_MESSAGE("state      " << (have_state ? std::to_string(state_blob.size()) + " bytes"
                                                    : std::string("ABSENT")));
    BOOST_TEST_MESSAGE("nbits      " << std::hex << nbits << std::dec);

    const std::vector<unsigned char> anchor(32, 0x11);
    const std::vector<unsigned char> payout(32, 0x22);

    FileBlockSource chain(std::move(prev_newest_first));
    FileStateSource state(std::move(state_blob));

    const AlgoVerifyResult r = RunAlgoVerify(
        module_bytes, anchor, payout, nbits, candidate,
        &chain, have_state ? &state : nullptr, /*meter_uncapped=*/true);

    BOOST_TEST_MESSAGE("");
    BOOST_TEST_MESSAGE("ok=" << r.ok << "  solution_valid=" << r.solution_valid
                             << "  out_of_gas=" << r.out_of_gas
                             << "  chain_unavailable=" << r.chain_unavailable);
    if (!r.error.empty()) BOOST_TEST_MESSAGE("error: " << r.error);
    BOOST_TEST_MESSAGE("state_writes: " << r.state_writes.size() << " range(s)");

    BOOST_TEST_MESSAGE("");
    BOOST_TEST_MESSAGE("class         used              cap          pct");
    for (int i = 0; i < GC_COUNT_N; ++i) {
        const double pct = GAS_LIMIT[i] ? 100.0 * double(r.class_used[i]) / double(GAS_LIMIT[i]) : 0.0;
        if (r.class_used[i] == 0) continue;   // keep the table to what the algo touches
        BOOST_TEST_MESSAGE(Pad(kClassName[i]) << r.class_used[i] << "  "
                           << GAS_LIMIT[i] << "  " << pct << "%");
    }
    BOOST_TEST_MESSAGE(Pad("IO_CALLS") << r.io_calls << "  " << GAS_IO_CALLS_LIMIT << "  "
                                        << 100.0 * double(r.io_calls) / double(GAS_IO_CALLS_LIMIT) << "%");
    BOOST_TEST_MESSAGE(Pad("IO_BYTES") << r.io_bytes << "  " << GAS_IO_BYTES_LIMIT << "  "
                                        << 100.0 * double(r.io_bytes) / double(GAS_IO_BYTES_LIMIT) << "%");
    BOOST_TEST_MESSAGE(Pad("BULK_BYTES") << r.bulk_bytes << "  " << GAS_BULK_LIMIT << "  "
                                        << 100.0 * double(r.bulk_bytes) / double(GAS_BULK_LIMIT) << "%");

    // How many scoring windows would fit, which is the question this was re-run to answer:
    // the gate's noise floor needs k windows and k multiplies the forward classes.
    uint64_t total_counts = 0;
    for (int i = 0; i < GC_COUNT_N; ++i) total_counts += r.class_used[i];
    if (total_counts == 0) {
        // The IO budgets are charged by the HOST and so are measured either way; the
        // opcode classes come from usegas calls that only an instrumented module makes.
        // Reporting 0% for SIMD without saying this is how a measurement becomes a lie.
        BOOST_TEST_MESSAGE("");
        BOOST_TEST_MESSAGE("*** EVERY OPCODE CLASS IS ZERO: this module is NOT "
                           "instrumented. The IO figures above are real, the per-class "
                           "ones are meaningless. Run gas_instrument on the .wasm first "
                           "(see the header of this file).");
        BOOST_CHECK(r.ok);
        return;
    }

    uint64_t worst_i = 0;
    double worst = 0.0;
    for (int i = 0; i < GC_COUNT_N; ++i) {
        const double pct = GAS_LIMIT[i] ? double(r.class_used[i]) / double(GAS_LIMIT[i]) : 0.0;
        if (pct > worst) { worst = pct; worst_i = static_cast<uint64_t>(i); }
    }
    BOOST_TEST_MESSAGE("");
    BOOST_TEST_MESSAGE("binding class: " << kClassName[worst_i] << " at " << 100.0 * worst << "%");
    if (worst > 0.0) {
        BOOST_TEST_MESSAGE("windows that would fit at this cost: " << (1.0 / worst)
                           << "  (k windows multiplies the forward classes by k)");
    }

    // The run itself must have completed; whether the SOLUTION is valid is a separate
    // question and not what this measures.
    BOOST_CHECK(r.ok);
    BOOST_CHECK(!r.chain_unavailable);
}

BOOST_AUTO_TEST_SUITE_END()
