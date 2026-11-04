// Copyright (c) 2026 The Bitmark developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_DYNAMICALGO_WASMEXEC_H
#define BITCOIN_DYNAMICALGO_WASMEXEC_H

#include <dynamicalgo/gasclasses.h>
#include <span.h>

#include <cstdint>
#include <string>
#include <vector>

// Execution bridge for dynamic-algo "proof of useful work" verifier modules,
// backed by WAMR's AOT runtime (src/wamr). See doc/dynamic-algo-mining.md sec 8.
//
// A dynamic algo is a freestanding WebAssembly module that exports:
//
//   int verify(const u8 *anchor_hash,                 // 32 bytes
//              const u8 *payout,  u32 payout_len,
//              u32 nbits,
//              const u8 *nonce,   u32 nonce_len,
//              u8 *out_ab)                           // 8 bytes written back
//
// `anchor_hash` is the hash of the previous block OF THIS BLOCK'S OWN mPoW SLOT --
// NOT the immediate parent. The seed a solution is bound to is
// Hash256(payout || anchor_hash), so it only changes when the slot produces a
// block: roughly every 16 minutes with 8 algos, rather than every 120 seconds.
// That is what gives a dynamic miner a workable window to compute and relay a
// solution, and it is replay-safe because the branch verified for a block comes
// from that block's own algo, so a slot-k solution can only ever pay in the one
// next slot-k block (doc sec 2.1, 3).
//
// returning 0 when the supplied solution meets the nBits target (else non-zero),
// and writing the reward fractions alpha then beta into out_ab as two
// little-endian u32 in Q32 fixed point (value = u32 / 2^32; the whole u32 range
// maps to [0,1), so 0 <= alpha,beta < 1 is automatic). Modules are integer-only
// and freestanding, so execution is deterministic across nodes (verified
// bit-identical across engines; see doc sec 8.2). The pointer arguments are byte
// offsets into the module's own linear memory; this bridge marshals each input in
// via wasm_runtime_module_malloc, calls verify(), then reads back the i32 result
// and out_ab.
//
// CHAIN ACCESS (doc sec 2.5, 3). An algo may also read the FULL BLOCK DATA of its
// own mPoW slot's previous blocks -- that is how a multi-block algo reads earlier
// OP_SOLUTION chunks (e.g. an accumulating LLM LoRA stream). Those are NOT passed
// as a buffer: the window is up to MIN_SLOT_BLOCKS_ON_DISK (32850, ~1 year of one
// slot) blocks, far too much to marshal per call. Instead the module imports two
// accessors and pulls only what it needs:
//
//   chain.slot_block_count() -> i32
//       How many of the slot's blocks are addressable: min(the slot's blocks back
//       to the Multi-PoW fork, MIN_SLOT_BLOCKS_ON_DISK). A deterministic function
//       of the chain, NOT of what this node has on disk -- the per-slot prune-lock
//       floor (pushcodedb.h) guarantees the whole window is retained, so a pruned
//       and an archival node return the same number. It reaches 32850 about a year
//       after the fork; before that it is the smaller true count.
//
//   chain.slot_block(i32 index, i32 ptr, i32 cap) -> i32
//       Writes the serialized block at `index` (0 == newest, i.e. this block's
//       parent-most recent slot block) to `ptr`, returning its size; or one of the
//       SLOT_BLOCK_* codes below, in which case nothing is written.
//
// Reads are metered by their own budgets (GAS_IO_CALLS_LIMIT / GAS_IO_BYTES_LIMIT),
// because a fetch is one guest instruction but a real disk read -- see gasclasses.h.
// Exceeding either traps, exactly like a count-class overrun. A block inside the
// window that this node CANNOT read is a local fault (corruption, a violated prune
// lock), never block invalidity: the result reports chain_unavailable and the
// consensus caller must raise a fatal error rather than reject the block.
//
// The module passed here is a WAMR .aot, compiled from the on-chain .wasm by the
// companion wamrc with the pinned per-arch target flags (doc sec 8.3, 8.4) and held
// by dynamicalgo::ModuleStore. The vendored runtime is built AOT-ONLY (no interp, no
// JIT), so wasm_runtime_load REJECTS a plain .wasm here -- "magic header not
// detected". Callers must materialize first; see modulestore.h.
//
// CPU is bounded by PER-CLASS gas (doc sec 8.6): the module is instrumented before
// AOT compilation to call an imported host function `metering.usegas(i32 class,
// i32 n)` at each basic block, once per opcode class present, charging that block's
// per-class execution count (and, for the combined BULK budget, the runtime size N
// of each bulk op). This bridge supplies `usegas`, accumulates each class's usage,
// and traps the moment ANY class exceeds its consensus limit (dynamicalgo::GAS_LIMIT
// / GAS_BULK_LIMIT) -- so execution can never exceed the caps, deterministically on
// every node. A module that is not instrumented never calls usegas (usage stays 0).
// Set meter_uncapped to *measure* an algo's per-class cost without capping it (used
// offline at algo approval, never on the consensus path).
//! `chain.slot_block` failure codes. Negative == nothing was written. These are
//! part of the consensus ABI (doc sec 3): a module compiled against them must see
//! the same values on every node.
//!
//! A destination buffer outside the module's memory is NOT in this list: it traps,
//! like any other out-of-bounds wasm access. WAMR's bounds check raises the
//! exception itself before returning (wasm_memory.c, "out of bounds memory
//! access"), so a recoverable code here would be unreachable -- and trapping is
//! both the standard wasm semantics for an OOB write and deterministic, since the
//! bounds depend only on the module's own declared memory.
static constexpr int32_t SLOT_BLOCK_NO_BLOCK = -1;  //!< index >= slot_block_count()
static constexpr int32_t SLOT_BLOCK_TOO_SMALL = -3; //!< cap < the block's serialized size

//! Codes for the state imports, from the same keyspace and with the same contract: a
//! recoverable negative return, identical on every node, with nothing written.
//!
//! STATE_NO_STATE covers both "this slot declared no state" and "there is no state source
//! at all" ON PURPOSE. They are the same fact from the module's side -- there is nothing
//! to read -- and distinguishing them would tell a module something about the NODE rather
//! than about the chain, which is exactly the kind of local detail a consensus input must
//! not carry.
static constexpr int32_t STATE_NO_STATE = -1;    //!< the slot has no state to read
static constexpr int32_t STATE_OUT_OF_RANGE = -2; //!< the range runs past state_size()
static constexpr int32_t STATE_TOO_LARGE = -3;   //!< one write exceeds what may be staged

//! The slot's own previous blocks, as seen by a verifier module. Supplied by the
//! consensus caller; kept abstract so this bridge (which lives in libbitcoinkernel)
//! does not depend on the block index or block storage.
class SlotBlockSource
{
public:
    virtual ~SlotBlockSource() = default;

    //! Addressable window size: min(the slot's blocks back to the Multi-PoW fork,
    //! MIN_SLOT_BLOCKS_ON_DISK). Must be a function of the chain alone, never of
    //! local disk state, or nodes will disagree.
    virtual uint32_t Count() const = 0;

    //! Serialize the slot's block at `index` (0 == newest) into `out`. Returning
    //! false means a block consensus says is in the window could not be read here:
    //! a LOCAL fault, which the caller must escalate (never treat as invalidity).
    //! `index < Count()` is guaranteed by the bridge.
    virtual bool Read(uint32_t index, std::vector<unsigned char>& out) const = 0;

    //! Was the solution in the slot's block at `index` ACCEPTED -- the conjunction of
    //! the verdict's `ok` and `solution_valid`? A stateful algo folds only accepted
    //! records, and fall-through is why that cannot be read out of the block itself: a
    //! malformed, failing, trapping or out-of-gas solution leaves its block VALID and
    //! merely unpaid (sec 7 step 4), so a record sitting in a block is no evidence about
    //! itself.
    //!
    //! Returning false means the same thing as Read's false: this node cannot answer,
    //! which is a LOCAL fault to escalate. It must never be collapsed into `out = false`,
    //! because "not accepted" and "I cannot answer" differ by an entire chain of history
    //! -- answering the former would make a node with a cold store fold a different model
    //! and still agree with itself. `index < Count()` is guaranteed by the bridge.
    virtual bool SolutionValid(uint32_t index, bool& out) const = 0;

    //! The ASSEMBLED SOLUTION BYTES of the slot's block at `index` -- what verify() was
    //! fed for that block, i.e. BlockSolution::bytes. `out` is emptied when the block
    //! carries no solution or its solution set is malformed; neither is an error, both
    //! simply mean there is no record there to fold (sec 7 steps 3-4).
    //!
    //! WHY THIS EXISTS ALONGSIDE Read(). A stateful algo folds RECORDS, not blocks, and
    //! Read() hands it a serialized block -- so without this, every such module would
    //! parse transactions, find OP_SOLUTION outputs and reassemble the seq=1..N-1 payload
    //! itself, inside consensus, in wasm, once per algo. The node already has exactly one
    //! implementation of that rule (ExtractBlockSolution); duplicating it per module
    //! duplicates a consensus rule, and two copies that disagree is a fork. It is also
    //! much cheaper: a record is ~0.6 MB against a ~1 MB block, and the parse is skipped.
    //!
    //! NOT VERDICT-GATED. The bytes come back whether or not the solution was accepted;
    //! whether to fold them is the separate question SolutionValid() answers. Gating here
    //! would collapse two distinguishable facts and leave a module unable to tell "no
    //! record" from "rejected record".
    //!
    //! Returning false is the same LOCAL fault as Read()'s false: this node cannot answer
    //! for a block consensus says is in the window. `index < Count()` is guaranteed by
    //! the bridge.
    virtual bool Solution(uint32_t index, std::vector<unsigned char>& out) const = 0;
};

//! The slot's persistent algo state, as seen by a verifier module (dynamicalgo/statedb.h).
//!
//! Supplied separately from SlotBlockSource because it is a different kind of thing: that
//! is a window onto the chain, this is one mutable object DERIVED from the chain. Kept
//! abstract for the same reason -- so this bridge, which lives in libbitcoinkernel, does
//! not depend on the store's implementation.
//!
//! READ-ONLY HERE, DELIBERATELY. A module does not write through this interface. It
//! DESCRIBES its writes, the bridge collects them into AlgoVerifyResult::state_writes,
//! and only the caller applies them, on the ConnectBlock path. verify() is pure today,
//! which is what makes it safe to call at mempool time; a write reaching the store from
//! inside it would let an unconfirmed solution mutate consensus state.
class SlotStateSource
{
public:
    virtual ~SlotStateSource() = default;

    //! Declared size of this slot's state in bytes, or 0 if the slot has none. Must be a
    //! function of the chain alone -- it comes from the module's declaration at
    //! activation -- never of what this node happens to hold on disk.
    virtual uint64_t Size() const = 0;

    //! Copy the range [offset, offset + out.size()) into `out`. The bridge guarantees the
    //! range lies within Size() before calling.
    //!
    //! Returning false is the same LOCAL fault as the block source's Read(): the range is
    //! one consensus says exists, so a node that cannot produce it must stop rather than
    //! hand the module zeros it would fold without knowing.
    virtual bool Read(uint64_t offset, Span<unsigned char> out) const = 0;
};

//! One byte range a module asked to have written to its slot's state. Absolute offset and
//! absolute content, so applying a list twice is applying it once -- which is what lets
//! the store's redo log be replayed after a crash.
struct StateWrite {
    uint64_t offset{0};
    std::vector<unsigned char> bytes;
};

struct AlgoVerifyResult {
    bool ok{false};             //!< engine loaded the module and ran verify() cleanly
    bool solution_valid{false}; //!< verify() returned 0 (solution meets target)
    uint32_t alpha_q32{0};      //!< dynamic-miner fraction of the reward, Q32
    uint32_t beta_q32{0};       //!< primitive-miner fraction of (1-alpha), Q32
    uint64_t gas_used{0};       //!< total count-class executions charged (0 if uninstrumented)
    uint64_t class_used[dynamicalgo::GC_COUNT_N]{}; //!< per-count-class executions (index by GasClass 0..14)
    uint64_t bulk_bytes{0};     //!< combined BULK bytes charged (memory+table fill/copy/init/grow)
    uint64_t io_calls{0};       //!< host IO calls charged (blocks, solutions, state)
    uint64_t io_bytes{0};       //!< bytes moved by host IO (blocks, solutions, state)

    //! Byte ranges the module asked to write to its slot's state, in the order it asked.
    //! ORDER IS PART OF THE ANSWER: two ranges may overlap, and the later one wins, which
    //! is the same result a direct sequence of writes would give.
    //!
    //! ONLY MEANINGFUL WHEN ok && solution_valid. A module that trapped, ran out of gas or
    //! returned non-zero produced no accepted record, so its writes describe a state
    //! transition that did not happen -- the caller must discard them, exactly as it
    //! discards the solution. Populated regardless so a caller can log what a failed
    //! module was attempting.
    std::vector<StateWrite> state_writes;
    int32_t gas_class{-1};      //!< class id that hit its cap (a GasClass), or -1 if none
    bool out_of_gas{false};     //!< execution was aborted by a gas cap
    //! A block inside the consensus window could not be read on THIS node. A local
    //! fault (corruption / violated prune lock), not a property of the block being
    //! validated: the caller must raise a fatal error, never reject the block.
    bool chain_unavailable{false};
    std::string error;          //!< human-readable reason when !ok
};

//! Run a dynamic-algo verifier module under the per-class gas caps. On any
//! engine-level failure (bad module, missing export, marshaling failure,
//! out-of-gas, other trap) the result has ok=false and a populated error; callers
//! must treat that as "no valid dynamic solution", never as a valid one. The gas
//! limits are consensus constants (dynamicalgo::GAS_LIMIT / GAS_BULK_LIMIT, doc sec
//! 8.6), not a parameter. meter_uncapped disables the caps for offline measurement
//! only and MUST be false on the consensus path.
//! `chain` supplies the slot's previous blocks for the chain-access imports; a null
//! source makes slot_block_count() read 0 and every fetch return SLOT_BLOCK_NO_BLOCK
//! (used by tests and by offline measurement of algos that ignore the chain).
//! `state` supplies the slot's persistent state; a null source makes state_size() read 0
//! and every state read return STATE_NO_STATE, so a stateless algo needs no store and a
//! stateful one fails closed rather than folding an absent state as zeros.
AlgoVerifyResult RunAlgoVerify(Span<const unsigned char> module_bytes,
                               Span<const unsigned char> anchor_hash,
                               Span<const unsigned char> payout,
                               uint32_t nbits,
                               Span<const unsigned char> solution,
                               const SlotBlockSource* chain = nullptr,
                               const SlotStateSource* state = nullptr,
                               bool meter_uncapped = false);

#endif // BITCOIN_DYNAMICALGO_WASMEXEC_H
