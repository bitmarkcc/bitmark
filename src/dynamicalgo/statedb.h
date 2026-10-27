// Copyright (c) 2026 The Bitmark developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_DYNAMICALGO_STATEDB_H
#define BITCOIN_DYNAMICALGO_STATEDB_H

#include <dbwrapper.h>
#include <serialize.h>
#include <span.h>
#include <uint256.h>
#include <util/fs.h>

#include <cstdint>
#include <string>
#include <vector>

//! Per-slot persistent state for a STATEFUL dynamic algo (doc/dynamic-algo-mining.md).
//!
//! WHY THIS EXISTS. A stateful algo's verifier is a pure function of the chain, but the
//! object it needs -- for the LLM algo, 1.076 GB of f32 weights folded from every accepted
//! record -- is far too large to recompute per block and far too large to carry IN blocks.
//! Publishing it on chain was costed and rejected: at f32 a checkpoint is 288 blocks of
//! solution payload, and because each scoring block must re-fold its epoch from the last
//! checkpoint, the epoch cannot exceed ~20 records. That is a ~6.5% duty cycle -- 93% of
//! slots spent republishing weights. So the state is DERIVED and kept off chain, exactly
//! as the UTXO set is: reproducible from the chain, never carried by it.
//!
//! This store is therefore a CACHE OF A PURE FUNCTION OF THE CHAIN. The same rule that
//! governs SlotBlockSource::Count() (wasmexec.h) governs every byte in here: its contents
//! must be a function of the chain alone, never of local disk state, or nodes will
//! disagree. Divergence is a node bug, not a fork -- which is why a periodic state root
//! committed on chain is worth keeping: a node can hash its own state, compare, and halt
//! rather than continue silently wrong.
//!
//! WHY NOT LEVELDB FOR THE BULK. CDBWrapper backs every other side store here, and it is
//! the wrong shape for this one. A delta record touches 50,135,040 of 269M weights, so a
//! block rewrites ~19% of the state -- ~200 MB. LevelDB is built for many small records
//! and would push that through compaction at an order of magnitude of write amplification,
//! on an SSD, every 16 minutes. So the bulk lives in a flat file per slot (like blk*.dat)
//! and CDBWrapper keeps only the metadata: declared sizes, per-slot best block, the
//! snapshot inventory, and the commit flag. Index in LevelDB, bytes in a flat file, which
//! is what BlockManager already does.
//!
//! THE SIZE CAP IS CONSENSUS. A module that could grow its state without bound is a
//! resource-exhaustion vector, and the bound cannot be local policy: if one node accepts a
//! write that another rejects, they fork. MAX_ALGO_STATE_BYTES is that bound. A module
//! DECLARES its requirement when it activates and the declaration comes off the chain, so
//! the node's disk obligation is knowable from the chain rather than assumed worst-case;
//! this store is not the authority on that number, only on the ceiling.
//!
//! REORGS REWIND BY REPLAY, NOT BY UNDO. The tempting undo for a weight update is to apply
//! the negated delta, and it does not work: f32 addition rounds, so (w + d) - d != w in
//! general. Measured over 20M trials at trunk magnitudes (w ~ U(-0.06, 0.06)), the fraction
//! of weights that do NOT return exactly:
//!
//!     |d| ~ 1e-2   9.31%        |d| ~ 1e-5   0.0247%
//!     |d| ~ 1e-3   1.40%        |d| ~ 1e-6   0.0043%
//!     |d| ~ 1e-4   0.218%       |d| ~ 1e-8   0.00003%
//!
//! At 1e-4 that is ~109,000 wrong weights per undone block, and for consensus one wrong
//! bit is as fatal as 109,000 -- a node that rewound would compute different losses and
//! could issue different verdicts from a node that replayed. A byte-level undo journal
//! WOULD be exact, but it is ~200 MB per block, so 720 blocks of it is 144 GB. Forward
//! replay from a snapshot costs 0.0438 s per apply (measured, 1 thread), so the deepest
//! rewind this store supports is ~24 minutes of CPU. Snapshots plus replay wins on every
//! axis, and that is why this class stores snapshots and no undo data.
//!
//! WHAT THIS CLASS DOES NOT DO. It is storage only. It does not run a module, does not
//! know what the bytes mean, and does not drive a replay -- the caller owns the
//! disconnect/restore/replay sequence, because only the caller can re-execute blocks. The
//! wasm-side read import and the ConnectBlock-time write path are separate pieces; see
//! the note on BeginBlock about why a write must never happen inside a mempool-time
//! verify().

namespace dynamicalgo {

//! The per-slot ceiling on declared state size: 32512 pages x 64 KiB = 1.984375 GiB.
//!
//! This is deliberately the SAME number as WASM_MAX_MEMORY_PAGES x 64 KiB in
//! wasmexec.cpp, not a rounder one. A cap above the module's linear-memory ceiling would
//! permit a state no module could ever map in full; a cap below it would forbid a state a
//! module could hold. Keeping them equal means "the largest state" and "the largest
//! address space" are one quantity. (2 GiB was considered and rejected for being 16 MiB
//! above the memory ceiling -- a gap with no use.)
//!
//! In practice a module reads its state in slices rather than mapping it whole: the trunk
//! verifier already grows to 31,163 pages (1.902 GiB) for parameters and activations, so
//! only ~84 MiB of its address space is free regardless of this value.
//!
//! CONSENSUS. Fixed network-wide. Raising it is a change to every node's disk obligation
//! (8 slots x this = 15.875 GiB of live state worst case, before snapshots) and cannot be
//! done per node.
static constexpr uint64_t MAX_ALGO_STATE_BYTES{32512ull * 64 * 1024};

//! NUM_ALGOS. Asserted against it at the call site, as in selection.h.
static constexpr int MAX_STATE_SLOTS{8};

//! A stored snapshot of one slot's state, used as a rewind anchor.
//!
//! Snapshot RETENTION IS LOCAL POLICY, unlike the size cap: snapshots never affect
//! validity, only how fast a deep reorg recovers, so a node may keep none, the default
//! pair, or more, exactly as it chooses -prune depth. The shipped default keeps the
//! newest snapshot at depth >= 720 and the newest at depth >= MIN_SLOT_BLOCKS_ON_DISK
//! (32850, pushcodedb.h). The deep rung sits AT the window edge on purpose: replaying
//! forward out of a snapshot needs the records in the blocks above it, and consensus does
//! not address blocks deeper than that window, so an anchor below it could never be left.
struct StateSnapshot {
    int height{-1};
    uint256 block_hash;
    uint64_t size_bytes{0};

    //! Filename within the store directory. Derived, never parsed for meaning.
    std::string filename;

    //! `block_hash` is also the DB key, so storing it again is 32 redundant bytes per
    //! snapshot -- kept because it makes a value self-describing if the keyspace is ever
    //! walked for repair, and there are at most a handful of these per slot.
    SERIALIZE_METHODS(StateSnapshot, obj)
    {
        READWRITE(obj.height, obj.block_hash, obj.size_bytes, obj.filename);
    }
};

class CAlgoStateDB
{
private:
    fs::path m_dir;
    CDBWrapper m_db;

    fs::path StatePath(int slot) const;
    fs::path RedoPath(int slot) const;
    fs::path SnapshotPath(const std::string& filename) const;

    //! Apply a complete redo log into a slot's state file. Idempotent: every entry is an
    //! absolute byte range at an absolute offset, so replaying it twice is replaying it
    //! once. That is what makes crash recovery a re-apply rather than a repair.
    bool ApplyRedo(int slot, std::string& err);

public:
    //! `dir` holds the flat files; `db_params.path` the metadata LevelDB. Both are created
    //! if absent. Call Recover() before first use.
    CAlgoStateDB(fs::path dir, DBParams db_params);

    // --- declaration -------------------------------------------------------------

    //! Declare slot `slot` to hold `size_bytes` of state, creating the backing file.
    //! Fails if `size_bytes` exceeds MAX_ALGO_STATE_BYTES, if the slot is already
    //! declared at a different size, or if the file cannot be created.
    //!
    //! The file is created SPARSE (truncate, not fallocate), so a declared-but-unwritten
    //! state costs no disk. That is a deliberate asymmetry with the consensus cap: the cap
    //! bounds what a module may address, while actual disk grows only as bytes are
    //! written, so a module that declares the maximum and uses a tenth of it costs a
    //! tenth. CheckDiskSpace is consulted against the DECLARED size anyway, because a
    //! node that cannot eventually hold the state should fail at activation rather than
    //! mid-fold.
    bool Declare(int slot, uint64_t size_bytes, std::string& err);

    //! `size_out` is the declared size; returns false if the slot has no state.
    bool Declared(int slot, uint64_t& size_out) const;

    //! Drop a slot's state entirely -- file, snapshots, metadata. For a slot whose algo
    //! was deactivated, and for wipe-on-reindex.
    bool Undeclare(int slot, std::string& err);

    // --- reads -------------------------------------------------------------------

    //! Copy `out.size()` bytes from `offset`. Fails if the slot is undeclared or the range
    //! runs past the declared size -- never a short read, because a verifier that got one
    //! would fold whatever happened to be in its buffer.
    //!
    //! Bytes never written since Declare() read as zero, which is the file's sparse
    //! content and NOT a sentinel: "unwritten" and "written to zero" are indistinguishable
    //! here by design. A module needing to tell them apart must keep its own marker inside
    //! the state.
    bool ReadSlice(int slot, uint64_t offset, Span<unsigned char> out) const;

    // --- staged per-block writes --------------------------------------------------

    //! Open a staging log for the block that is being CONNECTED.
    //!
    //! WHY STAGED AND NOT DIRECT. verify() is pure today, which is what makes it safe to
    //! call at mempool time. Once state is writable, a write issued from inside a
    //! mempool-time verify() would let an unconfirmed solution mutate consensus state, so
    //! the module must describe its state change and the node must apply it only on
    //! connect -- the CheckBlock/ConnectBlock split. These three calls are the
    //! ConnectBlock half; nothing on the Check path may reach them.
    //!
    //! Fails if a log is already open for this slot.
    bool BeginBlock(int slot, const uint256& block_hash);

    //! Append one absolute byte range to the open log. Range-checked against the declared
    //! size here, at staging time, rather than at commit: a module that asks to write out
    //! of bounds should be stopped before any of its writes have been durable, and the
    //! caller still has the option of treating it as an invalid solution.
    bool StageWrite(int slot, uint64_t offset, Span<const unsigned char> bytes);

    //! Make the staged writes durable and advance the slot's best block.
    //!
    //! The ordering is the whole point, and it is why there is a commit flag in the
    //! metadata DB:
    //!   1. fsync the log                       -- the intent is durable
    //!   2. set pending{slot, block_hash}       -- and now recoverable
    //!   3. apply the log into the state file
    //!   4. fsync the state file
    //!   5. best_block[slot] = block_hash, clear pending
    //!   6. delete the log
    //! A crash before (2) leaves a log with no pending flag: discard it, the block never
    //! connected. A crash between (2) and (5) leaves a flag: re-apply the log, which is
    //! idempotent, and finish. There is no window in which the state file is half-updated
    //! and nothing says so.
    bool CommitBlock(int slot, std::string& err);

    //! Discard the open log without touching the state. Only valid before CommitBlock;
    //! once the pending flag is set the block is committing and must be finished, not
    //! abandoned.
    bool AbortBlock(int slot);

    //! Finish or discard an interrupted commit for every slot, per the rules on
    //! CommitBlock. Call once after construction, before any other use. A node that
    //! skipped this could read a state file that is missing the tail of a committed
    //! block's writes.
    bool Recover(std::string& err);

    // --- best block --------------------------------------------------------------

    //! Which block the slot's state currently reflects.
    //!
    //! State cannot be keyed by block hash the way a verdict can (verdictdb.h) -- it is
    //! one mutable object per slot, not one value per block -- so this marker is the only
    //! thing that says which chain tip the bytes correspond to. A caller that finds it
    //! disagreeing with the active tip must rewind before reading.
    //!
    //! Returns false when the slot has never committed a block, which callers must not
    //! read as "genesis": absent means this node cannot answer.
    bool ReadBestBlock(int slot, uint256& out) const;

    // --- snapshots ---------------------------------------------------------------

    //! Copy the slot's current state aside as a rewind anchor for `height`/`block_hash`.
    //! The caller chooses when; this class only stores. Replaces any snapshot already
    //! recorded for the same block hash.
    bool CreateSnapshot(int slot, int height, const uint256& block_hash, std::string& err);

    //! Snapshots for a slot, deepest first (ascending height is the reverse). Entries whose
    //! backing file has gone missing are omitted rather than returned broken.
    std::vector<StateSnapshot> ListSnapshots(int slot) const;

    //! Overwrite the slot's state with a snapshot's and set the best block to the
    //! snapshot's. The caller replays forward from there. Fails without modifying anything
    //! if the snapshot's size does not match the declared size, which would otherwise
    //! leave a slot holding a state of the wrong shape.
    bool RestoreSnapshot(int slot, const StateSnapshot& snap, std::string& err);

    //! Delete snapshots the retention policy no longer wants, keeping the newest at depth
    //! >= `shallow_depth` and the newest at depth >= `deep_depth` relative to
    //! `tip_height`. Local policy: see StateSnapshot.
    bool PruneSnapshots(int slot, int tip_height, int shallow_depth, int deep_depth);
};

} // namespace dynamicalgo

#endif // BITCOIN_DYNAMICALGO_STATEDB_H
