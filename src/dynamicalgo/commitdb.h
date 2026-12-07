// Copyright (c) 2026 The Bitmark developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_DYNAMICALGO_COMMITDB_H
#define BITCOIN_DYNAMICALGO_COMMITDB_H

#include <dbwrapper.h>
#include <span.h>
#include <uint256.h>

#include <cstdint>
#include <utility>
#include <vector>

//! Solution commitments: the commit half of commit-reveal (doc sec 2.1, 7).
//!
//! WHY THIS EXISTS. A relayed solution is otherwise a bearer instrument. The verifier is
//! handed the payout and need not read it -- the LLM trunk algo does `(void)payout` --
//! so re-wrapping someone else's solution bytes with a different payout yields an
//! identical verdict, and whoever mines the block takes the dynamic share for the price
//! of one input and a fee. Seed binding (sec 2.1) cannot close that for every algo:
//! binding works when the solution answers a CHALLENGE, and a trained weight delta is
//! not an answer to a puzzle but a generally better model -- measured, it improves
//! held-out loss on 73% of windows -- so re-rolling the seed leaves it just as valuable
//! to a thief. Hence a commitment, published before the reveal, that fixes who gets paid.
//!
//! THE RULE: the EARLIEST commitment for a given solution, at a height strictly below the
//! reveal's, fixes the payout the coinbase owes. A thief who sees a reveal may of course
//! publish its own commitment, but it is later, so it cannot displace the original.
//!
//! WHY THE KEY IS (solution hash, height) AND THE HEIGHT IS BIG-ENDIAN. The rule is
//! "earliest", so the store must be able to answer it without reading every commitment
//! for a solution. LevelDB iterates in byte order, so putting the hash first and a
//! big-endian height second (ser_writedata32be, the same idiom blockfilterindex uses for
//! exactly this reason) makes a seek to (hash, 0) land on the earliest entry. No list
//! values, no secondary index, and no promotion logic on disconnect: erase one entry and
//! the next-earliest is already first.
//!
//! WHY NOT src/index/. Those are OPTIONAL (-txindex, -blockfilterindex), and a consensus
//! rule must never depend on whether an operator enabled an index. This is mandatory node
//! state like the activation store, the verdict DB and the module store.
//!
//! WHY HEIGHT HERE WHERE CVerdictDB INSISTS ON A BLOCK HASH. A verdict is ABOUT a block,
//! so keying it by height would let a replaced block's verdict answer for its
//! replacement. A commitment is about a SOLUTION, and the height is only its position in
//! the ordering the rule needs. Reorg safety comes from DisconnectBlock erasing what it
//! added, and the value carries the block hash so a stale entry is detectable rather than
//! silently authoritative.
//!
//! NEVER PRUNED. A reveal may name a commitment from any earlier height, and historical
//! blocks must stay checkable on reindex. At ~61 bytes per commitment that is a few MB
//! per year even if every block carries one.

namespace dynamicalgo {

//! One stored commitment. The payout is what the rule yields; the block hash is kept so
//! an entry can be traced to the block that put it there, and so Erase can refuse to
//! remove a different block's entry at the same height.
struct CommitEntry {
    std::vector<unsigned char> payout;
    uint256 block_hash;

    SERIALIZE_METHODS(CommitEntry, obj) { READWRITE(obj.payout, obj.block_hash); }
};

class CCommitDB
{
private:
    CDBWrapper m_db;

public:
    explicit CCommitDB(DBParams db_params);

    //! Record every commitment a block carries, atomically. Writing them as one batch
    //! matters because a single transaction may carry several (policy does not count
    //! them toward nDataOut, so a pool can commit for a batch of its own miners): a
    //! partial write would leave the store disagreeing with the block that produced it.
    //!
    //! Idempotent at (solution hash, height), so reconnecting the same block is safe.
    //! `commits` entries whose hash repeats within one block collapse to the last one --
    //! two commitments for the same solution at the same height cannot be ordered against
    //! each other, so there is nothing to choose and the block gets one entry.
    bool WriteBlock(int height, const uint256& block_hash,
                    const std::vector<std::pair<uint256, std::vector<unsigned char>>>& commits);

    //! Remove the commitments a disconnected block added. Takes the block hash so an
    //! entry written by a DIFFERENT block at this height -- which should be impossible,
    //! but would be silent corruption if it happened -- is left alone rather than erased.
    bool EraseBlock(int height, const uint256& block_hash,
                    const std::vector<uint256>& solution_hashes);

    //! The earliest commitment for `solution_hash` at a height strictly below
    //! `below_height`. Returns false when there is none, which is the caller's signal
    //! that the solution is uncommitted -- fall-through, never block invalidity.
    bool FindEarliest(const uint256& solution_hash, int below_height,
                      int& height_out, std::vector<unsigned char>& payout_out) const;

    bool ReadBestBlock(uint256& best_block) const;
    bool WriteBestBlock(const uint256& best_block);
};

} // namespace dynamicalgo

#endif // BITCOIN_DYNAMICALGO_COMMITDB_H
