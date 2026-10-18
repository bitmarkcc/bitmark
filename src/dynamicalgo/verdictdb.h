// Copyright (c) 2026 The Bitmark developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_DYNAMICALGO_VERDICTDB_H
#define BITCOIN_DYNAMICALGO_VERDICTDB_H

#include <dbwrapper.h>
#include <uint256.h>

#include <cstdint>

//! Per-block record of whether that block's dynamic-algo solution was ACCEPTED
//! (doc/dynamic-algo-mining.md sec 2.5, 9).
//!
//! WHY THIS EXISTS. A stateful algo rebuilds its state by folding the records carried by
//! its slot's earlier blocks. It must fold only the records that were accepted, and
//! fall-through is why that cannot be read off the chain: a solution which is malformed,
//! fails its target, traps or runs out of gas leaves its block perfectly VALID, priced on
//! the no-solution branch (sec 7 step 4). So a record sitting in a block is no evidence
//! at all about itself, and an unvalidated record folded into the state would corrupt it
//! IDENTICALLY on every node -- no chain split, just the useful work destroyed, for the
//! price of one transaction fee.
//!
//! WHY NOT INFER IT. The obvious proxy is the coinbase: an accepted solution owes
//! floor(alpha*r) to the record's payout script. But `required_payout` is
//! `(r > 0) ? fp_mul(r, alpha_q32) : 0`, so an algo with alpha = 0, or a block whose
//! r = S + F is non-positive (the SSF's near-peak region, see ComputeRewardSplit), pays
//! nothing for a perfectly valid solution. The proxy is lossy in the direction that
//! silently discards real history. A miner may also pay the payout script voluntarily out
//! of its own share, so presence proves nothing either.
//!
//! WHY NOT A FLAG IN THE BLOCK. The verdict is something consensus COMPUTES, not
//! something a miner asserts, so a header bit or coinbase field would be a second copy of
//! a derived fact -- one that can disagree with the computation, and one a miner would
//! have to know before it could begin hashing. Today a miner can mine the no-solution
//! branch without ever loading the module.
//!
//! So this is DERIVED state, like the activation store and the code DB: recomputable by
//! reindex, never consulted to decide block validity, and reached by a verifier module
//! only through the `chain.slot_block_solution_valid` import.
//!
//! KEYED BY BLOCK HASH, not height. A reorg must not let a replaced block's verdict
//! answer for its replacement, and height aliases exactly that.

namespace dynamicalgo {

class CVerdictDB
{
private:
    CDBWrapper m_db;

public:
    explicit CVerdictDB(DBParams db_params);

    //! Was `block_hash`'s solution accepted? `out` is the conjunction of the verdict's
    //! `ok` (the module ran to completion) and `solution_valid` (it returned 0), because
    //! when `ok` is false the module faulted and `solution_valid` holds whatever the
    //! default out_ab write left behind.
    //!
    //! Returns FALSE when the block has no record, which callers must NOT read as "not
    //! valid": absent means this node cannot answer (the DB was opened after that block
    //! connected, or it is damaged), and answering 0 there would silently drop real
    //! history. That is a local fault to escalate, exactly as an unreadable slot block
    //! is -- see chain_unavailable in wasmexec.h.
    bool Read(const uint256& block_hash, bool& out) const;

    //! Record a block's verdict. A block carrying no solution at all is recorded as
    //! false rather than left absent, so "absent" keeps its single meaning of "this node
    //! cannot answer".
    bool Write(const uint256& block_hash, bool solution_valid);

    //! Drop a disconnected block's verdict. Erasing rather than leaving it is only
    //! hygiene -- the key is the block hash, so a stale entry can never be mistaken for
    //! another block's -- but it keeps the DB proportional to the active chain.
    bool Erase(const uint256& block_hash);

    bool ReadBestBlock(uint256& best_block) const;
    bool WriteBestBlock(const uint256& best_block);
};

} // namespace dynamicalgo

#endif // BITCOIN_DYNAMICALGO_VERDICTDB_H
