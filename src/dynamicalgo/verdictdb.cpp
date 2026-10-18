// Copyright (c) 2026 The Bitmark developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <dynamicalgo/verdictdb.h>

namespace dynamicalgo {

namespace {
constexpr uint8_t DB_VERDICT{'v'};   // (DB_VERDICT, uint256 block hash) -> bool
constexpr uint8_t DB_BESTBLOCK{'B'}; // -> uint256

auto VerdictKey(const uint256& block_hash) { return std::make_pair(DB_VERDICT, block_hash); }
} // namespace

CVerdictDB::CVerdictDB(DBParams db_params) : m_db{std::move(db_params)} {}

bool CVerdictDB::Read(const uint256& block_hash, bool& out) const
{
    // A read that returns false leaves `out` untouched on purpose: there is no sensible
    // default for "cannot answer", and a caller that ignores the return value should get
    // its own uninitialized value rather than a plausible-looking `false`.
    return m_db.Read(VerdictKey(block_hash), out);
}

bool CVerdictDB::Write(const uint256& block_hash, bool solution_valid)
{
    // Single key per block, so no batch: there is nothing here that has to land
    // atomically with anything else. The best-block marker is advanced separately by the
    // caller once the rest of the block's side-DB writes have succeeded, which is why it
    // is NOT written here -- recording a verdict for a block whose other stores then
    // failed would leave this DB ahead of them.
    return m_db.Write(VerdictKey(block_hash), solution_valid);
}

bool CVerdictDB::Erase(const uint256& block_hash)
{
    return m_db.Erase(VerdictKey(block_hash));
}

bool CVerdictDB::ReadBestBlock(uint256& best_block) const
{
    return m_db.Read(DB_BESTBLOCK, best_block);
}

bool CVerdictDB::WriteBestBlock(const uint256& best_block)
{
    return m_db.Write(DB_BESTBLOCK, best_block);
}

} // namespace dynamicalgo
