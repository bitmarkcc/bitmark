// Copyright (c) 2026 The Bitmark developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <dynamicalgo/commitdb.h>

#include <memory>
#include <stdexcept>

namespace dynamicalgo {

namespace {
constexpr uint8_t DB_COMMIT{'c'};    // (DB_COMMIT, solution hash, height BE) -> CommitEntry
constexpr uint8_t DB_BESTBLOCK{'B'}; // -> uint256

//! (prefix, solution hash, height) with the height written BIG-ENDIAN, so LevelDB's
//! byte-order iteration is ascending height within one solution hash. That is the whole
//! reason "earliest commitment" is a seek rather than a scan. Same idiom as
//! blockfilterindex's DBHeightKey.
struct DBCommitKey {
    uint256 solution_hash;
    int height{0};

    DBCommitKey() = default;
    DBCommitKey(const uint256& h, int height_in) : solution_hash{h}, height{height_in} {}

    template <typename Stream>
    void Serialize(Stream& s) const
    {
        ser_writedata8(s, DB_COMMIT);
        s << solution_hash;
        ser_writedata32be(s, height);
    }

    template <typename Stream>
    void Unserialize(Stream& s)
    {
        const uint8_t prefix{ser_readdata8(s)};
        if (prefix != DB_COMMIT) {
            throw std::ios_base::failure("Invalid format for solution commitment DB key");
        }
        s >> solution_hash;
        height = static_cast<int>(ser_readdata32be(s));
    }
};
} // namespace

CCommitDB::CCommitDB(DBParams db_params) : m_db{std::move(db_params)} {}

bool CCommitDB::WriteBlock(
    int height, const uint256& block_hash,
    const std::vector<std::pair<uint256, std::vector<unsigned char>>>& commits)
{
    if (commits.empty()) return true;
    CDBBatch batch{m_db};
    for (const auto& [solution_hash, payout] : commits) {
        batch.Write(DBCommitKey{solution_hash, height}, CommitEntry{payout, block_hash});
    }
    return m_db.WriteBatch(batch);
}

bool CCommitDB::EraseBlock(int height, const uint256& block_hash,
                           const std::vector<uint256>& solution_hashes)
{
    if (solution_hashes.empty()) return true;
    CDBBatch batch{m_db};
    for (const uint256& solution_hash : solution_hashes) {
        const DBCommitKey key{solution_hash, height};
        // Erase only what THIS block wrote. An entry at this height belonging to another
        // block should be impossible -- one block per height on the active chain -- but
        // erasing it blind would turn that impossibility into silent data loss, and the
        // rule it feeds decides who gets paid.
        CommitEntry entry;
        if (!m_db.Read(key, entry)) continue;        // already gone: disconnect is idempotent
        if (entry.block_hash != block_hash) continue;
        batch.Erase(key);
    }
    return m_db.WriteBatch(batch);
}

bool CCommitDB::FindEarliest(const uint256& solution_hash, int below_height,
                             int& height_out, std::vector<unsigned char>& payout_out) const
{
    // Heights are non-negative, so nothing can precede height 0.
    if (below_height <= 0) return false;

    std::unique_ptr<CDBIterator> it{const_cast<CDBWrapper&>(m_db).NewIterator()};
    it->Seek(DBCommitKey{solution_hash, 0});
    if (!it->Valid()) return false;

    DBCommitKey key;
    if (!it->GetKey(key)) return false;
    // The seek lands on the first key >= (hash, 0), which is the earliest entry for this
    // solution if it has any -- and the first entry of some LATER hash if it has none.
    if (key.solution_hash != solution_hash) return false;
    if (key.height >= below_height) return false;

    CommitEntry entry;
    if (!it->GetValue(entry)) return false;
    height_out = key.height;
    payout_out = std::move(entry.payout);
    return true;
}

bool CCommitDB::ReadBestBlock(uint256& best_block) const
{
    return m_db.Read(DB_BESTBLOCK, best_block);
}

bool CCommitDB::WriteBestBlock(const uint256& best_block)
{
    return m_db.Write(DB_BESTBLOCK, best_block);
}

} // namespace dynamicalgo
