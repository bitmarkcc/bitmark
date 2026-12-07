// Copyright (c) 2026 The Bitmark developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <dynamicalgo/commitdb.h>

#include <test/util/setup_common.h>
#include <uint256.h>
#include <util/fs.h>

#include <boost/test/unit_test.hpp>

#include <vector>

using namespace dynamicalgo;

namespace {

CCommitDB MakeDB(const char* label)
{
    return CCommitDB{DBParams{.path = fs::path{label},
                              .cache_bytes = 1 << 16,
                              .memory_only = true, // no directory is created; a label only
                              .wipe_data = false}};
}

uint256 H(uint8_t b) { return uint256{std::vector<unsigned char>(32, b)}; }

//! A distinguishable payout script. Content is opaque to the store, so any bytes do.
std::vector<unsigned char> P(uint8_t b) { return std::vector<unsigned char>(25, b); }

using Commits = std::vector<std::pair<uint256, std::vector<unsigned char>>>;

} // namespace

BOOST_FIXTURE_TEST_SUITE(dynamicalgo_commitdb_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(earliest_wins)
{
    // THE property the store exists to provide, and the one that stops solution theft.
    // A thief who sees a reveal can publish its own commitment naming its own payout;
    // what must not happen is that commitment displacing the original. So a query must
    // always yield the LOWEST height, whatever order the entries were written in.
    CCommitDB db{MakeDB("commit_earliest")};
    const uint256 sol{H(0x11)};

    BOOST_CHECK(db.WriteBlock(500, H(0xb5), Commits{{sol, P(0x05)}}));
    BOOST_CHECK(db.WriteBlock(100, H(0xb1), Commits{{sol, P(0x01)}}));  // written SECOND
    BOOST_CHECK(db.WriteBlock(900, H(0xb9), Commits{{sol, P(0x09)}}));

    int h{-1};
    std::vector<unsigned char> payout;
    BOOST_CHECK(db.FindEarliest(sol, 1000, h, payout));
    BOOST_CHECK_EQUAL(h, 100);              // not 500, despite 500 being written first
    BOOST_CHECK(payout == P(0x01));
}

BOOST_AUTO_TEST_CASE(strictly_below_the_reveal)
{
    // A commitment in the SAME block as its reveal is no commitment at all: it would let
    // a thief see a reveal, then commit and reveal together in one block it mines.
    CCommitDB db{MakeDB("commit_below")};
    const uint256 sol{H(0x22)};
    BOOST_CHECK(db.WriteBlock(400, H(0xb4), Commits{{sol, P(0x04)}}));

    int h{-1};
    std::vector<unsigned char> payout;
    BOOST_CHECK(!db.FindEarliest(sol, 400, h, payout)); // same height: not usable
    BOOST_CHECK(!db.FindEarliest(sol, 399, h, payout)); // earlier: nothing to find
    BOOST_CHECK(db.FindEarliest(sol, 401, h, payout));  // one block later: usable
    BOOST_CHECK_EQUAL(h, 400);

    // A height-0 reveal has nothing beneath it, and must not underflow into a scan.
    BOOST_CHECK(!db.FindEarliest(sol, 0, h, payout));
    BOOST_CHECK(!db.FindEarliest(sol, -1, h, payout));
}

BOOST_AUTO_TEST_CASE(does_not_bleed_between_solutions)
{
    // The seek lands on the first key >= (hash, 0), which for a solution with NO
    // commitments is the first entry of some LATER hash. Returning that would attribute
    // one solution's committed payout to a different solution -- i.e. pay the wrong
    // miner -- so the hash must be re-checked after the seek.
    CCommitDB db{MakeDB("commit_bleed")};
    const uint256 low{H(0x01)};
    const uint256 high{H(0xfe)};
    BOOST_CHECK(db.WriteBlock(10, H(0xaa), Commits{{high, P(0xfe)}}));

    int h{-1};
    std::vector<unsigned char> payout;
    BOOST_CHECK(!db.FindEarliest(low, 1000, h, payout));  // nothing for `low`
    BOOST_CHECK(db.FindEarliest(high, 1000, h, payout));  // and `high` is unaffected
    BOOST_CHECK(payout == P(0xfe));

    // Also true past the LAST key in the DB, where the iterator is simply invalid.
    BOOST_CHECK(!db.FindEarliest(H(0xff), 1000, h, payout));
}

BOOST_AUTO_TEST_CASE(disconnect_promotes_the_next_earliest)
{
    // Why the height is in the KEY rather than the value: erasing one entry must leave
    // the next-earliest already in place, with no promotion logic to get wrong.
    CCommitDB db{MakeDB("commit_disconnect")};
    const uint256 sol{H(0x33)};
    BOOST_CHECK(db.WriteBlock(100, H(0xb1), Commits{{sol, P(0x01)}}));
    BOOST_CHECK(db.WriteBlock(200, H(0xb2), Commits{{sol, P(0x02)}}));

    int h{-1};
    std::vector<unsigned char> payout;
    BOOST_CHECK(db.FindEarliest(sol, 1000, h, payout));
    BOOST_CHECK_EQUAL(h, 100);

    BOOST_CHECK(db.EraseBlock(100, H(0xb1), {sol}));
    BOOST_CHECK(db.FindEarliest(sol, 1000, h, payout));
    BOOST_CHECK_EQUAL(h, 200);               // the 200 entry is now the earliest
    BOOST_CHECK(payout == P(0x02));

    BOOST_CHECK(db.EraseBlock(200, H(0xb2), {sol}));
    BOOST_CHECK(!db.FindEarliest(sol, 1000, h, payout));

    // Disconnect is idempotent: erasing what is already gone is not an error, so a
    // retried or replayed disconnect cannot fail a reorg.
    BOOST_CHECK(db.EraseBlock(200, H(0xb2), {sol}));
}

BOOST_AUTO_TEST_CASE(erase_refuses_another_blocks_entry)
{
    // One block per height on the active chain, so this should be unreachable -- but if
    // it ever happened, erasing blind would be silent data loss in the store that decides
    // who gets paid. The block hash in the value is what makes it refusable.
    CCommitDB db{MakeDB("commit_wrongblock")};
    const uint256 sol{H(0x44)};
    BOOST_CHECK(db.WriteBlock(300, H(0xbe), Commits{{sol, P(0x0e)}}));

    BOOST_CHECK(db.EraseBlock(300, H(0xff), {sol}));   // a DIFFERENT block hash
    int h{-1};
    std::vector<unsigned char> payout;
    BOOST_CHECK(db.FindEarliest(sol, 1000, h, payout)); // still there
    BOOST_CHECK_EQUAL(h, 300);

    BOOST_CHECK(db.EraseBlock(300, H(0xbe), {sol}));   // the right one does erase it
    BOOST_CHECK(!db.FindEarliest(sol, 1000, h, payout));
}

BOOST_AUTO_TEST_CASE(many_commitments_in_one_block)
{
    // Policy deliberately does not count SOLUTIONCOMMIT toward nDataOut, so one
    // transaction may carry several -- a pool committing for a batch of its own miners.
    // They must all land, and all be erasable together.
    CCommitDB db{MakeDB("commit_batch")};
    Commits batch;
    for (uint8_t i = 1; i <= 8; ++i) batch.emplace_back(H(i), P(i));
    BOOST_CHECK(db.WriteBlock(700, H(0xb7), batch));

    int h{-1};
    std::vector<unsigned char> payout;
    for (uint8_t i = 1; i <= 8; ++i) {
        BOOST_CHECK(db.FindEarliest(H(i), 1000, h, payout));
        BOOST_CHECK_EQUAL(h, 700);
        BOOST_CHECK(payout == P(i));
    }

    std::vector<uint256> hashes;
    for (uint8_t i = 1; i <= 8; ++i) hashes.push_back(H(i));
    BOOST_CHECK(db.EraseBlock(700, H(0xb7), hashes));
    for (uint8_t i = 1; i <= 8; ++i) {
        BOOST_CHECK(!db.FindEarliest(H(i), 1000, h, payout));
    }

    // An empty block writes and erases nothing, successfully -- most blocks carry no
    // commitment at all, so this is the common path, not an edge case.
    BOOST_CHECK(db.WriteBlock(701, H(0xb8), Commits{}));
    BOOST_CHECK(db.EraseBlock(701, H(0xb8), {}));
}

BOOST_AUTO_TEST_CASE(rewriting_the_same_height_is_idempotent)
{
    // Reconnecting the same block must not create a second entry or change the answer.
    CCommitDB db{MakeDB("commit_idempotent")};
    const uint256 sol{H(0x55)};
    BOOST_CHECK(db.WriteBlock(123, H(0xb3), Commits{{sol, P(0x03)}}));
    BOOST_CHECK(db.WriteBlock(123, H(0xb3), Commits{{sol, P(0x03)}}));

    int h{-1};
    std::vector<unsigned char> payout;
    BOOST_CHECK(db.FindEarliest(sol, 1000, h, payout));
    BOOST_CHECK_EQUAL(h, 123);
    BOOST_CHECK(payout == P(0x03));

    // And one erase is enough: there is one entry, not two.
    BOOST_CHECK(db.EraseBlock(123, H(0xb3), {sol}));
    BOOST_CHECK(!db.FindEarliest(sol, 1000, h, payout));
}

BOOST_AUTO_TEST_CASE(height_ordering_is_numeric_not_lexicographic)
{
    // The height is serialized BIG-ENDIAN precisely so LevelDB's byte order is ascending
    // height. With the platform's native little-endian the earliest entry below would be
    // 0x00010000 (65536) rather than 1, so this is the test that catches a regression to
    // ser_writedata32 -- which would compile, store and read back perfectly, and simply
    // pay the wrong miner.
    CCommitDB db{MakeDB("commit_endian")};
    const uint256 sol{H(0x66)};
    BOOST_CHECK(db.WriteBlock(65536, H(0xc1), Commits{{sol, P(0xc1)}}));
    BOOST_CHECK(db.WriteBlock(1, H(0xc2), Commits{{sol, P(0xc2)}}));
    BOOST_CHECK(db.WriteBlock(256, H(0xc3), Commits{{sol, P(0xc3)}}));

    int h{-1};
    std::vector<unsigned char> payout;
    BOOST_CHECK(db.FindEarliest(sol, 1'000'000, h, payout));
    BOOST_CHECK_EQUAL(h, 1);
    BOOST_CHECK(payout == P(0xc2));

    // And the ordering holds as entries are removed, not just at the first query.
    BOOST_CHECK(db.EraseBlock(1, H(0xc2), {sol}));
    BOOST_CHECK(db.FindEarliest(sol, 1'000'000, h, payout));
    BOOST_CHECK_EQUAL(h, 256);
    BOOST_CHECK(db.EraseBlock(256, H(0xc3), {sol}));
    BOOST_CHECK(db.FindEarliest(sol, 1'000'000, h, payout));
    BOOST_CHECK_EQUAL(h, 65536);
}

BOOST_AUTO_TEST_CASE(best_block_marker)
{
    CCommitDB db{MakeDB("commit_bestblock")};
    uint256 best;
    BOOST_CHECK(!db.ReadBestBlock(best));
    BOOST_CHECK(db.WriteBestBlock(H(0x77)));
    BOOST_CHECK(db.ReadBestBlock(best));
    BOOST_CHECK(best == H(0x77));
}

BOOST_AUTO_TEST_SUITE_END()
