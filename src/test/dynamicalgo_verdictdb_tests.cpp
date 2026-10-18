// Copyright (c) 2026 The Bitmark developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <dynamicalgo/verdictdb.h>

#include <test/util/setup_common.h>
#include <uint256.h>
#include <util/fs.h>

#include <boost/test/unit_test.hpp>

using namespace dynamicalgo;

namespace {

CVerdictDB MakeDB(const char* label)
{
    return CVerdictDB{DBParams{.path = fs::path{label},
                               .cache_bytes = 1 << 16,
                               .memory_only = true, // no directory is created; a label only
                               .wipe_data = false}};
}

uint256 H(uint8_t b) { return uint256{std::vector<unsigned char>(32, b)}; }

} // namespace

BOOST_FIXTURE_TEST_SUITE(dynamicalgo_verdictdb_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(absent_is_not_false)
{
    // THE property the whole store exists to provide. "No valid solution" and "this node
    // cannot answer" must not be the same reading: a verifier that took absent for false
    // would fold a shorter history than the network and still agree with itself, turning
    // local data loss into a silently different model. Read() must therefore report
    // failure for an unknown block rather than hand back a plausible `false`.
    CVerdictDB db{MakeDB("verdict_absent")};
    bool out{true};
    BOOST_CHECK(!db.Read(H(0xaa), out));
    BOOST_CHECK(out); // left untouched, so a caller ignoring the return value gets no lie

    BOOST_CHECK(db.Write(H(0xaa), false));
    BOOST_CHECK(db.Read(H(0xaa), out));
    BOOST_CHECK(!out); // NOW it is false, and distinguishable from the above
}

BOOST_AUTO_TEST_CASE(round_trip_both_verdicts)
{
    CVerdictDB db{MakeDB("verdict_roundtrip")};
    BOOST_CHECK(db.Write(H(0x01), true));
    BOOST_CHECK(db.Write(H(0x02), false));

    bool out{false};
    BOOST_CHECK(db.Read(H(0x01), out));
    BOOST_CHECK(out);
    out = true;
    BOOST_CHECK(db.Read(H(0x02), out));
    BOOST_CHECK(!out);
}

BOOST_AUTO_TEST_CASE(rewrite_replaces)
{
    // A block is connected, disconnected and reconnected without an intervening erase in
    // some paths; the later write must win rather than be ignored.
    CVerdictDB db{MakeDB("verdict_rewrite")};
    BOOST_CHECK(db.Write(H(0x07), true));
    BOOST_CHECK(db.Write(H(0x07), false));
    bool out{true};
    BOOST_CHECK(db.Read(H(0x07), out));
    BOOST_CHECK(!out);
}

BOOST_AUTO_TEST_CASE(erase_returns_to_absent)
{
    // DisconnectBlock erases, and the result has to be ABSENT rather than false -- the
    // two are different answers, and a disconnected block genuinely has no verdict.
    CVerdictDB db{MakeDB("verdict_erase")};
    BOOST_CHECK(db.Write(H(0x33), true));
    BOOST_CHECK(db.Erase(H(0x33)));

    bool out{true};
    BOOST_CHECK(!db.Read(H(0x33), out));
    BOOST_CHECK(out); // untouched again: absent, not false
}

BOOST_AUTO_TEST_CASE(erasing_an_absent_key_is_not_an_error)
{
    // DisconnectBlock erases unconditionally, including for pre-activation blocks that
    // never had an entry. If that were an error, every reorg below the fork would fail.
    CVerdictDB db{MakeDB("verdict_erase_absent")};
    BOOST_CHECK(db.Erase(H(0x44)));
}

BOOST_AUTO_TEST_CASE(keyed_by_hash_so_a_reorg_cannot_alias)
{
    // WHY THE KEY IS THE BLOCK HASH AND NOT THE HEIGHT. Two blocks can occupy the same
    // height -- that is what a reorg is. Keyed by height, the replaced block's verdict
    // would answer for its replacement, and a stateful algo would fold a record the new
    // chain never accepted. Here they are simply different keys, so the stale entry is
    // inert even if DisconnectBlock never erased it.
    CVerdictDB db{MakeDB("verdict_reorg")};
    const uint256 orphaned{H(0x51)};   // was at height h
    const uint256 replacement{H(0x52)}; // now at height h

    BOOST_CHECK(db.Write(orphaned, true));
    BOOST_CHECK(db.Write(replacement, false));

    bool out{false};
    BOOST_CHECK(db.Read(replacement, out));
    BOOST_CHECK(!out); // the replacement's own verdict, not the orphan's

    // And the orphan's entry, if a disconnect failed to remove it, can never be reached
    // for the replacement.
    out = false;
    BOOST_CHECK(db.Read(orphaned, out));
    BOOST_CHECK(out);
}

BOOST_AUTO_TEST_CASE(best_block_tracks_separately)
{
    // The best-block marker is advanced by the CALLER after the rest of a block's
    // side-DB writes succeed, so Write() must not touch it -- otherwise this store could
    // be left claiming a block whose other stores failed.
    CVerdictDB db{MakeDB("verdict_bestblock")};
    uint256 best;
    BOOST_CHECK(!db.ReadBestBlock(best)); // nothing before the first block

    BOOST_CHECK(db.Write(H(0x61), true));
    BOOST_CHECK(!db.ReadBestBlock(best)); // still nothing: Write() does not advance it

    BOOST_CHECK(db.WriteBestBlock(H(0x61)));
    BOOST_CHECK(db.ReadBestBlock(best));
    BOOST_CHECK(best == H(0x61));

    // A disconnect retreats it to the parent.
    BOOST_CHECK(db.WriteBestBlock(H(0x60)));
    BOOST_CHECK(db.ReadBestBlock(best));
    BOOST_CHECK(best == H(0x60));
}

BOOST_AUTO_TEST_CASE(verdict_key_does_not_collide_with_best_block)
{
    // The two key prefixes ('v' and 'B') share one keyspace. A block hash whose bytes
    // happen to look like the best-block key must not shadow it, and vice versa.
    CVerdictDB db{MakeDB("verdict_prefix")};
    BOOST_CHECK(db.WriteBestBlock(H(0xBB)));
    BOOST_CHECK(db.Write(H(0xBB), true));

    uint256 best;
    BOOST_CHECK(db.ReadBestBlock(best));
    BOOST_CHECK(best == H(0xBB));
    bool out{false};
    BOOST_CHECK(db.Read(H(0xBB), out));
    BOOST_CHECK(out);

    // Erasing the verdict leaves the marker alone.
    BOOST_CHECK(db.Erase(H(0xBB)));
    BOOST_CHECK(db.ReadBestBlock(best));
    BOOST_CHECK(best == H(0xBB));
}

BOOST_AUTO_TEST_SUITE_END()
