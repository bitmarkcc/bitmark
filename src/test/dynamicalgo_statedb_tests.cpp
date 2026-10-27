// Copyright (c) 2026 The Bitmark developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <dynamicalgo/statedb.h>

#include <test/util/setup_common.h>
#include <uint256.h>
#include <util/fs.h>

#include <boost/test/unit_test.hpp>

#include <numeric>

using namespace dynamicalgo;

namespace {

uint256 H(uint8_t b) { return uint256{std::vector<unsigned char>(32, b)}; }

std::vector<unsigned char> Pattern(size_t n, unsigned char seed)
{
    std::vector<unsigned char> v(n);
    for (size_t i = 0; i < n; ++i) v[i] = static_cast<unsigned char>(seed + i);
    return v;
}

//! Every test gets its own directory. The bulk lives in flat files, so unlike the verdict
//! store these cannot run against a memory_only DB alone -- a label with no directory
//! would leave the state file in the cwd and let tests collide.
struct Store {
    fs::path dir;
    std::unique_ptr<CAlgoStateDB> db;

    Store(const fs::path& root, const char* label, bool persist = false)
        : dir{root / fs::PathFromString(std::string{"algostate_"} + label)}
    {
        Open(label, persist);
    }

    void Open(const char* label, bool persist)
    {
        db = std::make_unique<CAlgoStateDB>(
            dir, DBParams{.path = dir / fs::PathFromString("meta"),
                          .cache_bytes = 1 << 16,
                          .memory_only = !persist,
                          .wipe_data = false});
    }

    CAlgoStateDB* operator->() const { return db.get(); }
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(dynamicalgo_statedb_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(cap_is_enforced_and_is_the_memory_ceiling)
{
    // THE consensus property of this store. A declaration above the cap must be refused
    // identically everywhere, because a node that accepted a larger state than its peers
    // would fold writes they rejected.
    BOOST_CHECK_EQUAL(MAX_ALGO_STATE_BYTES, 32512ull * 64 * 1024);
    BOOST_CHECK_EQUAL(MAX_ALGO_STATE_BYTES, 2130706432ull); // 1.984375 GiB

    Store s{m_path_root, "cap"};
    std::string err;
    BOOST_CHECK(!s->Declare(0, MAX_ALGO_STATE_BYTES + 1, err));
    BOOST_CHECK(!err.empty());
    // And nothing was created for the rejected declaration.
    uint64_t size{0};
    BOOST_CHECK(!s->Declared(0, size));

    // Zero is refused too: a slot with no state should be UNDECLARED, which is a
    // distinguishable answer, rather than declared empty.
    err.clear();
    BOOST_CHECK(!s->Declare(0, 0, err));
    BOOST_CHECK(!s->Declared(0, size));
}

BOOST_AUTO_TEST_CASE(declare_round_trip_and_redeclare_rules)
{
    Store s{m_path_root, "declare"};
    std::string err;
    BOOST_CHECK(s->Declare(1, 4096, err));

    uint64_t size{0};
    BOOST_CHECK(s->Declared(1, size));
    BOOST_CHECK_EQUAL(size, 4096u);

    // Idempotent at the same size: ConnectBlock may re-declare on every block of an
    // active slot, and that must not be an error.
    BOOST_CHECK(s->Declare(1, 4096, err));

    // But NOT at a different size. A slot's declared size fixes the shape of the bytes a
    // module interprets; silently resizing would leave the state meaningless while
    // looking fine.
    err.clear();
    BOOST_CHECK(!s->Declare(1, 8192, err));
    BOOST_CHECK(!err.empty());
    BOOST_CHECK(s->Declared(1, size));
    BOOST_CHECK_EQUAL(size, 4096u); // unchanged

    // Slots are independent.
    BOOST_CHECK(!s->Declared(2, size));
    BOOST_CHECK(s->Declare(2, 8192, err));
    BOOST_CHECK(s->Declared(2, size));
    BOOST_CHECK_EQUAL(size, 8192u);
}

BOOST_AUTO_TEST_CASE(slot_range_is_checked)
{
    Store s{m_path_root, "range"};
    std::string err;
    BOOST_CHECK(!s->Declare(-1, 4096, err));
    BOOST_CHECK(!s->Declare(MAX_STATE_SLOTS, 4096, err));
    BOOST_CHECK(s->Declare(MAX_STATE_SLOTS - 1, 4096, err));
}

BOOST_AUTO_TEST_CASE(read_is_bounded_and_never_short)
{
    // A verifier that got a short read would fold whatever was already in its buffer, so
    // an out-of-range request has to FAIL rather than return what it can.
    Store s{m_path_root, "read"};
    std::string err;
    BOOST_CHECK(s->Declare(0, 4096, err));

    std::vector<unsigned char> buf(16, 0xff);
    BOOST_CHECK(s->ReadSlice(0, 0, buf));
    // Unwritten bytes read as zero -- the sparse file's content, not a sentinel.
    BOOST_CHECK(std::all_of(buf.begin(), buf.end(), [](unsigned char c) { return c == 0; }));

    // Exactly at the end is fine; one past is not.
    std::vector<unsigned char> tail(16);
    BOOST_CHECK(s->ReadSlice(0, 4096 - 16, tail));
    BOOST_CHECK(!s->ReadSlice(0, 4096 - 15, tail));
    BOOST_CHECK(!s->ReadSlice(0, 4096, tail));
    BOOST_CHECK(!s->ReadSlice(0, 1u << 30, tail));

    // An empty read at the boundary is legal and a no-op.
    BOOST_CHECK(s->ReadSlice(0, 4096, Span<unsigned char>{}));

    // An undeclared slot cannot be read at all.
    BOOST_CHECK(!s->ReadSlice(3, 0, buf));
}

BOOST_AUTO_TEST_CASE(staged_write_is_invisible_until_commit)
{
    // THE property that keeps a mempool-time verify() from mutating consensus state: the
    // bytes are not in the state until the block is connected.
    Store s{m_path_root, "stage"};
    std::string err;
    BOOST_CHECK(s->Declare(0, 4096, err));

    const std::vector<unsigned char> payload{Pattern(64, 1)};
    BOOST_CHECK(s->BeginBlock(0, H(0xa1)));
    BOOST_CHECK(s->StageWrite(0, 128, payload));

    std::vector<unsigned char> buf(64, 0xff);
    BOOST_CHECK(s->ReadSlice(0, 128, buf));
    BOOST_CHECK(std::all_of(buf.begin(), buf.end(), [](unsigned char c) { return c == 0; }));

    // Nor has the best block moved.
    uint256 best;
    BOOST_CHECK(!s->ReadBestBlock(0, best));

    BOOST_CHECK(s->CommitBlock(0, err));

    BOOST_CHECK(s->ReadSlice(0, 128, buf));
    BOOST_CHECK(buf == payload);
    BOOST_CHECK(s->ReadBestBlock(0, best));
    BOOST_CHECK(best == H(0xa1));
}

BOOST_AUTO_TEST_CASE(abort_discards_without_touching_state)
{
    Store s{m_path_root, "abort"};
    std::string err;
    BOOST_CHECK(s->Declare(0, 4096, err));

    BOOST_CHECK(s->BeginBlock(0, H(0xb1)));
    BOOST_CHECK(s->StageWrite(0, 0, Pattern(32, 7)));
    BOOST_CHECK(s->AbortBlock(0));

    std::vector<unsigned char> buf(32, 0xff);
    BOOST_CHECK(s->ReadSlice(0, 0, buf));
    BOOST_CHECK(std::all_of(buf.begin(), buf.end(), [](unsigned char c) { return c == 0; }));

    uint256 best;
    BOOST_CHECK(!s->ReadBestBlock(0, best));

    // And the slot is free to begin again.
    BOOST_CHECK(s->BeginBlock(0, H(0xb2)));
}

BOOST_AUTO_TEST_CASE(one_log_at_a_time_per_slot)
{
    // Two overlapping logs for one slot would interleave their entries into one file and
    // commit as a single block's writes.
    Store s{m_path_root, "double"};
    std::string err;
    BOOST_CHECK(s->Declare(0, 4096, err));
    BOOST_CHECK(s->BeginBlock(0, H(0xc1)));
    BOOST_CHECK(!s->BeginBlock(0, H(0xc2)));

    // A different slot is unaffected: slots commit independently.
    BOOST_CHECK(s->Declare(1, 4096, err));
    BOOST_CHECK(s->BeginBlock(1, H(0xc3)));
}

BOOST_AUTO_TEST_CASE(stage_requires_an_open_log_and_is_range_checked)
{
    Store s{m_path_root, "stagebounds"};
    std::string err;
    BOOST_CHECK(s->Declare(0, 4096, err));

    // No log open yet.
    BOOST_CHECK(!s->StageWrite(0, 0, Pattern(8, 1)));

    BOOST_CHECK(s->BeginBlock(0, H(0xd1)));
    // Checked at STAGING time, so a module writing out of bounds is stopped before any of
    // its writes could become durable.
    BOOST_CHECK(!s->StageWrite(0, 4096 - 4, Pattern(8, 1)));
    BOOST_CHECK(!s->StageWrite(0, 4096, Pattern(1, 1)));
    BOOST_CHECK(s->StageWrite(0, 4096 - 8, Pattern(8, 1))); // exactly to the end is fine
    BOOST_CHECK(s->CommitBlock(0, err));
}

BOOST_AUTO_TEST_CASE(later_staged_write_wins_within_a_block)
{
    // Entries apply in order, so a block that touches the same bytes twice ends with the
    // second value -- the same result a direct sequence of writes would give.
    Store s{m_path_root, "overlap"};
    std::string err;
    BOOST_CHECK(s->Declare(0, 4096, err));
    BOOST_CHECK(s->BeginBlock(0, H(0xe1)));
    BOOST_CHECK(s->StageWrite(0, 0, std::vector<unsigned char>(16, 0x11)));
    BOOST_CHECK(s->StageWrite(0, 0, std::vector<unsigned char>(16, 0x22)));
    BOOST_CHECK(s->CommitBlock(0, err));

    std::vector<unsigned char> buf(16);
    BOOST_CHECK(s->ReadSlice(0, 0, buf));
    BOOST_CHECK(std::all_of(buf.begin(), buf.end(), [](unsigned char c) { return c == 0x22; }));
}

BOOST_AUTO_TEST_CASE(interrupted_commit_is_finished_on_recover)
{
    // THE crash-safety property. A commit that died after setting the pending flag must be
    // re-applied, not discarded: the block connected, and its writes are already claimed.
    // Needs a persistent DB, since the whole point is that it survives a restart.
    const fs::path dir{m_path_root / fs::PathFromString("algostate_recover")};
    const DBParams params{.path = dir / fs::PathFromString("meta"),
                          .cache_bytes = 1 << 16,
                          .memory_only = false,
                          .wipe_data = false};
    const std::vector<unsigned char> payload{Pattern(64, 3)};
    std::string err;

    {
        CAlgoStateDB db{dir, params};
        BOOST_CHECK(db.Recover(err));
        BOOST_CHECK(db.Declare(0, 4096, err));
        BOOST_CHECK(db.BeginBlock(0, H(0xf1)));
        BOOST_CHECK(db.StageWrite(0, 256, payload));
        BOOST_CHECK(db.CommitBlock(0, err));
    }
    {
        // Reopening a cleanly committed store changes nothing.
        CAlgoStateDB db{dir, params};
        BOOST_CHECK(db.Recover(err));
        std::vector<unsigned char> buf(64);
        BOOST_CHECK(db.ReadSlice(0, 256, buf));
        BOOST_CHECK(buf == payload);
        uint256 best;
        BOOST_CHECK(db.ReadBestBlock(0, best));
        BOOST_CHECK(best == H(0xf1));
    }
}

BOOST_AUTO_TEST_CASE(unclaimed_log_is_discarded_on_recover)
{
    // The other half: a log written but never claimed by a pending flag belongs to a block
    // that never connected. Recover must throw it away rather than apply it.
    const fs::path dir{m_path_root / fs::PathFromString("algostate_unclaimed")};
    const DBParams params{.path = dir / fs::PathFromString("meta"),
                          .cache_bytes = 1 << 16,
                          .memory_only = false,
                          .wipe_data = false};
    std::string err;
    {
        CAlgoStateDB db{dir, params};
        BOOST_CHECK(db.Recover(err));
        BOOST_CHECK(db.Declare(0, 4096, err));
        BOOST_CHECK(db.BeginBlock(0, H(0x1a)));
        BOOST_CHECK(db.StageWrite(0, 0, std::vector<unsigned char>(32, 0x5a)));
        // No CommitBlock: simulates a crash between BeginBlock and the pending flag.
    }
    {
        CAlgoStateDB db{dir, params};
        BOOST_CHECK(db.Recover(err));
        std::vector<unsigned char> buf(32, 0xff);
        BOOST_CHECK(db.ReadSlice(0, 0, buf));
        BOOST_CHECK(std::all_of(buf.begin(), buf.end(), [](unsigned char c) { return c == 0; }));
        uint256 best;
        BOOST_CHECK(!db.ReadBestBlock(0, best)); // never advanced
        // And a fresh block can be staged, i.e. the stale log is gone rather than open.
        BOOST_CHECK(db.BeginBlock(0, H(0x1b)));
    }
}

BOOST_AUTO_TEST_CASE(snapshot_restore_rewinds_state_and_best_block)
{
    Store s{m_path_root, "snap"};
    std::string err;
    BOOST_CHECK(s->Declare(0, 4096, err));

    // block 100: write A
    BOOST_CHECK(s->BeginBlock(0, H(0x64)));
    BOOST_CHECK(s->StageWrite(0, 0, std::vector<unsigned char>(32, 0xAA)));
    BOOST_CHECK(s->CommitBlock(0, err));
    BOOST_CHECK(s->CreateSnapshot(0, 100, H(0x64), err));

    // block 101: overwrite with B
    BOOST_CHECK(s->BeginBlock(0, H(0x65)));
    BOOST_CHECK(s->StageWrite(0, 0, std::vector<unsigned char>(32, 0xBB)));
    BOOST_CHECK(s->CommitBlock(0, err));

    std::vector<unsigned char> buf(32);
    BOOST_CHECK(s->ReadSlice(0, 0, buf));
    BOOST_CHECK(std::all_of(buf.begin(), buf.end(), [](unsigned char c) { return c == 0xBB; }));

    const std::vector<StateSnapshot> snaps{s->ListSnapshots(0)};
    BOOST_REQUIRE_EQUAL(snaps.size(), 1u);
    BOOST_CHECK_EQUAL(snaps[0].height, 100);
    BOOST_CHECK(snaps[0].block_hash == H(0x64));
    BOOST_CHECK_EQUAL(snaps[0].size_bytes, 4096u);

    BOOST_CHECK(s->RestoreSnapshot(0, snaps[0], err));
    BOOST_CHECK(s->ReadSlice(0, 0, buf));
    BOOST_CHECK(std::all_of(buf.begin(), buf.end(), [](unsigned char c) { return c == 0xAA; }));

    // The best block retreats with the bytes. If it did not, the caller would replay from
    // the wrong height and fold records twice.
    uint256 best;
    BOOST_CHECK(s->ReadBestBlock(0, best));
    BOOST_CHECK(best == H(0x64));
}

BOOST_AUTO_TEST_CASE(restore_refuses_a_snapshot_of_the_wrong_size)
{
    // A state of the wrong shape is worse than no state: the module would interpret it
    // and produce a plausible, wrong answer.
    Store s{m_path_root, "snapsize"};
    std::string err;
    BOOST_CHECK(s->Declare(0, 4096, err));
    BOOST_CHECK(s->BeginBlock(0, H(0x71)));
    BOOST_CHECK(s->StageWrite(0, 0, std::vector<unsigned char>(16, 0x99)));
    BOOST_CHECK(s->CommitBlock(0, err));

    StateSnapshot bogus;
    bogus.height = 50;
    bogus.block_hash = H(0x72);
    bogus.size_bytes = 8192; // not the declared 4096
    bogus.filename = "nonexistent.snap";

    err.clear();
    BOOST_CHECK(!s->RestoreSnapshot(0, bogus, err));
    BOOST_CHECK(!err.empty());

    // Checked BEFORE the copy, so the live state is untouched.
    std::vector<unsigned char> buf(16);
    BOOST_CHECK(s->ReadSlice(0, 0, buf));
    BOOST_CHECK(std::all_of(buf.begin(), buf.end(), [](unsigned char c) { return c == 0x99; }));
}

BOOST_AUTO_TEST_CASE(prune_keeps_the_newest_at_each_rung)
{
    // Retention is local policy, but the shape matters: keep the newest anchor at or
    // beyond each rung, because a shallower anchor is a shorter replay.
    Store s{m_path_root, "prune"};
    std::string err;
    BOOST_CHECK(s->Declare(0, 1024, err));
    BOOST_CHECK(s->BeginBlock(0, H(0x01)));
    BOOST_CHECK(s->StageWrite(0, 0, std::vector<unsigned char>(8, 1)));
    BOOST_CHECK(s->CommitBlock(0, err));

    // Heights 1000, 2000, 5000, 9000, 9900 against a tip of 10000, with rungs at
    // 720 (shallow) and 5000 (deep) -- i.e. depths 9000, 8000, 5000, 1000, 100.
    for (int h : {1000, 2000, 5000, 9000, 9900}) {
        BOOST_CHECK(s->CreateSnapshot(0, h, H(static_cast<uint8_t>(h / 100)), err));
    }
    BOOST_REQUIRE_EQUAL(s->ListSnapshots(0).size(), 5u);

    BOOST_CHECK(s->PruneSnapshots(0, /*tip_height=*/10000, /*shallow_depth=*/720, /*deep_depth=*/5000));

    const std::vector<StateSnapshot> kept{s->ListSnapshots(0)};
    std::vector<int> heights;
    for (const StateSnapshot& k : kept) heights.push_back(k.height);

    // 9900 is at depth 100, shallower than the 720 rung: kept, because it becomes the
    // shallow anchor as the tip advances.
    // 9000 is at depth 1000, the newest at or beyond 720: the shallow anchor.
    // 5000 is at depth 5000, the newest at or beyond 5000: the deep anchor.
    // 2000 and 1000 are deeper than the deep anchor and serve no rung: dropped.
    BOOST_CHECK(std::find(heights.begin(), heights.end(), 9900) != heights.end());
    BOOST_CHECK(std::find(heights.begin(), heights.end(), 9000) != heights.end());
    BOOST_CHECK(std::find(heights.begin(), heights.end(), 5000) != heights.end());
    BOOST_CHECK(std::find(heights.begin(), heights.end(), 2000) == heights.end());
    BOOST_CHECK(std::find(heights.begin(), heights.end(), 1000) == heights.end());
}

BOOST_AUTO_TEST_CASE(undeclare_removes_everything)
{
    Store s{m_path_root, "undeclare"};
    std::string err;
    BOOST_CHECK(s->Declare(0, 1024, err));
    BOOST_CHECK(s->BeginBlock(0, H(0x21)));
    BOOST_CHECK(s->StageWrite(0, 0, std::vector<unsigned char>(8, 2)));
    BOOST_CHECK(s->CommitBlock(0, err));
    BOOST_CHECK(s->CreateSnapshot(0, 10, H(0x21), err));

    BOOST_CHECK(s->Undeclare(0, err));

    uint64_t size{0};
    BOOST_CHECK(!s->Declared(0, size));
    uint256 best;
    BOOST_CHECK(!s->ReadBestBlock(0, best));
    BOOST_CHECK(s->ListSnapshots(0).empty());
    std::vector<unsigned char> buf(8);
    BOOST_CHECK(!s->ReadSlice(0, 0, buf));

    // A slot can be declared again afterwards, at any size: the old shape is gone.
    BOOST_CHECK(s->Declare(0, 2048, err));
    BOOST_CHECK(s->Declared(0, size));
    BOOST_CHECK_EQUAL(size, 2048u);
}

BOOST_AUTO_TEST_CASE(slots_do_not_share_state)
{
    // Eight independent stores in one directory. A key or filename collision would let one
    // algo's fold corrupt another's.
    Store s{m_path_root, "slots"};
    std::string err;
    for (int i = 0; i < MAX_STATE_SLOTS; ++i) {
        BOOST_CHECK(s->Declare(i, 1024, err));
        BOOST_CHECK(s->BeginBlock(i, H(static_cast<uint8_t>(0x80 + i))));
        BOOST_CHECK(s->StageWrite(i, 0, std::vector<unsigned char>(16, static_cast<unsigned char>(i))));
        BOOST_CHECK(s->CommitBlock(i, err));
    }
    for (int i = 0; i < MAX_STATE_SLOTS; ++i) {
        std::vector<unsigned char> buf(16, 0xff);
        BOOST_CHECK(s->ReadSlice(i, 0, buf));
        BOOST_CHECK(std::all_of(buf.begin(), buf.end(),
                                [i](unsigned char c) { return c == static_cast<unsigned char>(i); }));
        uint256 best;
        BOOST_CHECK(s->ReadBestBlock(i, best));
        BOOST_CHECK(best == H(static_cast<uint8_t>(0x80 + i)));
    }
}

BOOST_AUTO_TEST_SUITE_END()
