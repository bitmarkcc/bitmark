// Copyright (c) 2026 The Bitmark developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <dynamicalgo/statedb.h>

#include <logging.h>
#include <util/fs_helpers.h>
#include <util/strencodings.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <limits>
#include <tinyformat.h>

namespace dynamicalgo {

namespace {

constexpr uint8_t DB_SIZE{'z'};      // (DB_SIZE, uint8 slot)     -> uint64 declared size
constexpr uint8_t DB_BESTBLOCK{'B'}; // (DB_BESTBLOCK, uint8 slot) -> uint256
constexpr uint8_t DB_PENDING{'p'};   // (DB_PENDING, uint8 slot)   -> uint256 committing block
constexpr uint8_t DB_SNAPSHOT{'s'};  // (DB_SNAPSHOT, uint8 slot, uint256 hash) -> (height, size, name)

auto SizeKey(int slot) { return std::make_pair(DB_SIZE, static_cast<uint8_t>(slot)); }
auto BestKey(int slot) { return std::make_pair(DB_BESTBLOCK, static_cast<uint8_t>(slot)); }
auto PendingKey(int slot) { return std::make_pair(DB_PENDING, static_cast<uint8_t>(slot)); }
auto SnapKey(int slot, const uint256& h)
{
    return std::make_pair(DB_SNAPSHOT, std::make_pair(static_cast<uint8_t>(slot), h));
}

//! A redo log's header. The magic exists only to refuse a file that is not one of ours;
//! it carries no version, because a log never outlives the commit that wrote it -- one is
//! either applied or discarded before anything else runs. There is also no checksum, and
//! that is deliberate: a torn log is caught by the ABSENCE of the pending flag, since the
//! flag is only set after the log has been fsynced in full (see CommitBlock).
constexpr uint32_t REDO_MAGIC{0x42544d53}; // "BTMS"

struct RedoHeader {
    uint32_t magic;
    uint32_t slot;
    unsigned char block_hash[32];
};

//! Entry: offset, length, then `length` raw bytes. Written field by field rather than as
//! a struct: `{uint64_t; uint32_t;}` pads to 16 bytes, so an fwrite of sizeof would put
//! four uninitialised bytes on disk and make the on-disk layout depend on the ABI's
//! padding. The log is single-machine and single-commit, so byte ORDER needs no
//! normalising -- but writing uninitialised memory is worth avoiding regardless.
constexpr size_t REDO_ENTRY_BYTES{12};

bool WriteRedoEntry(std::FILE* f, uint64_t offset, uint32_t length)
{
    unsigned char buf[REDO_ENTRY_BYTES];
    std::memcpy(buf, &offset, 8);
    std::memcpy(buf + 8, &length, 4);
    return std::fwrite(buf, 1, sizeof(buf), f) == sizeof(buf);
}

//! False at a clean end of log as well as on a short tail; the caller cannot tell them
//! apart and does not need to -- a truncated trailing entry belongs to a log that was
//! never fsynced, which means it was never claimed.
bool ReadRedoEntry(std::FILE* f, uint64_t& offset, uint32_t& length)
{
    unsigned char buf[REDO_ENTRY_BYTES];
    if (std::fread(buf, 1, sizeof(buf), f) != sizeof(buf)) return false;
    std::memcpy(&offset, buf, 8);
    std::memcpy(&length, buf + 8, 4);
    return true;
}

//! TruncateFile takes an unsigned int, so a declared size above 4 GiB would be silently
//! truncated to its low 32 bits -- a state file shorter than its declaration, which every
//! bounds check here would then happily accept. The cap makes that unreachable; this
//! asserts the two stay consistent if the cap is ever raised.
static_assert(MAX_ALGO_STATE_BYTES <= std::numeric_limits<unsigned int>::max(),
              "MAX_ALGO_STATE_BYTES must fit TruncateFile's unsigned int length");

bool SlotInRange(int slot) { return slot >= 0 && slot < MAX_STATE_SLOTS; }

//! Open for read+write without truncating, creating if absent. "r+b" refuses a missing
//! file and "w+b" truncates an existing one, so neither alone will do.
std::FILE* OpenRW(const fs::path& p)
{
    std::FILE* f{fsbridge::fopen(p, "r+b")};
    if (!f) f = fsbridge::fopen(p, "w+b");
    return f;
}

bool SeekTo(std::FILE* f, uint64_t offset)
{
#ifdef WIN32
    return _fseeki64(f, static_cast<int64_t>(offset), SEEK_SET) == 0;
#else
    return fseeko(f, static_cast<off_t>(offset), SEEK_SET) == 0;
#endif
}

//! Copy a whole file, fsyncing the destination. Used for snapshot create and restore,
//! which are the only two bulk copies here; a block commit never copies the state.
bool CopyFileSynced(const fs::path& from, const fs::path& to, uint64_t expect_bytes, std::string& err)
{
    std::FILE* src{fsbridge::fopen(from, "rb")};
    if (!src) { err = strprintf("cannot open %s", fs::PathToString(from)); return false; }
    std::FILE* dst{fsbridge::fopen(to, "wb")};
    if (!dst) { std::fclose(src); err = strprintf("cannot create %s", fs::PathToString(to)); return false; }

    std::vector<unsigned char> buf(1 << 20);
    uint64_t copied{0};
    bool ok{true};
    while (copied < expect_bytes) {
        const size_t want{static_cast<size_t>(std::min<uint64_t>(buf.size(), expect_bytes - copied))};
        const size_t got{std::fread(buf.data(), 1, want, src)};
        if (got == 0) {
            if (std::ferror(src)) { ok = false; break; } // a real I/O error, not a hole
            // Genuine EOF: the sparse tail past the last write. Pad so the destination is
            // always exactly expect_bytes.
            std::fill_n(buf.begin(), want, 0);
            if (std::fwrite(buf.data(), 1, want, dst) != want) { ok = false; break; }
            copied += want;
            continue;
        }
        if (std::fwrite(buf.data(), 1, got, dst) != got) { ok = false; break; }
        copied += got;
    }
    if (ok) ok = FileCommit(dst);
    std::fclose(src);
    std::fclose(dst);
    if (!ok) {
        fs::remove(to);
        err = strprintf("copy %s -> %s failed", fs::PathToString(from), fs::PathToString(to));
    }
    return ok;
}

} // namespace

CAlgoStateDB::CAlgoStateDB(fs::path dir, DBParams db_params)
    : m_dir{std::move(dir)}, m_db{std::move(db_params)}
{
    TryCreateDirectories(m_dir);
}

fs::path CAlgoStateDB::StatePath(int slot) const
{
    return m_dir / fs::PathFromString(strprintf("s%d.dat", slot));
}

fs::path CAlgoStateDB::RedoPath(int slot) const
{
    return m_dir / fs::PathFromString(strprintf("s%d.redo", slot));
}

fs::path CAlgoStateDB::SnapshotPath(const std::string& filename) const
{
    return m_dir / fs::PathFromString(filename);
}

// --- declaration -----------------------------------------------------------------

bool CAlgoStateDB::Declare(int slot, uint64_t size_bytes, std::string& err)
{
    if (!SlotInRange(slot)) { err = strprintf("slot %d out of range", slot); return false; }
    if (size_bytes == 0) { err = "declared size is zero"; return false; }
    if (size_bytes > MAX_ALGO_STATE_BYTES) {
        // The consensus ceiling. Reported with both numbers because the only useful
        // response is to publish a module that declares less.
        err = strprintf("declared state %d bytes exceeds MAX_ALGO_STATE_BYTES %d",
                        size_bytes, MAX_ALGO_STATE_BYTES);
        return false;
    }

    uint64_t existing{0};
    if (m_db.Read(SizeKey(slot), existing)) {
        if (existing != size_bytes) {
            err = strprintf("slot %d already declared at %d bytes, cannot redeclare at %d",
                            slot, existing, size_bytes);
            return false;
        }
        return true; // idempotent: same slot, same size
    }

    if (!CheckDiskSpace(m_dir, size_bytes)) {
        err = strprintf("insufficient disk space for %d bytes of slot %d state", size_bytes, slot);
        return false;
    }

    const fs::path p{StatePath(slot)};
    std::FILE* f{OpenRW(p)};
    if (!f) { err = strprintf("cannot create %s", fs::PathToString(p)); return false; }
    // Sparse: the file reports the declared length but occupies nothing until written.
    const bool truncated{TruncateFile(f, static_cast<unsigned int>(size_bytes))};
    const bool synced{truncated && FileCommit(f)};
    std::fclose(f);
    if (!synced) {
        fs::remove(p);
        err = strprintf("cannot size %s to %d bytes", fs::PathToString(p), size_bytes);
        return false;
    }

    if (!m_db.Write(SizeKey(slot), size_bytes)) {
        fs::remove(p);
        err = strprintf("cannot record declared size for slot %d", slot);
        return false;
    }
    LogPrintf("Dynamic-algo state: slot %d declared %d bytes (%s)\n",
              slot, size_bytes, fs::PathToString(p));
    return true;
}

bool CAlgoStateDB::Declared(int slot, uint64_t& size_out) const
{
    if (!SlotInRange(slot)) return false;
    return m_db.Read(SizeKey(slot), size_out);
}

bool CAlgoStateDB::Undeclare(int slot, std::string& err)
{
    if (!SlotInRange(slot)) { err = strprintf("slot %d out of range", slot); return false; }

    for (const StateSnapshot& s : ListSnapshots(slot)) {
        fs::remove(SnapshotPath(s.filename));
        m_db.Erase(SnapKey(slot, s.block_hash));
    }
    fs::remove(RedoPath(slot));
    fs::remove(StatePath(slot));

    CDBBatch batch{m_db};
    batch.Erase(SizeKey(slot));
    batch.Erase(BestKey(slot));
    batch.Erase(PendingKey(slot));
    if (!m_db.WriteBatch(batch, /*fSync=*/true)) {
        err = strprintf("cannot clear metadata for slot %d", slot);
        return false;
    }
    return true;
}

// --- reads -----------------------------------------------------------------------

bool CAlgoStateDB::ReadSlice(int slot, uint64_t offset, Span<unsigned char> out) const
{
    uint64_t size{0};
    if (!Declared(slot, size)) return false;
    // Overflow-safe: offset and out.size() are each bounded by size, so the sum cannot
    // wrap once offset is known to be within it.
    if (offset > size || out.size() > size - offset) return false;
    if (out.empty()) return true;

    std::FILE* f{fsbridge::fopen(StatePath(slot), "rb")};
    if (!f) return false;
    bool ok{SeekTo(f, offset)};
    if (ok) {
        const size_t got{std::fread(out.data(), 1, out.size(), f)};
        if (got != out.size()) {
            if (std::ferror(f)) {
                // An I/O error must not become a successful read of zeros: that would
                // hand a verifier a state it could fold without ever knowing it was
                // wrong. Fail, and let the caller treat it as the local fault it is.
                ok = false;
            } else {
                // EOF inside the declared size: the sparse tail was never written, and
                // those bytes are zero by definition.
                std::fill(out.begin() + got, out.end(), 0);
            }
        }
    }
    std::fclose(f);
    return ok;
}

// --- staged per-block writes ------------------------------------------------------

bool CAlgoStateDB::BeginBlock(int slot, const uint256& block_hash)
{
    uint64_t size{0};
    if (!Declared(slot, size)) return false;

    uint256 pending;
    if (m_db.Read(PendingKey(slot), pending)) return false; // a commit is in flight
    if (fs::exists(RedoPath(slot))) return false;           // a log is already open

    std::FILE* f{fsbridge::fopen(RedoPath(slot), "wb")};
    if (!f) return false;

    RedoHeader h{};
    h.magic = REDO_MAGIC;
    h.slot = static_cast<uint32_t>(slot);
    std::memcpy(h.block_hash, block_hash.begin(), 32);
    const bool ok{std::fwrite(&h, sizeof(h), 1, f) == 1};
    std::fclose(f);
    if (!ok) fs::remove(RedoPath(slot));
    return ok;
}

bool CAlgoStateDB::StageWrite(int slot, uint64_t offset, Span<const unsigned char> bytes)
{
    uint64_t size{0};
    if (!Declared(slot, size)) return false;
    if (offset > size || bytes.size() > size - offset) return false;
    if (bytes.empty()) return true;
    if (!fs::exists(RedoPath(slot))) return false; // no open log

    std::FILE* f{fsbridge::fopen(RedoPath(slot), "ab")};
    if (!f) return false;
    bool ok{WriteRedoEntry(f, offset, static_cast<uint32_t>(bytes.size()))};
    if (ok) ok = std::fwrite(bytes.data(), 1, bytes.size(), f) == bytes.size();
    std::fclose(f);
    return ok;
}

bool CAlgoStateDB::ApplyRedo(int slot, std::string& err)
{
    uint64_t size{0};
    if (!Declared(slot, size)) { err = strprintf("slot %d undeclared", slot); return false; }

    const fs::path rp{RedoPath(slot)};
    std::FILE* rf{fsbridge::fopen(rp, "rb")};
    if (!rf) { err = strprintf("cannot open %s", fs::PathToString(rp)); return false; }

    RedoHeader h{};
    if (std::fread(&h, sizeof(h), 1, rf) != 1 || h.magic != REDO_MAGIC ||
        h.slot != static_cast<uint32_t>(slot)) {
        std::fclose(rf);
        err = strprintf("%s is not a redo log for slot %d", fs::PathToString(rp), slot);
        return false;
    }

    std::FILE* sf{OpenRW(StatePath(slot))};
    if (!sf) { std::fclose(rf); err = "cannot open state file"; return false; }

    std::vector<unsigned char> buf;
    bool ok{true};
    for (;;) {
        uint64_t eoff{0};
        uint32_t elen{0};
        if (!ReadRedoEntry(rf, eoff, elen)) break; // end of log
        if (eoff > size || elen > size - eoff) { ok = false; break; }
        buf.resize(elen);
        if (std::fread(buf.data(), 1, elen, rf) != elen) { ok = false; break; }
        if (!SeekTo(sf, eoff) || std::fwrite(buf.data(), 1, elen, sf) != elen) {
            ok = false;
            break;
        }
    }
    if (ok) ok = FileCommit(sf);
    std::fclose(sf);
    std::fclose(rf);
    if (!ok) err = strprintf("applying %s failed", fs::PathToString(rp));
    return ok;
}

bool CAlgoStateDB::CommitBlock(int slot, std::string& err)
{
    if (!SlotInRange(slot)) { err = strprintf("slot %d out of range", slot); return false; }
    const fs::path rp{RedoPath(slot)};
    if (!fs::exists(rp)) { err = strprintf("no open log for slot %d", slot); return false; }

    // (1) the log is durable before anything claims it exists.
    {
        std::FILE* f{fsbridge::fopen(rp, "r+b")};
        if (!f || !FileCommit(f)) {
            if (f) std::fclose(f);
            err = strprintf("cannot sync %s", fs::PathToString(rp));
            return false;
        }
        std::fclose(f);
    }

    RedoHeader h{};
    {
        std::FILE* f{fsbridge::fopen(rp, "rb")};
        if (!f || std::fread(&h, sizeof(h), 1, f) != 1) {
            if (f) std::fclose(f);
            err = strprintf("cannot read header of %s", fs::PathToString(rp));
            return false;
        }
        std::fclose(f);
    }
    const uint256 block_hash{Span<const unsigned char>{h.block_hash, 32}};

    // (2) and now recoverable. Synced, because a pending flag that did not survive the
    // crash it exists to describe would be worse than none.
    if (!m_db.Write(PendingKey(slot), block_hash, /*fSync=*/true)) {
        err = strprintf("cannot set pending flag for slot %d", slot);
        return false;
    }

    // (3) and (4).
    if (!ApplyRedo(slot, err)) return false;

    // (5) best block advances and the flag clears together, so no state can be both
    // committed and pending.
    CDBBatch batch{m_db};
    batch.Write(BestKey(slot), block_hash);
    batch.Erase(PendingKey(slot));
    if (!m_db.WriteBatch(batch, /*fSync=*/true)) {
        err = strprintf("cannot advance best block for slot %d", slot);
        return false;
    }

    // (6) hygiene only; a leftover log with no pending flag is discarded by Recover().
    fs::remove(rp);
    return true;
}

bool CAlgoStateDB::AbortBlock(int slot)
{
    if (!SlotInRange(slot)) return false;
    uint256 pending;
    if (m_db.Read(PendingKey(slot), pending)) return false; // past the point of no return
    fs::remove(RedoPath(slot));
    return true;
}

bool CAlgoStateDB::Recover(std::string& err)
{
    for (int slot = 0; slot < MAX_STATE_SLOTS; ++slot) {
        uint64_t size{0};
        const bool declared{Declared(slot, size)};
        const fs::path rp{RedoPath(slot)};
        uint256 pending;
        const bool has_pending{m_db.Read(PendingKey(slot), pending)};

        if (!has_pending) {
            // No flag: either nothing was in flight, or a log was written but never
            // claimed. Both discard.
            if (fs::exists(rp)) {
                LogPrintf("Dynamic-algo state: slot %d discarding unclaimed log %s\n",
                          slot, fs::PathToString(rp));
                fs::remove(rp);
            }
            continue;
        }

        if (!declared) {
            err = strprintf("slot %d has a pending commit but no declared state", slot);
            return false;
        }
        if (!fs::exists(rp)) {
            // The flag outlived its log. Nothing can be re-applied, and the state file is
            // of unknown completeness -- it may hold some of the block's writes. Refuse to
            // guess: the caller must rewind to a snapshot and replay.
            err = strprintf("slot %d has a pending commit for %s but its log is gone; "
                            "restore a snapshot and replay",
                            slot, pending.ToString());
            return false;
        }

        LogPrintf("Dynamic-algo state: slot %d finishing interrupted commit for %s\n",
                  slot, pending.ToString());
        if (!ApplyRedo(slot, err)) return false;

        CDBBatch batch{m_db};
        batch.Write(BestKey(slot), pending);
        batch.Erase(PendingKey(slot));
        if (!m_db.WriteBatch(batch, /*fSync=*/true)) {
            err = strprintf("cannot advance best block for slot %d during recovery", slot);
            return false;
        }
        fs::remove(rp);
    }
    return true;
}

// --- best block ------------------------------------------------------------------

bool CAlgoStateDB::ReadBestBlock(int slot, uint256& out) const
{
    if (!SlotInRange(slot)) return false;
    return m_db.Read(BestKey(slot), out);
}

// --- snapshots -------------------------------------------------------------------

bool CAlgoStateDB::CreateSnapshot(int slot, int height, const uint256& block_hash, std::string& err)
{
    uint64_t size{0};
    if (!Declared(slot, size)) { err = strprintf("slot %d undeclared", slot); return false; }
    if (!CheckDiskSpace(m_dir, size)) {
        err = strprintf("insufficient disk space for a %d byte snapshot", size);
        return false;
    }

    // Named by block hash, not height: two blocks can share a height, and a snapshot that
    // answered for the wrong one would anchor a replay to a branch that no longer exists.
    const std::string name{strprintf("s%d-%d-%s.snap", slot, height, block_hash.ToString().substr(0, 16))};
    if (!CopyFileSynced(StatePath(slot), SnapshotPath(name), size, err)) return false;

    StateSnapshot s;
    s.height = height;
    s.block_hash = block_hash;
    s.size_bytes = size;
    s.filename = name;
    if (!m_db.Write(SnapKey(slot, block_hash), s, /*fSync=*/true)) {
        fs::remove(SnapshotPath(name));
        err = strprintf("cannot record snapshot for slot %d", slot);
        return false;
    }
    LogPrintf("Dynamic-algo state: slot %d snapshot at height %d (%s)\n", slot, height, name);
    return true;
}

std::vector<StateSnapshot> CAlgoStateDB::ListSnapshots(int slot) const
{
    std::vector<StateSnapshot> out;
    if (!SlotInRange(slot)) return out;

    // NewIterator() is non-const; the established Core idiom for a read-only walk.
    std::unique_ptr<CDBIterator> it{const_cast<CDBWrapper&>(m_db).NewIterator()};
    for (it->Seek(std::make_pair(DB_SNAPSHOT, std::make_pair(static_cast<uint8_t>(slot), uint256{})));
         it->Valid(); it->Next()) {
        std::pair<uint8_t, std::pair<uint8_t, uint256>> key;
        if (!it->GetKey(key)) break;
        if (key.first != DB_SNAPSHOT || key.second.first != static_cast<uint8_t>(slot)) break;

        StateSnapshot s;
        if (!it->GetValue(s)) continue;
        // The key is authoritative for the hash: a value whose stored copy disagreed
        // would be corruption, and the key is what the caller looked it up by.
        s.block_hash = key.second.second;
        // A recorded snapshot whose file is gone is not a snapshot. Omitted rather than
        // returned, so a caller cannot pick it as a rewind anchor and fail mid-restore.
        if (!fs::exists(SnapshotPath(s.filename))) continue;
        out.push_back(std::move(s));
    }
    std::sort(out.begin(), out.end(),
              [](const StateSnapshot& a, const StateSnapshot& b) { return a.height < b.height; });
    return out;
}

bool CAlgoStateDB::RestoreSnapshot(int slot, const StateSnapshot& snap, std::string& err)
{
    uint64_t size{0};
    if (!Declared(slot, size)) { err = strprintf("slot %d undeclared", slot); return false; }
    if (snap.size_bytes != size) {
        // Restoring a state of the wrong shape would leave the slot holding bytes a module
        // built for this declaration cannot interpret. Refuse before touching anything.
        err = strprintf("snapshot is %d bytes but slot %d is declared %d",
                        snap.size_bytes, slot, size);
        return false;
    }
    uint256 pending;
    if (m_db.Read(PendingKey(slot), pending)) {
        err = strprintf("slot %d has a commit in flight; recover before restoring", slot);
        return false;
    }

    // Any open log describes writes on top of the state being replaced.
    fs::remove(RedoPath(slot));

    if (!CopyFileSynced(SnapshotPath(snap.filename), StatePath(slot), size, err)) return false;
    if (!m_db.Write(BestKey(slot), snap.block_hash, /*fSync=*/true)) {
        err = strprintf("restored slot %d but cannot set its best block", slot);
        return false;
    }
    LogPrintf("Dynamic-algo state: slot %d restored to height %d (%s)\n",
              slot, snap.height, snap.block_hash.ToString());
    return true;
}

bool CAlgoStateDB::PruneSnapshots(int slot, int tip_height, int shallow_depth, int deep_depth)
{
    const std::vector<StateSnapshot> snaps{ListSnapshots(slot)};
    if (snaps.empty()) return true;

    // Keep the NEWEST snapshot at or beyond each rung. Newest, because a shallower anchor
    // means a shorter replay, and the rung is a minimum depth rather than a target.
    const StateSnapshot* keep_shallow{nullptr};
    const StateSnapshot* keep_deep{nullptr};
    for (const StateSnapshot& s : snaps) { // ascending height, so later wins
        const int depth{tip_height - s.height};
        if (depth >= shallow_depth && (!keep_shallow || s.height > keep_shallow->height)) {
            keep_shallow = &s;
        }
        if (depth >= deep_depth && (!keep_deep || s.height > keep_deep->height)) {
            keep_deep = &s;
        }
    }

    bool ok{true};
    for (const StateSnapshot& s : snaps) {
        if ((keep_shallow && s.block_hash == keep_shallow->block_hash) ||
            (keep_deep && s.block_hash == keep_deep->block_hash)) {
            continue;
        }
        // Snapshots ABOVE the shallow rung are kept too: one of them becomes the shallow
        // anchor as the tip advances, and discarding them would leave the slot with no
        // shallow rung until a new snapshot is taken.
        if (tip_height - s.height < shallow_depth) continue;

        fs::remove(SnapshotPath(s.filename));
        if (!m_db.Erase(SnapKey(slot, s.block_hash))) ok = false;
    }
    return ok;
}

} // namespace dynamicalgo
