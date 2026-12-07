// Copyright (c) 2021-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/chainstate.h>

#include <arith_uint256.h>
#include <chain.h>
#include <coins.h>
#include <consensus/params.h>
#include <logging.h>
#include <node/blockstorage.h>
#include <node/caches.h>
#include <sync.h>
#include <threadsafety.h>
#include <tinyformat.h>
#include <txdb.h>
#include <uint256.h>
#include <util/fs.h>
#include <util/signalinterrupt.h>
#include <util/time.h>
#include <util/translation.h>
#include <validation.h>

#include <algorithm>
#include <atomic>
#include <cassert>
#include <limits>
#include <memory>
#include <vector>

namespace node {
// Complete initialization of chainstates after the initial call has been made
// to ChainstateManager::InitializeChainstate().
static ChainstateLoadResult CompleteChainstateInitialization(
    ChainstateManager& chainman,
    const CacheSizes& cache_sizes,
    const ChainstateLoadOptions& options) EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
{
    auto& pblocktree{chainman.m_blockman.m_block_tree_db};
    // new BlockTreeDB tries to delete the existing file, which
    // fails if it's still open from the previous loop. Close it first:
    pblocktree.reset();
    pblocktree = std::make_unique<BlockTreeDB>(DBParams{
        .path = chainman.m_options.datadir / "blocks" / "index",
        .cache_bytes = static_cast<size_t>(cache_sizes.block_tree_db),
        .memory_only = options.block_tree_db_in_memory,
        .wipe_data = options.reindex,
        .options = chainman.m_options.block_tree_db});

    // Bitmark: open the OP_PUSHCODE code-entry consensus store next to the block
    // index. Shares the reindex/in-memory options; wiped on reindex so it is
    // rebuilt in lockstep with the block index.
    auto& pcodedb{chainman.m_blockman.m_code_db};
    pcodedb.reset();
    pcodedb = std::make_unique<CCodeDB>(DBParams{
        .path = chainman.m_options.datadir / "blocks" / "code",
        .cache_bytes = static_cast<size_t>(cache_sizes.block_tree_db),
        .memory_only = options.block_tree_db_in_memory,
        .wipe_data = options.reindex});

    // Bitmark: open the dynamic-algo per-slot activation consensus store next to the
    // block index. Shares the reindex/in-memory options; wiped on reindex so it is
    // rebuilt in lockstep with the block index. See src/dynamicalgo/activationdb.h.
    auto& pactivationdb{chainman.m_blockman.m_activation_db};
    pactivationdb.reset();
    pactivationdb = std::make_unique<dynamicalgo::CActivationDB>(DBParams{
        .path = chainman.m_options.datadir / "blocks" / "algoactivation",
        .cache_bytes = static_cast<size_t>(cache_sizes.block_tree_db),
        .memory_only = options.block_tree_db_in_memory,
        .wipe_data = options.reindex});

    // Bitmark: open the dynamic-algo per-block solution-verdict store. Same options as
    // the activation store: wiped on reindex, since a verdict is meaningless without the
    // block index that gives it a chain, and it is recomputed in lockstep as blocks
    // reconnect. A stateful algo reads it through chain.slot_block_solution_valid; see
    // src/dynamicalgo/verdictdb.h.
    auto& pverdictdb{chainman.m_blockman.m_verdict_db};
    pverdictdb.reset();
    pverdictdb = std::make_unique<dynamicalgo::CVerdictDB>(DBParams{
        .path = chainman.m_options.datadir / "blocks" / "algoverdict",
        .cache_bytes = static_cast<size_t>(cache_sizes.block_tree_db),
        .memory_only = options.block_tree_db_in_memory,
        .wipe_data = options.reindex});

    // Bitmark: open the dynamic-algo solution-commitment store. Wiped on reindex like
    // the verdict store -- a commitment is a position in the chain's ordering, so it is
    // meaningless without the block index that orders it, and it is recomputed in
    // lockstep as blocks reconnect. See src/dynamicalgo/commitdb.h.
    auto& pcommitdb{chainman.m_blockman.m_commit_db};
    pcommitdb.reset();
    pcommitdb = std::make_unique<dynamicalgo::CCommitDB>(DBParams{
        .path = chainman.m_options.datadir / "blocks" / "algocommit",
        .cache_bytes = static_cast<size_t>(cache_sizes.block_tree_db),
        .memory_only = options.block_tree_db_in_memory,
        .wipe_data = options.reindex});

    // Bitmark: open the dynamic-algo per-slot state store. Under blocks/ and wiped on
    // reindex, like the verdict store: the state is a pure function of the accepted
    // records in the chain, so a rebuilt index must rebuild it in lockstep rather than
    // inherit bytes folded from a history it no longer has. Recover() first, because an
    // interrupted commit leaves a slot's state file missing the tail of a block whose
    // writes were already claimed; see src/dynamicalgo/statedb.h.
    auto& pstatedb{chainman.m_blockman.m_algo_state_db};
    pstatedb.reset();
    pstatedb = std::make_unique<dynamicalgo::CAlgoStateDB>(
        chainman.m_options.datadir / "blocks" / "algostate",
        DBParams{.path = chainman.m_options.datadir / "blocks" / "algostate" / "meta",
                 .cache_bytes = static_cast<size_t>(cache_sizes.block_tree_db),
                 .memory_only = options.block_tree_db_in_memory,
                 .wipe_data = options.reindex});
    {
        std::string state_err;
        if (!pstatedb->Recover(state_err)) {
            return {ChainstateLoadStatus::FAILURE_FATAL,
                    strprintf(_("Dynamic-algo state store: %s"), state_err)};
        }
    }

    // Bitmark: open the materialized dynamic-algo module store. NOT under blocks/
    // and NOT wiped on reindex: a module is keyed by its branch content hash, so a
    // rebuilt index cannot invalidate one, and recompiling is expensive. Probe the
    // compiler once here so a missing or broken one is reported at startup instead
    // of surfacing as a fatal error the first time an algo activates.
    auto& pmodulestore{chainman.m_blockman.m_module_store};
    pmodulestore.reset();
    pmodulestore = std::make_unique<dynamicalgo::ModuleStore>(
        chainman.m_options.datadir / "algomodules",
        dynamicalgo::FindWamrc(options.wamrc_path));
    {
        const dynamicalgo::AotTarget& t{dynamicalgo::PinnedAotTarget()};
        std::string probe_err;
        if (!t.supported) {
            LogPrintf("Dynamic-algo AOT: %s\n", t.why_unsupported);
        } else if (!pmodulestore->ProbeCompiler(probe_err)) {
            LogPrintf("Dynamic-algo AOT: %s. This node cannot compile an on-chain "
                      "algo and will stop when one activates unless the compiled "
                      "module is supplied in %s. Set -wamrc=<path> to point at it.\n",
                      probe_err,
                      fs::PathToString(chainman.m_options.datadir / "algomodules"));
        } else {
            LogPrintf("Dynamic-algo AOT: using %s for target %s\n",
                      fs::PathToString(pmodulestore->CompilerPath()), t.tag);
        }
    }

    if (options.reindex) {
        pblocktree->WriteReindexing(true);
        //If we're reindexing in prune mode, wipe away unusable block files and all undo data files
        if (options.prune) {
            chainman.m_blockman.CleanupBlockRevFiles();
        }
    }

    if (chainman.m_interrupt) return {ChainstateLoadStatus::INTERRUPTED, {}};

    // LoadBlockIndex will load m_have_pruned if we've ever removed a
    // block file from disk.
    // Note that it also sets fReindex global based on the disk flag!
    // From here on, fReindex and options.reindex values may be different!
    if (!chainman.LoadBlockIndex()) {
	printf("!chainman.LoadBlockIndex()\n");
        if (chainman.m_interrupt) {
	    printf("chainman.m_interrupt\n");
	    return {ChainstateLoadStatus::INTERRUPTED, {}};
	}
	printf("Error loading block index (not an interrupt)\n");
        return {ChainstateLoadStatus::FAILURE, _("Error loading block database")};
    }

    if (!chainman.BlockIndex().empty() &&
            !chainman.m_blockman.LookupBlockIndex(chainman.GetConsensus().hashGenesisBlock)) {
        // If the loaded chain has a wrong genesis, bail out immediately
        // (we're likely using a testnet datadir, or the other way around).
	printf("incorrect or no genesis block found\n");
        return {ChainstateLoadStatus::FAILURE_INCOMPATIBLE_DB, _("Incorrect or no genesis block found. Wrong datadir for network?")};
    }

    // Check for changed -prune state.  What we are concerned about is a user who has pruned blocks
    // in the past, but is now trying to run unpruned.
    if (chainman.m_blockman.m_have_pruned && !options.prune) {
        return {ChainstateLoadStatus::FAILURE, _("You need to rebuild the database using -reindex to go back to unpruned mode.  This will redownload the entire blockchain")};
    }

    // At this point blocktree args are consistent with what's on disk.
    // If we're not mid-reindex (based on disk + args), add a genesis block on disk
    // (otherwise we use the one already on disk).
    // This is called again in ImportBlocks after the reindex completes.
    if (!fReindex && !chainman.ActiveChainstate().LoadGenesisBlock()) {
        return {ChainstateLoadStatus::FAILURE, _("Error initializing block database")};
    }

    auto is_coinsview_empty = [&](Chainstate* chainstate) EXCLUSIVE_LOCKS_REQUIRED(::cs_main) {
        return options.reindex || options.reindex_chainstate || chainstate->CoinsTip().GetBestBlock().IsNull();
    };

    assert(chainman.m_total_coinstip_cache > 0);
    assert(chainman.m_total_coinsdb_cache > 0);

    // Conservative value which is arbitrarily chosen, as it will ultimately be changed
    // by a call to `chainman.MaybeRebalanceCaches()`. We just need to make sure
    // that the sum of the two caches (40%) does not exceed the allowable amount
    // during this temporary initialization state.
    double init_cache_fraction = 0.2;

    // At this point we're either in reindex or we've loaded a useful
    // block tree into BlockIndex()!

    for (Chainstate* chainstate : chainman.GetAll()) {
        LogPrintf("Initializing chainstate %s\n", chainstate->ToString());

        chainstate->InitCoinsDB(
            /*cache_size_bytes=*/chainman.m_total_coinsdb_cache * init_cache_fraction,
            /*in_memory=*/options.coins_db_in_memory,
            /*should_wipe=*/options.reindex || options.reindex_chainstate);

        if (options.coins_error_cb) {
            chainstate->CoinsErrorCatcher().AddReadErrCallback(options.coins_error_cb);
        }

        // Refuse to load unsupported database format.
        // This is a no-op if we cleared the coinsviewdb with -reindex or -reindex-chainstate
        if (chainstate->CoinsDB().NeedsUpgrade()) {
            return {ChainstateLoadStatus::FAILURE_INCOMPATIBLE_DB, _("Unsupported chainstate database format found. "
                                                                     "Please restart with -reindex-chainstate. This will "
                                                                     "rebuild the chainstate database.")};
        }

        // ReplayBlocks is a no-op if we cleared the coinsviewdb with -reindex or -reindex-chainstate
        if (!chainstate->ReplayBlocks()) {
            return {ChainstateLoadStatus::FAILURE, _("Unable to replay blocks. You will need to rebuild the database using -reindex-chainstate.")};
        }

        // The on-disk coinsdb is now in a good state, create the cache
        chainstate->InitCoinsCache(chainman.m_total_coinstip_cache * init_cache_fraction);
        assert(chainstate->CanFlushToDisk());

        if (!is_coinsview_empty(chainstate)) {
            // LoadChainTip initializes the chain based on CoinsTip()'s best block
            if (!chainstate->LoadChainTip()) {
                return {ChainstateLoadStatus::FAILURE, _("Error initializing block database")};
            }
            assert(chainstate->m_chain.Tip() != nullptr);
        }
    }

    // Bitmark: reconcile the OP_PUSHCODE code DB with the active chain tip before
    // connecting any further blocks. The code index is consensus-critical (the
    // dynamic-algo execution phase assembles from it), and after a crash it may
    // be ahead of the connected tip; ReconcileCodeDB rolls it back, or asks for a
    // -reindex if the divergence cannot be reconciled.
    if (!chainman.ActiveChainstate().ReconcileCodeDB()) {
        return {ChainstateLoadStatus::FAILURE, _("The OP_PUSHCODE code database is inconsistent with the block chain. Please restart with -reindex.")};
    }

    // Bitmark: likewise reconcile the dynamic-algo activation DB with the active tip.
    if (!chainman.ActiveChainstate().ReconcileActivationDB()) {
        return {ChainstateLoadStatus::FAILURE, _("The dynamic-algo activation database is inconsistent with the block chain. Please restart with -reindex.")};
    }

    if (!options.reindex) {
        auto chainstates{chainman.GetAll()};
        if (std::any_of(chainstates.begin(), chainstates.end(),
                        [](const Chainstate* cs) EXCLUSIVE_LOCKS_REQUIRED(cs_main) { return cs->NeedsRedownload(); })) {
            return {ChainstateLoadStatus::FAILURE, strprintf(_("Witness data for blocks after height %d requires validation. Please restart with -reindex."),
                                                             chainman.GetConsensus().SegwitHeight)};
        };
    }

    // Now that chainstates are loaded and we're able to flush to
    // disk, rebalance the coins caches to desired levels based
    // on the condition of each chainstate.
    chainman.MaybeRebalanceCaches();

    return {ChainstateLoadStatus::SUCCESS, {}};
}

ChainstateLoadResult LoadChainstate(ChainstateManager& chainman, const CacheSizes& cache_sizes,
                                    const ChainstateLoadOptions& options)
{
    if (!chainman.AssumedValidBlock().IsNull()) {
        printf("Assuming ancestors of block %s have valid signatures.\n", chainman.AssumedValidBlock().GetHex().c_str());
    } else {
        printf("Validating signatures for all blocks.\n");
    }
    printf("Setting nMinimumChainWork=%s\n", chainman.MinimumChainWork().GetHex().c_str());
    if (chainman.MinimumChainWork() < UintToArith256(chainman.GetConsensus().nMinimumChainWork)) {
        printf("Warning: nMinimumChainWork set below default value of %s\n", chainman.GetConsensus().nMinimumChainWork.GetHex().c_str());
    }
    if (chainman.m_blockman.GetPruneTarget() == BlockManager::PRUNE_TARGET_MANUAL) {
        printf("Block pruning enabled.  Use RPC call pruneblockchain(height) to manually prune block and undo files.\n");
    } else if (chainman.m_blockman.GetPruneTarget()) {
        printf("Prune configured to target %lu MiB on disk for block and undo files.\n", chainman.m_blockman.GetPruneTarget() / 1024 / 1024);
    }

    LOCK(cs_main);

    chainman.m_total_coinstip_cache = cache_sizes.coins;
    chainman.m_total_coinsdb_cache = cache_sizes.coins_db;

    // Load the fully validated chainstate.
    chainman.InitializeChainstate(options.mempool);

    // Load a chain created from a UTXO snapshot, if any exist.
    bool has_snapshot = chainman.DetectSnapshotChainstate();

    if (has_snapshot && (options.reindex || options.reindex_chainstate)) {
        printf("[snapshot] deleting snapshot chainstate due to reindexing\n");
        if (!chainman.DeleteSnapshotChainstate()) {
	    printf("failure 1\n");
            return {ChainstateLoadStatus::FAILURE_FATAL, Untranslated("Couldn't remove snapshot chainstate.")};
        }
    }

    printf("do completechainstateinitialization\n");

    auto [init_status, init_error] = CompleteChainstateInitialization(chainman, cache_sizes, options);
    if (init_status != ChainstateLoadStatus::SUCCESS) {
	printf("init status not success\n");
        return {init_status, init_error};
    }

    // If a snapshot chainstate was fully validated by a background chainstate during
    // the last run, detect it here and clean up the now-unneeded background
    // chainstate.
    //
    // Why is this cleanup done here (on subsequent restart) and not just when the
    // snapshot is actually validated? Because this entails unusual
    // filesystem operations to move leveldb data directories around, and that seems
    // too risky to do in the middle of normal runtime.
    auto snapshot_completion = chainman.MaybeCompleteSnapshotValidation();

    if (snapshot_completion == SnapshotCompletionResult::SKIPPED) {
        // do nothing; expected case
    } else if (snapshot_completion == SnapshotCompletionResult::SUCCESS) {
        LogPrintf("[snapshot] cleaning up unneeded background chainstate, then reinitializing\n");
        if (!chainman.ValidatedSnapshotCleanup()) {
	    printf("!validatedsnapshotcleanup\n");
            return {ChainstateLoadStatus::FAILURE_FATAL, Untranslated("Background chainstate cleanup failed unexpectedly.")};
        }

        // Because ValidatedSnapshotCleanup() has torn down chainstates with
        // ChainstateManager::ResetChainstates(), reinitialize them here without
        // duplicating the blockindex work above.
        assert(chainman.GetAll().empty());
        assert(!chainman.IsSnapshotActive());
        assert(!chainman.IsSnapshotValidated());

        chainman.InitializeChainstate(options.mempool);

        // A reload of the block index is required to recompute setBlockIndexCandidates
        // for the fully validated chainstate.
        chainman.ActiveChainstate().ClearBlockIndexCandidates();

        auto [init_status, init_error] = CompleteChainstateInitialization(chainman, cache_sizes, options);
        if (init_status != ChainstateLoadStatus::SUCCESS) {
            return {init_status, init_error};
        }
    } else {
	printf("failure 2\n");
        return {ChainstateLoadStatus::FAILURE, _(
           "UTXO snapshot failed to validate. "
           "Restart to resume normal initial block download, or try loading a different snapshot.")};
    }

    return {ChainstateLoadStatus::SUCCESS, {}};
}

ChainstateLoadResult VerifyLoadedChainstate(ChainstateManager& chainman, const ChainstateLoadOptions& options)
{
    auto is_coinsview_empty = [&](Chainstate* chainstate) EXCLUSIVE_LOCKS_REQUIRED(::cs_main) {
        return options.reindex || options.reindex_chainstate || chainstate->CoinsTip().GetBestBlock().IsNull();
    };

    LOCK(cs_main);

    for (Chainstate* chainstate : chainman.GetAll()) {
        if (!is_coinsview_empty(chainstate)) {
            const CBlockIndex* tip = chainstate->m_chain.Tip();
            if (tip && tip->nTime > GetTime() + MAX_FUTURE_BLOCK_TIME) {
                return {ChainstateLoadStatus::FAILURE, _("The block database contains a block which appears to be from the future. "
                                                         "This may be due to your computer's date and time being set incorrectly. "
                                                         "Only rebuild the block database if you are sure that your computer's date and time are correct")};
            }

            VerifyDBResult result = CVerifyDB(chainman.GetNotifications()).VerifyDB(
                *chainstate, chainman.GetConsensus(), chainstate->CoinsDB(),
                options.check_level,
                options.check_blocks);
            switch (result) {
            case VerifyDBResult::SUCCESS:
            case VerifyDBResult::SKIPPED_MISSING_BLOCKS:
                break;
            case VerifyDBResult::INTERRUPTED:
                return {ChainstateLoadStatus::INTERRUPTED, _("Block verification was interrupted")};
            case VerifyDBResult::CORRUPTED_BLOCK_DB:
                return {ChainstateLoadStatus::FAILURE, _("Corrupted block database detected")};
            case VerifyDBResult::SKIPPED_L3_CHECKS:
                if (options.require_full_verification) {
                    return {ChainstateLoadStatus::FAILURE_INSUFFICIENT_DBCACHE, _("Insufficient dbcache for block verification")};
                }
                break;
            } // no default case, so the compiler can warn about missing cases
        }
    }

    return {ChainstateLoadStatus::SUCCESS, {}};
}
} // namespace node
