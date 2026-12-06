// Copyright (c) 2017-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <test/data/bip341_wallet_vectors.json.h>

#include <key.h>
#include <key_io.h>
#include <script/script.h>
#include <script/signingprovider.h>
#include <primitives/algo.h>
#include <script/solver.h>
#include <test/util/setup_common.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <univalue.h>


BOOST_FIXTURE_TEST_SUITE(script_standard_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(dest_default_is_no_dest)
{
    CTxDestination dest;
    BOOST_CHECK(!IsValidDestination(dest));
}

BOOST_AUTO_TEST_CASE(script_standard_Solver_success)
{
    CKey keys[3];
    CPubKey pubkeys[3];
    for (int i = 0; i < 3; i++) {
        keys[i].MakeNewKey(true);
        pubkeys[i] = keys[i].GetPubKey();
    }

    CScript s;
    std::vector<std::vector<unsigned char> > solutions;

    // TxoutType::PUBKEY
    s.clear();
    s << ToByteVector(pubkeys[0]) << OP_CHECKSIG;
    BOOST_CHECK_EQUAL(Solver(s, solutions), TxoutType::PUBKEY);
    BOOST_CHECK_EQUAL(solutions.size(), 1U);
    BOOST_CHECK(solutions[0] == ToByteVector(pubkeys[0]));

    // TxoutType::PUBKEYHASH
    s.clear();
    s << OP_DUP << OP_HASH160 << ToByteVector(pubkeys[0].GetID()) << OP_EQUALVERIFY << OP_CHECKSIG;
    BOOST_CHECK_EQUAL(Solver(s, solutions), TxoutType::PUBKEYHASH);
    BOOST_CHECK_EQUAL(solutions.size(), 1U);
    BOOST_CHECK(solutions[0] == ToByteVector(pubkeys[0].GetID()));

    // TxoutType::SCRIPTHASH
    CScript redeemScript(s); // initialize with leftover P2PKH script
    s.clear();
    s << OP_HASH160 << ToByteVector(CScriptID(redeemScript)) << OP_EQUAL;
    BOOST_CHECK_EQUAL(Solver(s, solutions), TxoutType::SCRIPTHASH);
    BOOST_CHECK_EQUAL(solutions.size(), 1U);
    BOOST_CHECK(solutions[0] == ToByteVector(CScriptID(redeemScript)));

    // TxoutType::MULTISIG
    s.clear();
    s << OP_1 <<
        ToByteVector(pubkeys[0]) <<
        ToByteVector(pubkeys[1]) <<
        OP_2 << OP_CHECKMULTISIG;
    BOOST_CHECK_EQUAL(Solver(s, solutions), TxoutType::MULTISIG);
    BOOST_CHECK_EQUAL(solutions.size(), 4U);
    BOOST_CHECK(solutions[0] == std::vector<unsigned char>({1}));
    BOOST_CHECK(solutions[1] == ToByteVector(pubkeys[0]));
    BOOST_CHECK(solutions[2] == ToByteVector(pubkeys[1]));
    BOOST_CHECK(solutions[3] == std::vector<unsigned char>({2}));

    s.clear();
    s << OP_2 <<
        ToByteVector(pubkeys[0]) <<
        ToByteVector(pubkeys[1]) <<
        ToByteVector(pubkeys[2]) <<
        OP_3 << OP_CHECKMULTISIG;
    BOOST_CHECK_EQUAL(Solver(s, solutions), TxoutType::MULTISIG);
    BOOST_CHECK_EQUAL(solutions.size(), 5U);
    BOOST_CHECK(solutions[0] == std::vector<unsigned char>({2}));
    BOOST_CHECK(solutions[1] == ToByteVector(pubkeys[0]));
    BOOST_CHECK(solutions[2] == ToByteVector(pubkeys[1]));
    BOOST_CHECK(solutions[3] == ToByteVector(pubkeys[2]));
    BOOST_CHECK(solutions[4] == std::vector<unsigned char>({3}));

    // TxoutType::NULL_DATA
    s.clear();
    s << OP_RETURN <<
        std::vector<unsigned char>({0}) <<
        std::vector<unsigned char>({75}) <<
        std::vector<unsigned char>({255});
    BOOST_CHECK_EQUAL(Solver(s, solutions), TxoutType::NULL_DATA);
    BOOST_CHECK_EQUAL(solutions.size(), 0U);

    // TxoutType::WITNESS_V0_KEYHASH
    s.clear();
    s << OP_0 << ToByteVector(pubkeys[0].GetID());
    BOOST_CHECK_EQUAL(Solver(s, solutions), TxoutType::WITNESS_V0_KEYHASH);
    BOOST_CHECK_EQUAL(solutions.size(), 1U);
    BOOST_CHECK(solutions[0] == ToByteVector(pubkeys[0].GetID()));

    // TxoutType::WITNESS_V0_SCRIPTHASH
    uint256 scriptHash;
    CSHA256().Write(redeemScript.data(), redeemScript.size())
        .Finalize(scriptHash.begin());

    s.clear();
    s << OP_0 << ToByteVector(scriptHash);
    BOOST_CHECK_EQUAL(Solver(s, solutions), TxoutType::WITNESS_V0_SCRIPTHASH);
    BOOST_CHECK_EQUAL(solutions.size(), 1U);
    BOOST_CHECK(solutions[0] == ToByteVector(scriptHash));

    // TxoutType::WITNESS_V1_TAPROOT
    s.clear();
    s << OP_1 << ToByteVector(uint256::ZERO);
    BOOST_CHECK_EQUAL(Solver(s, solutions), TxoutType::WITNESS_V1_TAPROOT);
    BOOST_CHECK_EQUAL(solutions.size(), 1U);
    BOOST_CHECK(solutions[0] == ToByteVector(uint256::ZERO));

    // TxoutType::WITNESS_UNKNOWN
    s.clear();
    s << OP_16 << ToByteVector(uint256::ONE);
    BOOST_CHECK_EQUAL(Solver(s, solutions), TxoutType::WITNESS_UNKNOWN);
    BOOST_CHECK_EQUAL(solutions.size(), 2U);
    BOOST_CHECK(solutions[0] == std::vector<unsigned char>{16});
    BOOST_CHECK(solutions[1] == ToByteVector(uint256::ONE));

    // TxoutType::PUSHCODE (Bitmark): OP_RETURN OP_PUSHCODE <params...>
    // data-push param + a 32-byte content-hash reference + a small-int param
    s.clear();
    std::vector<unsigned char> code_ref(32, 0xab);
    s << OP_RETURN << OP_PUSHCODE << std::vector<unsigned char>{0x01, 0x02, 0x03} << code_ref << OP_2;
    BOOST_CHECK_EQUAL(Solver(s, solutions), TxoutType::PUSHCODE);
    BOOST_CHECK_EQUAL(solutions.size(), 3U);
    BOOST_CHECK(solutions[0] == (std::vector<unsigned char>{0x01, 0x02, 0x03}));
    BOOST_CHECK(solutions[1] == code_ref);
    BOOST_CHECK(solutions[2] == std::vector<unsigned char>{2}); // OP_2 decoded to byte 2

    // PUSHCODE with the maximum 5 params is accepted
    // (maximal form: pushtype, codehash, nPart, nPart2, code)
    s.clear();
    s << OP_RETURN << OP_PUSHCODE << OP_1 << OP_2 << OP_3 << OP_4 << OP_5;
    BOOST_CHECK_EQUAL(Solver(s, solutions), TxoutType::PUSHCODE);
    BOOST_CHECK_EQUAL(solutions.size(), 5U);

    // 6 params is too many -> not a PUSHCODE match
    s.clear();
    s << OP_RETURN << OP_PUSHCODE << OP_1 << OP_2 << OP_3 << OP_4 << OP_5 << OP_6;
    BOOST_CHECK_EQUAL(Solver(s, solutions), TxoutType::NONSTANDARD);

    // the OP_RETURN OP_PUSHCODE magic with no params is not a match
    s.clear();
    s << OP_RETURN << OP_PUSHCODE;
    BOOST_CHECK_EQUAL(Solver(s, solutions), TxoutType::NONSTANDARD);

    // OP_PUSHCODE without the leading OP_RETURN is not a match
    s.clear();
    s << OP_PUSHCODE << OP_2;
    BOOST_CHECK_EQUAL(Solver(s, solutions), TxoutType::NONSTANDARD);

    // a non-push opcode among the params is not a match
    s.clear();
    s << OP_RETURN << OP_PUSHCODE << OP_2 << OP_DUP;
    BOOST_CHECK_EQUAL(Solver(s, solutions), TxoutType::NONSTANDARD);

    // TxoutType::SOLUTIONCOMMIT (Bitmark): OP_RETURN OP_SOLUTIONCOMMIT <hash:32> <payout>
    {
        const std::vector<unsigned char> chash(32, 0xab);
        CScript payout;
        payout << OP_DUP << OP_HASH160 << ToByteVector(pubkeys[0].GetID())
               << OP_EQUALVERIFY << OP_CHECKSIG;
        const std::vector<unsigned char> pbytes(payout.begin(), payout.end());

        s.clear();
        s << OP_RETURN << OP_SOLUTIONCOMMIT << chash << pbytes;
        BOOST_CHECK_EQUAL(Solver(s, solutions), TxoutType::SOLUTIONCOMMIT);
        BOOST_CHECK_EQUAL(solutions.size(), 2U);
        BOOST_CHECK(solutions[0] == chash);
        BOOST_CHECK(solutions[1] == pbytes);

        // the hash must be EXACTLY 32 bytes: a short or long one is not a match, so a
        // commitment can never be ambiguous about what it commits to
        s.clear();
        s << OP_RETURN << OP_SOLUTIONCOMMIT << std::vector<unsigned char>(31, 0xab) << pbytes;
        BOOST_CHECK_EQUAL(Solver(s, solutions), TxoutType::NONSTANDARD);
        s.clear();
        s << OP_RETURN << OP_SOLUTIONCOMMIT << std::vector<unsigned char>(33, 0xab) << pbytes;
        BOOST_CHECK_EQUAL(Solver(s, solutions), TxoutType::NONSTANDARD);

        // an empty payout is not a match -- a commitment that names no payment target
        // could never be claimed
        s.clear();
        s << OP_RETURN << OP_SOLUTIONCOMMIT << chash << OP_0;
        BOOST_CHECK_EQUAL(Solver(s, solutions), TxoutType::NONSTANDARD);

        // missing payout entirely
        s.clear();
        s << OP_RETURN << OP_SOLUTIONCOMMIT << chash;
        BOOST_CHECK_EQUAL(Solver(s, solutions), TxoutType::NONSTANDARD);

        // trailing data is not a match, so the form is exact and cannot smuggle extras
        s.clear();
        s << OP_RETURN << OP_SOLUTIONCOMMIT << chash << pbytes << OP_1;
        BOOST_CHECK_EQUAL(Solver(s, solutions), TxoutType::NONSTANDARD);

        // without the leading OP_RETURN it is not a match (and would be spendable)
        s.clear();
        s << OP_SOLUTIONCOMMIT << chash << pbytes;
        BOOST_CHECK_EQUAL(Solver(s, solutions), TxoutType::NONSTANDARD);

        // a non-push opcode where the hash belongs is not a match
        s.clear();
        s << OP_RETURN << OP_SOLUTIONCOMMIT << OP_DUP << pbytes;
        BOOST_CHECK_EQUAL(Solver(s, solutions), TxoutType::NONSTANDARD);

        // OP_SOLUTIONCOMMIT aliases OP_NOP9, so the two spellings are byte-identical --
        // which is what makes this soft-fork safe: an old node sees a NOP inside an
        // already-unspendable OP_RETURN.
        CScript canonical;
        canonical << OP_RETURN << OP_SOLUTIONCOMMIT << chash << pbytes;
        CScript alias;
        alias << OP_RETURN << OP_NOP9 << chash << pbytes;
        BOOST_CHECK(alias == canonical);
        BOOST_CHECK_EQUAL(Solver(alias, solutions), TxoutType::SOLUTIONCOMMIT);
    }

    // TxoutType::SOLUTION (Bitmark): OP_RETURN OP_SOLUTION <seq> <chunk>
    s.clear();
    std::vector<unsigned char> chunk(64, 0xcd);
    s << OP_RETURN << OP_SOLUTION << OP_0 << chunk;   // seq 0 (OP_0), 64-byte chunk
    BOOST_CHECK_EQUAL(Solver(s, solutions), TxoutType::SOLUTION);
    BOOST_CHECK_EQUAL(solutions.size(), 2U);
    BOOST_CHECK(solutions[0].empty());               // seq 0 decodes to an empty valtype
    BOOST_CHECK(solutions[1] == chunk);

    // a multi-byte seq is accepted
    s.clear();
    s << OP_RETURN << OP_SOLUTION << std::vector<unsigned char>{0x2a, 0x01} << chunk; // seq 298
    BOOST_CHECK_EQUAL(Solver(s, solutions), TxoutType::SOLUTION);
    BOOST_CHECK(solutions[0] == (std::vector<unsigned char>{0x2a, 0x01}));

    // missing chunk is not a match
    s.clear();
    s << OP_RETURN << OP_SOLUTION << OP_5;
    BOOST_CHECK_EQUAL(Solver(s, solutions), TxoutType::NONSTANDARD);

    // OP_SOLUTION without the leading OP_RETURN is not a match
    s.clear();
    s << OP_SOLUTION << OP_0 << chunk;
    BOOST_CHECK_EQUAL(Solver(s, solutions), TxoutType::NONSTANDARD);

    // a chunk larger than MAX_SCRIPT_ELEMENT_SIZE is not a match
    s.clear();
    s << OP_RETURN << OP_SOLUTION << OP_0 << std::vector<unsigned char>(MAX_SCRIPT_ELEMENT_SIZE + 1, 0x00);
    BOOST_CHECK_EQUAL(Solver(s, solutions), TxoutType::NONSTANDARD);

    // trailing data after the chunk is not a match
    s.clear();
    s << OP_RETURN << OP_SOLUTION << OP_0 << chunk << OP_1;
    BOOST_CHECK_EQUAL(Solver(s, solutions), TxoutType::NONSTANDARD);

    // TxoutType::RESERVEFEE (Bitmark): <algo> <s0:2> <refund_pkh:20> OP_RESERVEFEE
    s.clear();
    std::vector<unsigned char> s0{0x00, 0x80};          // Q16 baseline ~0.5
    std::vector<unsigned char> refund_pkh(20, 0xee);
    s << OP_3 << s0 << refund_pkh << OP_RESERVEFEE;      // algo 3 (OP_3)
    BOOST_CHECK_EQUAL(Solver(s, solutions), TxoutType::RESERVEFEE);
    BOOST_CHECK_EQUAL(solutions.size(), 3U);
    BOOST_CHECK(solutions[0] == std::vector<unsigned char>{3}); // OP_3 decoded to byte 3
    BOOST_CHECK(solutions[1] == s0);
    BOOST_CHECK(solutions[2] == refund_pkh);

    // a 1-byte algo push is also accepted
    s.clear();
    s << std::vector<unsigned char>{0x08} << s0 << refund_pkh << OP_RESERVEFEE;
    BOOST_CHECK_EQUAL(Solver(s, solutions), TxoutType::RESERVEFEE);
    BOOST_CHECK(solutions[0] == std::vector<unsigned char>{8});

    // wrong s0 size (not 2 bytes) is not a match
    s.clear();
    s << OP_3 << std::vector<unsigned char>{0x80} << refund_pkh << OP_RESERVEFEE;
    BOOST_CHECK_EQUAL(Solver(s, solutions), TxoutType::NONSTANDARD);

    // wrong pkh size (not 20 bytes) is not a match
    s.clear();
    s << OP_3 << s0 << std::vector<unsigned char>(21, 0xee) << OP_RESERVEFEE;
    BOOST_CHECK_EQUAL(Solver(s, solutions), TxoutType::NONSTANDARD);

    // missing OP_RESERVEFEE terminator is not a match
    s.clear();
    s << OP_3 << s0 << refund_pkh;
    BOOST_CHECK_EQUAL(Solver(s, solutions), TxoutType::NONSTANDARD);

    // trailing data after OP_RESERVEFEE is not a match
    s.clear();
    s << OP_3 << s0 << refund_pkh << OP_RESERVEFEE << OP_1;
    BOOST_CHECK_EQUAL(Solver(s, solutions), TxoutType::NONSTANDARD);

    // TxoutType::SOLUTIONPOT -- the real pot: <algo+1> OP_SOLUTIONPOT, SPENDABLE, and a
    // non-empty vSolutions is what distinguishes it from the signal. The slot is stored
    // off by one so this script's last stack item is never a zero-valued push, which
    // would make the output unspendable; SolutionPotAlgo owns that conversion.
    int algo{-1};
    s.clear();
    s << OP_4 << OP_SOLUTIONPOT;                        // algo 3 encodes as 4
    BOOST_CHECK_EQUAL(Solver(s, solutions), TxoutType::SOLUTIONPOT);
    BOOST_CHECK_EQUAL(solutions.size(), 1U);
    BOOST_CHECK(solutions[0] == std::vector<unsigned char>{4});
    BOOST_CHECK(!s.IsUnspendable());
    BOOST_CHECK(SolutionPotAlgo(solutions, algo));
    BOOST_CHECK_EQUAL(algo, 3);

    // Slot 0 -- the case the off-by-one exists for. It encodes as OP_1, so the spend's
    // final stack top is true; a 0-based encoding would have been OP_0, i.e. an empty
    // push, which CastToBool reads as false and no spend could ever satisfy.
    s.clear();
    s << OP_1 << OP_SOLUTIONPOT;
    BOOST_CHECK_EQUAL(Solver(s, solutions), TxoutType::SOLUTIONPOT);
    BOOST_CHECK(SolutionPotAlgo(solutions, algo));
    BOOST_CHECK_EQUAL(algo, 0);
    // Which is exactly what the canonical builder emits -- OP_1..OP_8 rather than a data
    // push, so a pot output is 2 bytes and not 3.
    BOOST_CHECK(SolutionPotScript(0) == s);
    BOOST_CHECK_EQUAL(SolutionPotScript(0).size(), 2U);
    for (int a = 0; a < NUM_ALGOS; a++) {
        BOOST_CHECK_EQUAL(Solver(SolutionPotScript(a), solutions), TxoutType::SOLUTIONPOT);
        BOOST_CHECK(SolutionPotAlgo(solutions, algo));
        BOOST_CHECK_EQUAL(algo, a);
        BOOST_CHECK(!SolutionPotScript(a).IsUnspendable());
    }

    // a 1-byte push is accepted too (same normalized value)
    s.clear();
    s << std::vector<unsigned char>{0x08} << OP_SOLUTIONPOT;
    BOOST_CHECK_EQUAL(Solver(s, solutions), TxoutType::SOLUTIONPOT);
    BOOST_CHECK(solutions[0] == std::vector<unsigned char>{8});
    BOOST_CHECK(SolutionPotAlgo(solutions, algo));
    BOOST_CHECK_EQUAL(algo, 7);

    // The matcher is a shape test, so out-of-range encodings still MATCH -- it is
    // SolutionPotAlgo that refuses them, and every consensus caller goes through it.
    s.clear();
    s << OP_0 << OP_SOLUTIONPOT;                        // <0>: no slot
    BOOST_CHECK_EQUAL(Solver(s, solutions), TxoutType::SOLUTIONPOT);
    BOOST_CHECK(!SolutionPotAlgo(solutions, algo));
    s.clear();
    s << OP_9 << OP_SOLUTIONPOT;                        // 9 > NUM_ALGOS
    BOOST_CHECK_EQUAL(Solver(s, solutions), TxoutType::SOLUTIONPOT);
    BOOST_CHECK(!SolutionPotAlgo(solutions, algo));
    // ...and the readiness signal has no slot at all.
    s.clear();
    s << OP_RETURN << OP_SOLUTIONPOT;
    BOOST_CHECK_EQUAL(Solver(s, solutions), TxoutType::SOLUTIONPOT);
    BOOST_CHECK(!SolutionPotAlgo(solutions, algo));

    // TxoutType::SOLUTIONPOT -- the voluntary readiness signal: OP_RETURN OP_SOLUTIONPOT.
    // Same type, but UNSPENDABLE with an EMPTY vSolutions, so it never enters the UTXO
    // set and can never be mistaken for a real pot (doc sec 4.5).
    s.clear();
    s << OP_RETURN << OP_SOLUTIONPOT;
    BOOST_CHECK_EQUAL(Solver(s, solutions), TxoutType::SOLUTIONPOT);
    BOOST_CHECK(solutions.empty());
    BOOST_CHECK(s.IsUnspendable());

    // a multi-byte algo push is too wide for the <=1-byte slot index
    s.clear();
    s << std::vector<unsigned char>{0x01, 0x02} << OP_SOLUTIONPOT;
    BOOST_CHECK_EQUAL(Solver(s, solutions), TxoutType::NONSTANDARD);

    // missing the OP_SOLUTIONPOT terminator is not a match, in either form
    s.clear();
    s << OP_4;
    BOOST_CHECK_EQUAL(Solver(s, solutions), TxoutType::NONSTANDARD);
    s.clear();
    s << OP_RETURN << OP_SOLUTION;                      // the chunk opcode, not the pot one
    BOOST_CHECK_EQUAL(Solver(s, solutions), TxoutType::NONSTANDARD);

    // trailing data after OP_SOLUTIONPOT is not a match, in either form
    s.clear();
    s << OP_4 << OP_SOLUTIONPOT << OP_1;
    BOOST_CHECK_EQUAL(Solver(s, solutions), TxoutType::NONSTANDARD);
    s.clear();
    s << OP_RETURN << OP_SOLUTIONPOT << OP_1;
    BOOST_CHECK_EQUAL(Solver(s, solutions), TxoutType::NONSTANDARD);

    // TxoutType::NONSTANDARD
    s.clear();
    s << OP_9 << OP_ADD << OP_11 << OP_EQUAL;
    BOOST_CHECK_EQUAL(Solver(s, solutions), TxoutType::NONSTANDARD);
}

BOOST_AUTO_TEST_CASE(script_standard_Solver_failure)
{
    CKey key = GenerateRandomKey();
    CPubKey pubkey = key.GetPubKey();

    CScript s;
    std::vector<std::vector<unsigned char> > solutions;

    // TxoutType::PUBKEY with incorrectly sized pubkey
    s.clear();
    s << std::vector<unsigned char>(30, 0x01) << OP_CHECKSIG;
    BOOST_CHECK_EQUAL(Solver(s, solutions), TxoutType::NONSTANDARD);

    // TxoutType::PUBKEYHASH with incorrectly sized key hash
    s.clear();
    s << OP_DUP << OP_HASH160 << ToByteVector(pubkey) << OP_EQUALVERIFY << OP_CHECKSIG;
    BOOST_CHECK_EQUAL(Solver(s, solutions), TxoutType::NONSTANDARD);

    // TxoutType::SCRIPTHASH with incorrectly sized script hash
    s.clear();
    s << OP_HASH160 << std::vector<unsigned char>(21, 0x01) << OP_EQUAL;
    BOOST_CHECK_EQUAL(Solver(s, solutions), TxoutType::NONSTANDARD);

    // TxoutType::MULTISIG 0/2
    s.clear();
    s << OP_0 << ToByteVector(pubkey) << OP_1 << OP_CHECKMULTISIG;
    BOOST_CHECK_EQUAL(Solver(s, solutions), TxoutType::NONSTANDARD);

    // TxoutType::MULTISIG 2/1
    s.clear();
    s << OP_2 << ToByteVector(pubkey) << OP_1 << OP_CHECKMULTISIG;
    BOOST_CHECK_EQUAL(Solver(s, solutions), TxoutType::NONSTANDARD);

    // TxoutType::MULTISIG n = 2 with 1 pubkey
    s.clear();
    s << OP_1 << ToByteVector(pubkey) << OP_2 << OP_CHECKMULTISIG;
    BOOST_CHECK_EQUAL(Solver(s, solutions), TxoutType::NONSTANDARD);

    // TxoutType::MULTISIG n = 1 with 0 pubkeys
    s.clear();
    s << OP_1 << OP_1 << OP_CHECKMULTISIG;
    BOOST_CHECK_EQUAL(Solver(s, solutions), TxoutType::NONSTANDARD);

    // TxoutType::NULL_DATA with other opcodes
    s.clear();
    s << OP_RETURN << std::vector<unsigned char>({75}) << OP_ADD;
    BOOST_CHECK_EQUAL(Solver(s, solutions), TxoutType::NONSTANDARD);

    // TxoutType::WITNESS_UNKNOWN with incorrect program size
    s.clear();
    s << OP_0 << std::vector<unsigned char>(19, 0x01);
    BOOST_CHECK_EQUAL(Solver(s, solutions), TxoutType::NONSTANDARD);
}

BOOST_AUTO_TEST_CASE(script_standard_ExtractDestination)
{
    CKey key = GenerateRandomKey();
    CPubKey pubkey = key.GetPubKey();

    CScript s;
    CTxDestination address;

    // TxoutType::PUBKEY
    s.clear();
    s << ToByteVector(pubkey) << OP_CHECKSIG;
    BOOST_CHECK(!ExtractDestination(s, address));
    BOOST_CHECK(std::get<PubKeyDestination>(address) == PubKeyDestination(pubkey));

    // TxoutType::PUBKEYHASH
    s.clear();
    s << OP_DUP << OP_HASH160 << ToByteVector(pubkey.GetID()) << OP_EQUALVERIFY << OP_CHECKSIG;
    BOOST_CHECK(ExtractDestination(s, address));
    BOOST_CHECK(std::get<PKHash>(address) == PKHash(pubkey));

    // TxoutType::SCRIPTHASH
    CScript redeemScript(s); // initialize with leftover P2PKH script
    s.clear();
    s << OP_HASH160 << ToByteVector(CScriptID(redeemScript)) << OP_EQUAL;
    BOOST_CHECK(ExtractDestination(s, address));
    BOOST_CHECK(std::get<ScriptHash>(address) == ScriptHash(redeemScript));

    // TxoutType::MULTISIG
    s.clear();
    s << OP_1 << ToByteVector(pubkey) << OP_1 << OP_CHECKMULTISIG;
    BOOST_CHECK(!ExtractDestination(s, address));

    // TxoutType::NULL_DATA
    s.clear();
    s << OP_RETURN << std::vector<unsigned char>({75});
    BOOST_CHECK(!ExtractDestination(s, address));

    // TxoutType::WITNESS_V0_KEYHASH
    s.clear();
    s << OP_0 << ToByteVector(pubkey.GetID());
    BOOST_CHECK(ExtractDestination(s, address));
    WitnessV0KeyHash keyhash;
    CHash160().Write(pubkey).Finalize(keyhash);
    BOOST_CHECK(std::get<WitnessV0KeyHash>(address) == keyhash);

    // TxoutType::WITNESS_V0_SCRIPTHASH
    s.clear();
    WitnessV0ScriptHash scripthash;
    CSHA256().Write(redeemScript.data(), redeemScript.size()).Finalize(scripthash.begin());
    s << OP_0 << ToByteVector(scripthash);
    BOOST_CHECK(ExtractDestination(s, address));
    BOOST_CHECK(std::get<WitnessV0ScriptHash>(address) == scripthash);

    // TxoutType::WITNESS_UNKNOWN with unknown version
    s.clear();
    s << OP_1 << ToByteVector(pubkey);
    BOOST_CHECK(ExtractDestination(s, address));
    WitnessUnknown unk{1, ToByteVector(pubkey)};
    BOOST_CHECK(std::get<WitnessUnknown>(address) == unk);
}

BOOST_AUTO_TEST_CASE(script_standard_GetScriptFor_)
{
    CKey keys[3];
    CPubKey pubkeys[3];
    for (int i = 0; i < 3; i++) {
        keys[i].MakeNewKey(true);
        pubkeys[i] = keys[i].GetPubKey();
    }

    CScript expected, result;

    // PKHash
    expected.clear();
    expected << OP_DUP << OP_HASH160 << ToByteVector(pubkeys[0].GetID()) << OP_EQUALVERIFY << OP_CHECKSIG;
    result = GetScriptForDestination(PKHash(pubkeys[0]));
    BOOST_CHECK(result == expected);

    // CScriptID
    CScript redeemScript(result);
    expected.clear();
    expected << OP_HASH160 << ToByteVector(CScriptID(redeemScript)) << OP_EQUAL;
    result = GetScriptForDestination(ScriptHash(redeemScript));
    BOOST_CHECK(result == expected);

    // CNoDestination
    expected.clear();
    result = GetScriptForDestination(CNoDestination());
    BOOST_CHECK(result == expected);

    // GetScriptForRawPubKey
    expected.clear();
    expected << ToByteVector(pubkeys[0]) << OP_CHECKSIG;
    result = GetScriptForRawPubKey(pubkeys[0]);
    BOOST_CHECK(result == expected);

    // GetScriptForMultisig
    expected.clear();
    expected << OP_2 <<
        ToByteVector(pubkeys[0]) <<
        ToByteVector(pubkeys[1]) <<
        ToByteVector(pubkeys[2]) <<
        OP_3 << OP_CHECKMULTISIG;
    result = GetScriptForMultisig(2, std::vector<CPubKey>(pubkeys, pubkeys + 3));
    BOOST_CHECK(result == expected);

    // WitnessV0KeyHash
    expected.clear();
    expected << OP_0 << ToByteVector(pubkeys[0].GetID());
    result = GetScriptForDestination(WitnessV0KeyHash(Hash160(ToByteVector(pubkeys[0]))));
    BOOST_CHECK(result == expected);
    result = GetScriptForDestination(WitnessV0KeyHash(pubkeys[0].GetID()));
    BOOST_CHECK(result == expected);

    // WitnessV0ScriptHash (multisig)
    CScript witnessScript;
    witnessScript << OP_1 << ToByteVector(pubkeys[0]) << OP_1 << OP_CHECKMULTISIG;

    uint256 scriptHash;
    CSHA256().Write(witnessScript.data(), witnessScript.size())
        .Finalize(scriptHash.begin());

    expected.clear();
    expected << OP_0 << ToByteVector(scriptHash);
    result = GetScriptForDestination(WitnessV0ScriptHash(witnessScript));
    BOOST_CHECK(result == expected);
}

BOOST_AUTO_TEST_CASE(script_standard_taproot_builder)
{
    BOOST_CHECK_EQUAL(TaprootBuilder::ValidDepths({}), true);
    BOOST_CHECK_EQUAL(TaprootBuilder::ValidDepths({0}), true);
    BOOST_CHECK_EQUAL(TaprootBuilder::ValidDepths({1}), false);
    BOOST_CHECK_EQUAL(TaprootBuilder::ValidDepths({2}), false);
    BOOST_CHECK_EQUAL(TaprootBuilder::ValidDepths({0,0}), false);
    BOOST_CHECK_EQUAL(TaprootBuilder::ValidDepths({0,1}), false);
    BOOST_CHECK_EQUAL(TaprootBuilder::ValidDepths({0,2}), false);
    BOOST_CHECK_EQUAL(TaprootBuilder::ValidDepths({1,0}), false);
    BOOST_CHECK_EQUAL(TaprootBuilder::ValidDepths({1,1}), true);
    BOOST_CHECK_EQUAL(TaprootBuilder::ValidDepths({1,2}), false);
    BOOST_CHECK_EQUAL(TaprootBuilder::ValidDepths({2,0}), false);
    BOOST_CHECK_EQUAL(TaprootBuilder::ValidDepths({2,1}), false);
    BOOST_CHECK_EQUAL(TaprootBuilder::ValidDepths({2,2}), false);
    BOOST_CHECK_EQUAL(TaprootBuilder::ValidDepths({0,0,0}), false);
    BOOST_CHECK_EQUAL(TaprootBuilder::ValidDepths({0,0,1}), false);
    BOOST_CHECK_EQUAL(TaprootBuilder::ValidDepths({0,0,2}), false);
    BOOST_CHECK_EQUAL(TaprootBuilder::ValidDepths({0,1,0}), false);
    BOOST_CHECK_EQUAL(TaprootBuilder::ValidDepths({0,1,1}), false);
    BOOST_CHECK_EQUAL(TaprootBuilder::ValidDepths({0,1,2}), false);
    BOOST_CHECK_EQUAL(TaprootBuilder::ValidDepths({0,2,0}), false);
    BOOST_CHECK_EQUAL(TaprootBuilder::ValidDepths({0,2,1}), false);
    BOOST_CHECK_EQUAL(TaprootBuilder::ValidDepths({0,2,2}), false);
    BOOST_CHECK_EQUAL(TaprootBuilder::ValidDepths({1,0,0}), false);
    BOOST_CHECK_EQUAL(TaprootBuilder::ValidDepths({1,0,1}), false);
    BOOST_CHECK_EQUAL(TaprootBuilder::ValidDepths({1,0,2}), false);
    BOOST_CHECK_EQUAL(TaprootBuilder::ValidDepths({1,1,0}), false);
    BOOST_CHECK_EQUAL(TaprootBuilder::ValidDepths({1,1,1}), false);
    BOOST_CHECK_EQUAL(TaprootBuilder::ValidDepths({1,1,2}), false);
    BOOST_CHECK_EQUAL(TaprootBuilder::ValidDepths({1,2,0}), false);
    BOOST_CHECK_EQUAL(TaprootBuilder::ValidDepths({1,2,1}), false);
    BOOST_CHECK_EQUAL(TaprootBuilder::ValidDepths({1,2,2}), true);
    BOOST_CHECK_EQUAL(TaprootBuilder::ValidDepths({2,0,0}), false);
    BOOST_CHECK_EQUAL(TaprootBuilder::ValidDepths({2,0,1}), false);
    BOOST_CHECK_EQUAL(TaprootBuilder::ValidDepths({2,0,2}), false);
    BOOST_CHECK_EQUAL(TaprootBuilder::ValidDepths({2,1,0}), false);
    BOOST_CHECK_EQUAL(TaprootBuilder::ValidDepths({2,1,1}), false);
    BOOST_CHECK_EQUAL(TaprootBuilder::ValidDepths({2,1,2}), false);
    BOOST_CHECK_EQUAL(TaprootBuilder::ValidDepths({2,2,0}), false);
    BOOST_CHECK_EQUAL(TaprootBuilder::ValidDepths({2,2,1}), true);
    BOOST_CHECK_EQUAL(TaprootBuilder::ValidDepths({2,2,2}), false);
    BOOST_CHECK_EQUAL(TaprootBuilder::ValidDepths({2,2,2,3,4,5,6,7,8,9,10,11,12,14,14,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,31,31,31,31,31,31,31,32,33,34,35,36,37,38,39,40,41,42,43,44,45,46,47,48,49,50,51,52,53,54,55,56,57,58,59,60,61,62,63,64,65,66,67,68,69,70,71,72,73,74,75,76,77,78,79,80,81,82,83,84,85,86,87,88,89,90,91,92,93,94,95,96,97,98,99,100,101,102,103,104,105,106,107,108,109,110,111,112,113,114,115,116,117,118,119,120,121,122,123,124,125,126,127,128,128}), true);
    BOOST_CHECK_EQUAL(TaprootBuilder::ValidDepths({128,128,127,126,125,124,123,122,121,120,119,118,117,116,115,114,113,112,111,110,109,108,107,106,105,104,103,102,101,100,99,98,97,96,95,94,93,92,91,90,89,88,87,86,85,84,83,82,81,80,79,78,77,76,75,74,73,72,71,70,69,68,67,66,65,64,63,62,61,60,59,58,57,56,55,54,53,52,51,50,49,48,47,46,45,44,43,42,41,40,39,38,37,36,35,34,33,32,31,30,29,28,27,26,25,24,23,22,21,20,19,18,17,16,15,14,13,12,11,10,9,8,7,6,5,4,3,2,1}), true);
    BOOST_CHECK_EQUAL(TaprootBuilder::ValidDepths({129,129,128,127,126,125,124,123,122,121,120,119,118,117,116,115,114,113,112,111,110,109,108,107,106,105,104,103,102,101,100,99,98,97,96,95,94,93,92,91,90,89,88,87,86,85,84,83,82,81,80,79,78,77,76,75,74,73,72,71,70,69,68,67,66,65,64,63,62,61,60,59,58,57,56,55,54,53,52,51,50,49,48,47,46,45,44,43,42,41,40,39,38,37,36,35,34,33,32,31,30,29,28,27,26,25,24,23,22,21,20,19,18,17,16,15,14,13,12,11,10,9,8,7,6,5,4,3,2,1}), false);

    XOnlyPubKey key_inner{ParseHex("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")};
    XOnlyPubKey key_1{ParseHex("c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5")};
    XOnlyPubKey key_2{ParseHex("f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9")};
    CScript script_1 = CScript() << ToByteVector(key_1) << OP_CHECKSIG;
    CScript script_2 = CScript() << ToByteVector(key_2) << OP_CHECKSIG;
    uint256 hash_3 = uint256S("31fe7061656bea2a36aa60a2f7ef940578049273746935d296426dc0afd86b68");

    TaprootBuilder builder;
    BOOST_CHECK(builder.IsValid() && builder.IsComplete());
    builder.Add(2, script_2, 0xc0);
    BOOST_CHECK(builder.IsValid() && !builder.IsComplete());
    builder.AddOmitted(2, hash_3);
    BOOST_CHECK(builder.IsValid() && !builder.IsComplete());
    builder.Add(1, script_1, 0xc0);
    BOOST_CHECK(builder.IsValid() && builder.IsComplete());
    builder.Finalize(key_inner);
    BOOST_CHECK(builder.IsValid() && builder.IsComplete());
    BOOST_CHECK_EQUAL(EncodeDestination(builder.GetOutput()), "bc1pj6gaw944fy0xpmzzu45ugqde4rz7mqj5kj0tg8kmr5f0pjq8vnaqgynnge");
}

BOOST_AUTO_TEST_CASE(bip341_spk_test_vectors)
{
    using control_set = decltype(TaprootSpendData::scripts)::mapped_type;

    UniValue tests;
    tests.read(json_tests::bip341_wallet_vectors);

    const auto& vectors = tests["scriptPubKey"];

    for (const auto& vec : vectors.getValues()) {
        TaprootBuilder spktest;
        std::map<std::pair<std::vector<unsigned char>, int>, int> scriptposes;
        std::function<void (const UniValue&, int)> parse_tree = [&](const UniValue& node, int depth) {
            if (node.isNull()) return;
            if (node.isObject()) {
                auto script = ParseHex(node["script"].get_str());
                int idx = node["id"].getInt<int>();
                int leaf_version = node["leafVersion"].getInt<int>();
                scriptposes[{script, leaf_version}] = idx;
                spktest.Add(depth, script, leaf_version);
            } else {
                parse_tree(node[0], depth + 1);
                parse_tree(node[1], depth + 1);
            }
        };
        parse_tree(vec["given"]["scriptTree"], 0);
        spktest.Finalize(XOnlyPubKey(ParseHex(vec["given"]["internalPubkey"].get_str())));
        BOOST_CHECK_EQUAL(HexStr(GetScriptForDestination(spktest.GetOutput())), vec["expected"]["scriptPubKey"].get_str());
        BOOST_CHECK_EQUAL(EncodeDestination(spktest.GetOutput()), vec["expected"]["bip350Address"].get_str());
        auto spend_data = spktest.GetSpendData();
        BOOST_CHECK_EQUAL(vec["intermediary"]["merkleRoot"].isNull(), spend_data.merkle_root.IsNull());
        if (!spend_data.merkle_root.IsNull()) {
            BOOST_CHECK_EQUAL(vec["intermediary"]["merkleRoot"].get_str(), HexStr(spend_data.merkle_root));
        }
        BOOST_CHECK_EQUAL(spend_data.scripts.size(), scriptposes.size());
        for (const auto& scriptpos : scriptposes) {
            BOOST_CHECK(spend_data.scripts[scriptpos.first] == control_set{ParseHex(vec["expected"]["scriptPathControlBlocks"][scriptpos.second].get_str())});
        }
    }
}

BOOST_AUTO_TEST_SUITE_END()
