#!/usr/bin/env python3
"""Mine a dynamic-algo solution for an mPoW slot and publish it as a solution tx.

Reference implementation of the dynamic miner's side of doc/dynamic-algo-mining.md
sec 2.1 and sec 7 step 3. Four steps:

  1. Determine the three inputs verify() is bound to -- the seed anchor, the payout
     scriptPubKey, and the nBits of the block the solution will land in.
  2. Grind a nonce with ./keccak_grind (which calls the algo's own verify(), so an
     accepted nonce is accepted by the node by construction).
  3. Publish it, by one of two routes:

     --coinbase  hand it to this node's own coinbase (setcoinbasesolution). Needs
                 control of the mining node, and is the route to prefer when you
                 have it: a solution tx carries no slot marker, so any block will
                 take it for its fee and a block whose slot has no active algo
                 consumes it for nothing. In the coinbase it cannot be taken by
                 another slot, and it wins the first-wins rule outright.

     default     build a transaction whose outputs are
                     OP_RETURN OP_SOLUTION <seq> <chunk>
                 with seq=0 the payout scriptPubKey and seq=1.. the solution bytes,
                 then fund, sign and broadcast it. Works against a node you do not
                 control, at the cost of the targeting problem above.

  4. Either way the including miner's BlockAssembler verifies it and appends the
     required alpha*r coinbase output paying the payout script.

Nothing is published without --send; the default is a dry run. A solution is only
valid for ONE (anchor, nBits) pair, so it has a limited shelf life -- see the
validity note the script prints.

Usage:
    python3 mine_solution.py --datadir /home/server/.bitmark-tn [--slot 0] [--coinbase] [--send]
"""
import argparse
import base64
import json
import os
import subprocess
import sys
import urllib.request

SLOT_NAMES = ["SCRYPT", "SHA256D", "YESCRYPT", "ARGON2",
              "X17", "LYRA2REv2", "EQUIHASH", "CRYPTONIGHT"]
MAX_CHUNK = 520          # MAX_SCRIPT_ELEMENT_SIZE, enforced by MatchSolution
OP_RETURN, OP_SOLUTION = 0x6A, 0xB5


# ---- RPC -------------------------------------------------------------------------
class Rpc:
    def __init__(self, datadir, port):
        user = pw = None
        with open(os.path.join(datadir, "bitmark.conf")) as f:
            for line in f:
                line = line.strip()
                if line.startswith("rpcuser="):
                    user = line.split("=", 1)[1]
                elif line.startswith("rpcpassword="):
                    pw = line.split("=", 1)[1]
        if not user or not pw:
            sys.exit("no rpcuser/rpcpassword in the datadir's bitmark.conf")
        self.auth = base64.b64encode(f"{user}:{pw}".encode()).decode()
        self.url = f"http://127.0.0.1:{port}/"

    def __call__(self, method, *params):
        body = json.dumps({"jsonrpc": "2.0", "id": 0, "method": method, "params": list(params)})
        req = urllib.request.Request(
            self.url, data=body.encode(),
            headers={"Content-Type": "application/json", "Authorization": "Basic " + self.auth})
        try:
            with urllib.request.urlopen(req, timeout=120) as f:
                res = json.load(f)
        except urllib.error.HTTPError as e:
            sys.exit(f"RPC {method} failed: {e.read().decode()[:300]}")
        if res.get("error"):
            sys.exit(f"RPC {method} failed: {res['error']}")
        return res["result"]


# ---- script / tx encoding --------------------------------------------------------
def push(data):
    n = len(data)
    if n < 0x4C:
        return bytes([n]) + data
    if n <= 0xFF:
        return b"\x4c" + bytes([n]) + data
    return b"\x4d" + n.to_bytes(2, "little") + data


def script_num(n):
    """Minimal CScriptNum encoding -- what MatchSolution's NextNum requires of <seq>."""
    if n == 0:
        return b""
    out, v = bytearray(), abs(n)
    while v:
        out.append(v & 0xFF)
        v >>= 8
    if out[-1] & 0x80:
        out.append(0)
    return bytes(out)


def seq_encoding(n):
    """<seq> as the script bytes MatchSolution accepts: OP_0, OP_1..OP_16, or a push."""
    if n == 0:
        return b"\x00"                 # OP_0 -> CScriptNum("") == 0
    if 1 <= n <= 16:
        return bytes([0x50 + n])       # OP_1..OP_16
    return push(script_num(n))


def solution_spk(seq, chunk):
    assert 0 < len(chunk) <= MAX_CHUNK, "chunk must be 1..520 bytes"
    return bytes([OP_RETURN, OP_SOLUTION]) + seq_encoding(seq) + push(chunk)


def head_chunk(slot, payout_spk):
    """The seq=0 chunk: <slot><payout scriptPubKey>.

    The slot byte is routing metadata and is NOT part of the verify() preimage -- the
    grinder is still fed the bare payout -- but it is what keeps a block of another slot
    from consuming this transaction for its fee and paying nothing.
    """
    assert 0 <= slot < 8
    assert 0 < len(payout_spk) <= MAX_CHUNK - 1
    return bytes([slot]) + payout_spk


def varint(n):
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


def build_unsigned_tx(prev_txid, prev_vout, outputs, version=1):
    """One legacy input, no witness, outputs as (value_sat, spk) pairs."""
    tx = version.to_bytes(4, "little")
    tx += varint(1)
    tx += bytes.fromhex(prev_txid)[::-1] + prev_vout.to_bytes(4, "little")
    tx += varint(0)                                   # empty scriptSig (unsigned)
    tx += (0xFFFFFFFD).to_bytes(4, "little")          # RBF-enabled
    tx += varint(len(outputs))
    for value, spk in outputs:
        tx += value.to_bytes(8, "little") + varint(len(spk)) + spk
    tx += (0).to_bytes(4, "little")                   # locktime
    return tx.hex()


# ---- the three bound inputs ------------------------------------------------------
def seed_anchor(rpc, slot):
    """AlgoSeedAnchor(tip, slot): the tip itself if it is a block of this slot, else
    the most recent block of this slot below it. Returns (height, display_hex)."""
    tip_hash = rpc("getbestblockhash")
    h = rpc("getblockheader", tip_hash)
    while True:
        if ((h["version"] >> 9) & 7) == slot:
            return h["height"], h["hash"]
        if "previousblockhash" not in h:
            sys.exit(f"no block of slot {slot} ({SLOT_NAMES[slot]}) on this chain yet")
        h = rpc("getblockheader", h["previousblockhash"])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--datadir", default="/home/server/.bitmark-tn")
    ap.add_argument("--rpcport", type=int, default=19266)
    ap.add_argument("--slot", type=int, default=0, help="mPoW slot to mine (default 0)")
    ap.add_argument("--payout-address", help="where alpha*r is paid (default: a fresh wallet address)")
    ap.add_argument("--fee", type=float, default=0.001, help="flat fee for the solution tx")
    ap.add_argument("--grinder", default="./keccak_grind")
    ap.add_argument("--tries", default=str(1 << 32))
    ap.add_argument("--coinbase", action="store_true",
                    help="hand the solution to this node's own coinbase via "
                         "setcoinbasesolution instead of publishing a solution tx. Needs "
                         "control of the mining node, but cannot be consumed by another "
                         "slot's block -- see the targeting note in setcoinbasesolution")
    ap.add_argument("--send", action="store_true", help="actually sign and broadcast")
    args = ap.parse_args()
    if not 0 <= args.slot < 8:
        sys.exit("slot must be 0..7")

    rpc = Rpc(args.datadir, args.rpcport)

    # The slot must have an active algo, or there is nothing to solve and no coinbase
    # obligation for a miner to honour.
    readiness = rpc("getalgoreadiness")
    if not readiness["slots"][args.slot]["algo_active"]:
        sys.exit(f"slot {args.slot} has no active dynamic algo (getalgoreadiness: "
                 f"algo_active=false) -- nothing to mine")

    # 1. anchor. verify() receives the 32 bytes in INTERNAL order (uint256::begin()),
    #    which is the reverse of the getblockhash display hex.
    anchor_height, anchor_hash = seed_anchor(rpc, args.slot)
    anchor_internal = bytes.fromhex(anchor_hash)[::-1]

    # 2. nBits of the block the solution will land in. Ask for THIS slot's template
    #    rather than setminingalgo, so the node's own mining algo is left alone.
    tmpl = rpc("getblocktemplate", {"rules": ["segwit"], "algo": args.slot})
    nbits = tmpl["bits"]
    tip = rpc("getbestblockhash")
    if tmpl["previousblockhash"] != tip:
        sys.exit("template moved under us; re-run")

    # 3. payout scriptPubKey -- solution chunk seq=0, and the script alpha*r must pay.
    addr = args.payout_address or rpc("getnewaddress")
    payout_spk = bytes.fromhex(rpc("getaddressinfo", addr)["scriptPubKey"])

    print(f"slot {args.slot} ({SLOT_NAMES[args.slot]})   tip {rpc('getblockcount')}")
    print(f"  anchor      height {anchor_height}  {anchor_hash}")
    print(f"  nBits       {nbits}")
    print(f"  payout      {addr}  ({payout_spk.hex()})")

    # 4. grind.
    if not os.access(args.grinder, os.X_OK):
        sys.exit(f"{args.grinder} not built -- run: make keccak_grind")
    r = subprocess.run([args.grinder, anchor_internal.hex(), payout_spk.hex(),
                        nbits, args.tries], capture_output=True, text=True)
    sys.stderr.write(r.stderr)
    if r.returncode != 0:
        sys.exit("no solution found")
    nonce = bytes.fromhex(r.stdout.split()[1])
    print(f"  nonce       {nonce.hex()}")

    # 5a. Coinbase route: hand it to this node and stop. The node re-verifies it against
    #     every template it builds, so a solution that goes stale (the seed moves when the
    #     slot produces a block) just stops being presented -- nothing to clean up, and
    #     re-running this replaces it.
    if args.coinbase:
        if not args.send:
            print("\n[dry run] re-run with --send to install it in this node's coinbase.")
            print(f"  would call: setcoinbasesolution {args.slot} "
                  f"{payout_spk.hex()} {nonce.hex()}")
            return
        res = rpc("setcoinbasesolution", args.slot, payout_spk.hex(), nonce.hex())
        print(f"\ninstalled in this node's coinbase: {json.dumps(res)}")
        print(f"Every slot-{args.slot} template this node builds now carries it, and the "
              f"next such block it mines pays alpha*r to {addr}.")
        print(f"It cannot be consumed by another slot's block, which is the whole point of "
              f"this route over a solution tx.")
        print(f"  check:  bitmark-cli -datadir={args.datadir} getcoinbasesolution")
        print(f"  clear:  bitmark-cli -datadir={args.datadir} clearcoinbasesolution")
        return

    # 5b. Solution-tx route: seq=0 payout, seq=1.. the solution in <=520-byte chunks.
    chunks = [nonce[i:i + MAX_CHUNK] for i in range(0, len(nonce), MAX_CHUNK)]
    sol_outs = [(0, solution_spk(0, head_chunk(args.slot, payout_spk)))]
    sol_outs += [(0, solution_spk(i + 1, c)) for i, c in enumerate(chunks)]

    utxos = [u for u in rpc("listunspent") if u["spendable"]]
    if not utxos:
        sys.exit("no spendable UTXOs")
    u = max(utxos, key=lambda x: x["amount"])
    fee_sat = int(round(args.fee * 1e8))
    in_sat = int(round(u["amount"] * 1e8))
    if in_sat <= fee_sat:
        sys.exit(f"largest UTXO {u['amount']} does not cover the fee {args.fee}")
    change_addr = rpc("getrawchangeaddress")
    change_spk = bytes.fromhex(rpc("getaddressinfo", change_addr)["scriptPubKey"])
    outputs = sol_outs + [(in_sat - fee_sat, change_spk)]

    raw = build_unsigned_tx(u["txid"], u["vout"], outputs)
    print(f"  solution tx {len(sol_outs)} solution outputs + change, "
          f"{len(raw) // 2} bytes unsigned, fee {args.fee}")

    signed = rpc("signrawtransactionwithwallet", raw)
    if not signed.get("complete"):
        sys.exit(f"signing incomplete: {signed.get('errors')}")
    check = rpc("testmempoolaccept", [signed["hex"]])[0]
    print(f"  mempool     allowed={check['allowed']}"
          + ("" if check["allowed"] else f"  reject={check.get('reject-reason')}"))
    if not check["allowed"]:
        sys.exit(1)

    if not args.send:
        print("\n[dry run] re-run with --send to broadcast.")
        print(signed["hex"])
        return

    txid = rpc("sendrawtransaction", signed["hex"])
    print(f"\nbroadcast {txid}")
    print(f"This solution is valid ONLY for anchor {anchor_hash[:16]}... at nBits {nbits}.")
    print(f"It expires when slot {args.slot} produces its next block (which moves the "
          f"anchor) or when the slot's nBits changes, so it has to be mined before then.")
    print(f"Watch for it with:")
    print(f"  bitmark-cli -datadir={args.datadir} getblocktemplate "
          f"'{{\"rules\":[\"segwit\"],\"algo\":{args.slot}}}' | grep -A6 coinbaserequired")
    print(f"and once mined, the slot-{args.slot} coinbase should pay alpha*r to {addr}.")


if __name__ == "__main__":
    main()
