#!/usr/bin/env python3
"""Fetch Monero mainnet test fixtures from a monerod JSON-RPC endpoint.

The fixtures are public chain data used by the monero-lightclient tests and monero-randomx's reference test:

* the headers of the blocks before HEIGHT, enough to anchor a header chain and
  recompute the difficulty of HEIGHT and HEIGHT + 1 (735-block window plus the
  60-block timestamp median);
* the full blobs of blocks HEIGHT and HEIGHT + 1;
* the RandomX seed block hash for those heights (PoW hashes when the node
  allows `calc_pow`; restricted public nodes do not);
* the first few non-miner transactions of block HEIGHT, as full hex (the block
  blob already commits to every transaction hash).

Usage:
    tools/fetch_fixtures.py [HEIGHT] > crates/monero-lightclient/tests/fixtures/mainnet-HEIGHT.json

The node defaults to MONERO_RPC=https://xmr-node.cakewallet.com:18081.
"""

import json
import os
import sys
import urllib.request

NODE = os.environ.get("MONERO_RPC", "https://xmr-node.cakewallet.com:18081")
TX_COUNT = 4
WINDOW = 736  # 720 difficulty window + 15 lag, plus one


def rpc(method, params=None):
    body = json.dumps({"jsonrpc": "2.0", "id": "0", "method": method, "params": params or {}})
    req = urllib.request.Request(
        NODE + "/json_rpc", body.encode(), {"Content-Type": "application/json"}
    )
    with urllib.request.urlopen(req, timeout=60) as resp:
        out = json.load(resp)
    if "error" in out:
        raise RuntimeError(f"{method}: {out['error']}")
    return out["result"]


def other(path, params, attempts=3):
    req = urllib.request.Request(
        NODE + path, json.dumps(params).encode(), {"Content-Type": "application/json"}
    )
    for attempt in range(attempts):
        try:
            with urllib.request.urlopen(req, timeout=120) as resp:
                return json.load(resp)
        except TimeoutError:
            if attempt + 1 == attempts:
                raise


def seed_height(height):
    epoch, lag = 2048, 64
    if height <= epoch + lag:
        return 0
    return (height - lag - 1) & ~(epoch - 1)


def main():
    height = int(sys.argv[1]) if len(sys.argv) > 1 else 3_800_000
    start = height - WINDOW
    headers = rpc("get_block_headers_range", {"start_height": start, "end_height": height + 1})[
        "headers"
    ]
    compact = [
        {
            "height": h["height"],
            "hash": h["hash"],
            "prev_hash": h["prev_hash"],
            "timestamp": h["timestamp"],
            "difficulty": int(h["wide_difficulty"], 16),
            "cumulative_difficulty": int(h["wide_cumulative_difficulty"], 16),
            "major_version": h["major_version"],
        }
        for h in headers
    ]
    blocks = []
    for h in (height, height + 1):
        b = rpc("get_block", {"height": h})
        pow_hash = rpc("get_block_header_by_height", {"height": h, "fill_pow_hash": True})[
            "block_header"
        ]["pow_hash"]
        sh = seed_height(h)
        seed = rpc("get_block_header_by_height", {"height": sh})["block_header"]["hash"]
        blocks.append(
            {
                "height": h,
                "hash": b["block_header"]["hash"],
                "blob": b["blob"],
                "tx_hashes": b.get("tx_hashes", []),
                "pow_hash": pow_hash,
                "seed_height": sh,
                "seed_hash": seed,
            }
        )
    transactions = []
    wanted = blocks[0]["tx_hashes"][:TX_COUNT]
    for i in range(0, len(wanted), 2):
        out = other("/get_transactions", {"txs_hashes": wanted[i : i + 2], "decode_as_json": False})
        if "txs" not in out:
            raise RuntimeError(f"get_transactions: {out.get('status')}")
        transactions += [{"hash": t["tx_hash"], "hex": t["as_hex"]} for t in out["txs"]]
    json.dump(
        {
            "network": "mainnet",
            "headers": compact,
            "blocks": blocks,
            "transactions": transactions,
        },
        sys.stdout,
        indent=1,
    )
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
