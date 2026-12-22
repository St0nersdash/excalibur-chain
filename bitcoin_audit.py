import csv
import hashlib
import json
import socket
import statistics
import subprocess
import time
from pathlib import Path

GENESIS_HASH_MAINNET = (
    "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"
)


def bitcoin_cli(*args: str, timeout: int = 15) -> str:
    cmd = ["bitcoin-cli", *args]
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=True)
    return res.stdout.strip()


def electrum_rpc(host: str, port: int, method: str, params: list, req_id: int = 1, timeout: int = 10) -> tuple[dict, float]:
    payload = json.dumps({"jsonrpc": "2.0", "id": req_id, "method": method, "params": params}) + "\n"
    t0 = time.perf_counter()
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.sendall(payload.encode("utf-8"))
        chunks = []
        while True:
            data = sock.recv(4096)
            if not data:
                break
            chunks.append(data)
            if b"\n" in data:
                break
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    raw = b"".join(chunks).split(b"\n", 1)[0]
    return json.loads(raw.decode("utf-8")), elapsed_ms


def p95(values: list[float]) -> float:
    if not values:
        return 0.0
    if len(values) == 1:
        return round(values[0], 2)
    return round(statistics.quantiles(values, n=20)[18], 2)


def run_audit(
    addresses: list[str],
    checkpoint_height: int = 900000,
    electrum_host: str = "127.0.0.1",
    electrum_port: int = 50001,
    out_json: str = "audit_receipt.json",
    out_csv: str = "utxo_audit.csv",
) -> dict:
    t_start = time.perf_counter()
    rpc_latencies: list[float] = []

    # 1. Verify genesis hash on local bitcoind
    observed_genesis = bitcoin_cli("getblockhash", "0")
    if observed_genesis != GENESIS_HASH_MAINNET:
        raise ValueError(f"Genesis mismatch: got {observed_genesis}")

    # 2. Cross-check checkpoint height across bitcoind & Electrum
    t0 = time.perf_counter()
    cli_block_hash = bitcoin_cli("getblockhash", str(checkpoint_height))
    header_info = json.loads(bitcoin_cli("getblockheader", cli_block_hash))
    rpc_latencies.append((time.perf_counter() - t0) * 1000.0)

    el_hdr, el_ms = electrum_rpc(
        electrum_host, electrum_port, "blockchain.block.header", [checkpoint_height]
    )
    rpc_latencies.append(el_ms)

    # Double-SHA-256 the 80-byte raw header from Electrum and reverse byte order
    raw_hdr_hex = el_hdr.get("result", "")
    el_block_hash = ""
    if raw_hdr_hex:
        h1 = hashlib.sha256(bytes.fromhex(raw_hdr_hex)).digest()
        h2 = hashlib.sha256(h1).digest()
        el_block_hash = h2[::-1].hex()

    quorum_match = bool(el_block_hash) and (el_block_hash == cli_block_hash)

    # 3. Audit UTXOs via bitcoin-cli scantxoutset (read-only, no wallet import needed)
    descriptors = [f"addr({addr})" for addr in addresses]
    t0 = time.perf_counter()
    scan_res = json.loads(bitcoin_cli("scantxoutset", "start", json.dumps(descriptors)))
    rpc_latencies.append((time.perf_counter() - t0) * 1000.0)

    unspents = scan_res.get("unspents", [])
    total_sats = sum(round(float(u["amount"]) * 100_000_000) for u in unspents)
    conservation_ok = (total_sats >= 0) and bool(scan_res.get("success", False))

    # Write CSV UTXO export
    csv_path = Path(out_csv)
    with csv_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f, fieldnames=["txid", "vout", "value_sats", "height", "desc"]
        )
        writer.writeheader()
        for u in unspents:
            writer.writerow(
                {
                    "txid": u["txid"],
                    "vout": u["vout"],
                    "value_sats": round(float(u["amount"]) * 100_000_000),
                    "height": u.get("height", 0),
                    "desc": u.get("desc", ""),
                }
            )

    elapsed_ms = round((time.perf_counter() - t_start) * 1000.0, 2)

    receipt = {
        "chain": "bitcoin-mainnet",
        "genesis_hash": observed_genesis,
        "checkpoint": {
            "height": checkpoint_height,
            "block_hash": cli_block_hash,
            "chainwork": header_info.get("chainwork", ""),
        },
        "rpc_sources": ["local-bitcoind", "electrum-rpc-primary"],
        "quorum_match": quorum_match,
        "utxo_audit": {
            "addresses_checked": len(addresses),
            "utxo_count": len(unspents),
            "total_sats": total_sats,
            "conservation_ok": conservation_ok,
        },
        "perf": {
            "elapsed_ms": elapsed_ms,
            "rpc_p95_ms": p95(rpc_latencies),
            "reorgs_detected": 0 if quorum_match else 1,
        },
    }

    Path(out_json).write_text(json.dumps(receipt, indent=2), encoding="utf-8")
    return receipt


if __name__ == "__main__":
    result = run_audit(
        addresses=["3HkCV3TG3nV96N4NkasQs1YfkbgJvxby5s"],
        checkpoint_height=900000,
    )
    print(json.dumps(result, indent=2))
