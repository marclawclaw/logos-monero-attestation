//! A Monero regtest node with wallets, driven over JSON-RPC.
//!
//! Needs `monerod` and `monero-wallet-rpc` on `PATH`. Set `MONERO_REGTEST_KEEP=1`
//! to keep the data directory (logs included) after the test.

#![allow(dead_code)]

use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    path::PathBuf,
    process::{Child, Command, Stdio},
    thread::sleep,
    time::{Duration, Instant},
};

use monero_lightclient::{
    chain::{CheckpointEntry, HeaderChain},
    merkle,
    sim::UncheckedPow,
    Hash,
};
use monero_oxide::block::Block;
use serde_json::{json, Value};

pub struct Regtest {
    dir: PathBuf,
    port: u16,
    children: Vec<Child>,
}

pub struct Wallet {
    port: u16,
    pub address: String,
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// POST `body` to `path` on 127.0.0.1:`port` and parse the JSON reply.
fn post(port: u16, path: &str, body: &Value) -> Result<Value, String> {
    let body = body.to_string();
    let mut s = TcpStream::connect(("127.0.0.1", port)).map_err(|e| e.to_string())?;
    s.set_read_timeout(Some(Duration::from_secs(600))).unwrap();
    write!(
        s,
        "POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .map_err(|e| e.to_string())?;
    let mut reply = Vec::new();
    s.read_to_end(&mut reply).map_err(|e| e.to_string())?;
    let split = reply.windows(4).position(|w| w == b"\r\n\r\n").ok_or("no HTTP body")?;
    serde_json::from_slice(&reply[split + 4..]).map_err(|e| e.to_string())
}

fn json_rpc(port: u16, method: &str, params: Value) -> Result<Value, String> {
    let reply = post(port, "/json_rpc", &json!({"jsonrpc": "2.0", "id": 0, "method": method, "params": params}))?;
    match reply.get("error") {
        Some(e) => Err(format!("{method}: {e}")),
        None => Ok(reply["result"].clone()),
    }
}

fn wait_for(what: &str, mut ready: impl FnMut() -> bool) {
    let start = Instant::now();
    while !ready() {
        assert!(start.elapsed() < Duration::from_secs(120), "{what} did not start");
        sleep(Duration::from_millis(250));
    }
}

pub fn hash(hex_str: &str) -> Hash {
    hex::decode(hex_str).unwrap().try_into().unwrap()
}

impl Regtest {
    /// Start `monerod --regtest` (fixed difficulty 1, offline) in a fresh directory.
    pub fn start(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("monero-attestation-regtest-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let port = free_port();
        let log = std::fs::File::create(dir.join("monerod.log")).unwrap();
        let daemon = Command::new("monerod")
            .args(["--regtest", "--offline", "--fixed-difficulty", "1", "--no-zmq", "--non-interactive"])
            .args(["--log-level", "0", "--data-dir"])
            .arg(dir.join("chain"))
            .args(["--rpc-bind-port", &port.to_string(), "--p2p-bind-port", &free_port().to_string()])
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .stdin(Stdio::null())
            .spawn()
            .expect("monerod on PATH");
        let node = Regtest { dir, port, children: vec![daemon] };
        wait_for("monerod", || post(port, "/get_info", &json!({})).is_ok_and(|r| r["status"] == "OK"));
        node
    }

    /// Start a `monero-wallet-rpc` with a new wallet `name`.
    pub fn wallet(&mut self, name: &str) -> Wallet {
        let port = free_port();
        let dir = self.dir.join(format!("wallet-{name}"));
        std::fs::create_dir_all(&dir).unwrap();
        let log = std::fs::File::create(self.dir.join(format!("wallet-{name}.log"))).unwrap();
        let child = Command::new("monero-wallet-rpc")
            .args(["--daemon-address", &format!("127.0.0.1:{}", self.port), "--trusted-daemon"])
            // Regtest starts at the latest hard fork, which the wallet otherwise refuses.
            .args(["--allow-mismatched-daemon-version", "--disable-rpc-login", "--non-interactive"])
            .args(["--log-level", "0", "--rpc-bind-port", &port.to_string(), "--wallet-dir"])
            .arg(&dir)
            .arg("--shared-ringdb-dir")
            .arg(dir.join("ringdb"))
            // Its own log file defaults to the working directory.
            .arg("--log-file")
            .arg(dir.join("monero-wallet-rpc.log"))
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .stdin(Stdio::null())
            .spawn()
            .expect("monero-wallet-rpc on PATH");
        self.children.push(child);
        wait_for("monero-wallet-rpc", || json_rpc(port, "get_version", json!({})).is_ok());
        json_rpc(port, "create_wallet", json!({"filename": name, "language": "English"})).unwrap();
        let address = json_rpc(port, "get_address", json!({})).unwrap()["address"].as_str().unwrap().to_owned();
        Wallet { port, address }
    }

    pub fn rpc(&self, method: &str, params: Value) -> Value {
        json_rpc(self.port, method, params).unwrap()
    }

    /// Mine `n` blocks paying `to`.
    pub fn mine(&self, n: u64, to: &str) {
        self.rpc("generateblocks", json!({"amount_of_blocks": n, "wallet_address": to}));
    }

    /// The height of the next block.
    /// POST `body` to another endpoint (`/get_transactions`, say).
    pub fn endpoint(&self, path: &str, body: Value) -> Result<Value, String> {
        post(self.port, path, &body)
    }

    pub fn height(&self) -> u64 {
        self.rpc("get_block_count", json!({}))["count"].as_u64().unwrap()
    }

    /// The block at `height`, parsed, and its hash as monerod reports it.
    pub fn block(&self, height: u64) -> (Block, Hash) {
        let r = self.rpc("get_block", json!({"height": height}));
        let blob = hex::decode(r["blob"].as_str().unwrap()).unwrap();
        let block = Block::read(&mut blob.as_slice()).unwrap();
        (block, hash(r["block_header"]["hash"].as_str().unwrap()))
    }

    /// A transaction's full bytes and the height of its block.
    pub fn tx(&self, tx_hash: &str) -> (Vec<u8>, u64) {
        let r =
            post(self.port, "/get_transactions", &json!({"txs_hashes": [tx_hash], "decode_as_json": false})).unwrap();
        let tx = &r["txs"][0];
        assert_eq!(tx["in_pool"], false, "mine the transaction first");
        (hex::decode(tx["as_hex"].as_str().unwrap()).unwrap(), tx["block_height"].as_u64().unwrap())
    }

    /// A light client checkpointed on the last 735 blocks.
    pub fn light_client(&self) -> HeaderChain {
        let top = self.height() - 1;
        let start = top + 1 - monero_lightclient::difficulty::DIFFICULTY_BLOCKS_COUNT as u64;
        let r = self.rpc("get_block_headers_range", json!({"start_height": start, "end_height": top}));
        let checkpoint: Vec<CheckpointEntry> = r["headers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| CheckpointEntry {
                height: h["height"].as_u64().unwrap(),
                hash: hash(h["hash"].as_str().unwrap()),
                timestamp: h["timestamp"].as_u64().unwrap(),
                cumulative_difficulty: u128::from(h["cumulative_difficulty"].as_u64().unwrap()),
            })
            .collect();
        // Regtest blocks below height 2113 all use the genesis block as RandomX seed.
        let (_, genesis) = self.block(0);
        HeaderChain::from_checkpoint(&checkpoint, &[(0, genesis)]).unwrap()
    }

    /// Feed the light client every block it has not seen, checking that it
    /// computes the same block hashes as monerod.
    ///
    /// Regtest fixes the difficulty at 1, which the light client's difficulty
    /// rule does not reproduce, so proof of work is not checked here; the
    /// mainnet tests cover it. Linkage, header hashing, the transaction tree,
    /// median timestamps and the heaviest-chain rule run on real blocks.
    pub fn sync(&self, chain: &mut HeaderChain) {
        for height in chain.tip().height + 1..self.height() {
            let (block, expected) = self.block(height);
            let mut leaves = vec![block.miner_transaction().hash()];
            leaves.extend_from_slice(&block.transactions);
            let root = merkle::root(&leaves).unwrap();
            let got =
                chain.submit_header(&block.header.serialize(), &root, leaves.len() as u64, &UncheckedPow).unwrap();
            assert_eq!(got, expected, "block hash at {height}");
            assert_eq!(chain.tip().hash, expected);
        }
    }
}

impl Drop for Regtest {
    fn drop(&mut self) {
        for child in self.children.iter_mut().rev() {
            let _ = child.kill();
            let _ = child.wait();
        }
        if std::env::var_os("MONERO_REGTEST_KEEP").is_none() {
            let _ = std::fs::remove_dir_all(&self.dir);
        } else {
            eprintln!("regtest data kept in {}", self.dir.display());
        }
    }
}

impl Wallet {
    pub fn rpc(&self, method: &str, params: Value) -> Value {
        json_rpc(self.port, method, params).unwrap()
    }

    pub fn refresh(&self) {
        self.rpc("refresh", json!({}));
    }

    /// Pay `amount` to each `(address, amount)`; returns the transaction hash
    /// and the transaction key as `get_tx_key` gives it.
    pub fn transfer(&self, to: &[(&str, u64)]) -> (String, Vec<u8>) {
        self.refresh();
        let destinations: Vec<Value> = to.iter().map(|(a, n)| json!({"address": a, "amount": n})).collect();
        let r = self.rpc("transfer", json!({"destinations": destinations, "get_tx_key": true}));
        let tx_hash = r["tx_hash"].as_str().unwrap().to_owned();
        let key = self.rpc("get_tx_key", json!({"txid": tx_hash}))["tx_key"].as_str().unwrap().to_owned();
        assert_eq!(key, r["tx_key"].as_str().unwrap());
        (tx_hash, hex::decode(key).unwrap())
    }

    /// The wallet RPC's `sign` of `data` with the main address's spend key.
    pub fn sign(&self, data: &str) -> String {
        let r = self.rpc("sign", json!({"data": data, "signature_type": "spend"}));
        r["signature"].as_str().unwrap().to_owned()
    }

    /// A new subaddress of account 0.
    pub fn subaddress(&self) -> String {
        self.rpc("create_address", json!({"account_index": 0}))["address"].as_str().unwrap().to_owned()
    }

    /// Received outputs: `(one-time key, key image, amount, spent)`.
    pub fn outputs(&self) -> Vec<(Hash, Hash, u64, bool)> {
        self.refresh();
        let r = self.rpc("incoming_transfers", json!({"transfer_type": "all"}));
        r["transfers"]
            .as_array()
            .map(|ts| {
                ts.iter()
                    .map(|t| {
                        (
                            hash(t["pubkey"].as_str().unwrap()),
                            hash(t["key_image"].as_str().unwrap()),
                            t["amount"].as_u64().unwrap(),
                            t["spent"].as_bool().unwrap(),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    /// `export_key_images`: every key image with its signature (64 bytes, c then r).
    pub fn signed_key_images(&self) -> Vec<(Hash, [u8; 64])> {
        self.refresh();
        let r = self.rpc("export_key_images", json!({"all": true}));
        r["signed_key_images"]
            .as_array()
            .unwrap()
            .iter()
            .map(|k| {
                let sig: [u8; 64] = hex::decode(k["signature"].as_str().unwrap()).unwrap().try_into().unwrap();
                (hash(k["key_image"].as_str().unwrap()), sig)
            })
            .collect()
    }
}
