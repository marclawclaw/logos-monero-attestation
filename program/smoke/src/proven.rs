//! Privacy-preserving transactions: sent with LEZ's wallet library (which
//! simulates, proves and pays the fee inside the proof from the wallet's
//! private account), and measured.

use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Result};
use common::transaction::LeeTransaction;
use lee::privacy_preserving_transaction::circuit::ProgramCatalog;
use sequencer_service_rpc::RpcClient as _;
use wallet::AccountMention;

use crate::Smoke;

/// A private transaction's measurements.
pub struct Proven {
    pub what: String,
    /// The root message's bytes (to the private actor; never on chain).
    pub message_bytes: usize,
    pub gas_exec: u64,
    pub gas_stor: u64,
    pub fee: u128,
    /// The transaction as the sequencer returns it, borsh.
    pub tx_bytes: usize,
    pub proof_bytes: usize,
    /// Simulating, proving and sending, in the wallet library.
    pub built_in: Duration,
}

impl Smoke {
    /// Send `message` to the first of `mentions` (a private actor of the
    /// wallet's) in a privacy-preserving transaction over `mentions`,
    /// proving with `catalog`, and wait for it: its measurements. Fails if
    /// it reverted.
    pub(crate) async fn send_private(
        &mut self,
        what: &str,
        mentions: Vec<AccountMention>,
        message: Vec<u8>,
        catalog: &ProgramCatalog,
    ) -> Result<Proven> {
        self.w.sync_to_latest_block().await?;
        println!("{what}: root message {} bytes: proving", message.len());
        let t = Instant::now();
        let (hash, _) = self
            .w
            .send_privacy_preserving_tx(mentions, 0, message.clone(), catalog)
            .await
            .map_err(|e| anyhow!("{what}: {e:?}"))?;
        let built_in = t.elapsed();
        let client = self.w.client_owned();
        let mut receipt = None;
        for _ in 0..300 {
            if let Some(r) = client.get_transaction_receipt(hash).await.map_err(|e| anyhow!("{e}"))? {
                receipt = Some(r);
                break;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        let receipt = receipt.ok_or(anyhow!("{what}: not included"))?;
        let (tx, _) =
            client.get_transaction(hash).await.map_err(|e| anyhow!("{e}"))?.ok_or(anyhow!("{what}: no tx"))?;
        let proof_bytes = match &tx {
            LeeTransaction::PrivacyPreserving(p) => p.witness_set().proof().size(),
            _ => bail!("{what}: not a privacy-preserving transaction"),
        };
        let tx_bytes = borsh::to_vec(&tx)?.len();
        println!(
            "{what}: success {}, gas exec {} stor {}, fee {}, transaction {tx_bytes} bytes (proof {proof_bytes}), \
             built, proven and sent in {built_in:.1?}",
            receipt.success, receipt.fee.gas_exec, receipt.fee.gas_stor, receipt.fee.fee_base
        );
        if !receipt.success {
            bail!("{what}: reverted");
        }
        self.w.sync_to_latest_block().await?;
        Ok(Proven {
            what: what.to_string(),
            message_bytes: message.len(),
            gas_exec: receipt.fee.gas_exec,
            gas_stor: receipt.fee.gas_stor,
            fee: receipt.fee.fee_base,
            tx_bytes,
            proof_bytes,
            built_in,
        })
    }
}

/// The measurements as a markdown table.
pub fn print(proven: &[Proven]) {
    println!(
        "\n| Private transaction | Root message bytes | Exec gas | Storage gas | Fee | Transaction bytes | Proof bytes | \
         Simulated, proven and sent in |\n| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"
    );
    for p in proven {
        println!(
            "| {} | {} | {} | {} | {} | {} | {} | {:.0?} |",
            p.what, p.message_bytes, p.gas_exec, p.gas_stor, p.fee, p.tx_bytes, p.proof_bytes, p.built_in
        );
    }
}
