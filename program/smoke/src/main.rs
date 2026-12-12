//! Deploy the attestation program to a LEZ v0.4.1 sequencer and drive it
//! with raw public transactions.
//!
//! The default run, on an `Unchecked` attestation (a devnet's):
//!
//! 1. initialize it from a synthetic checkpoint whose tip, after the
//!    headers below, is the wall clock;
//! 2. submit two headers, the second carrying a transaction;
//! 3. read it as another program would: an `Expect` of the root and the
//!    records that place the transaction (the claims of a dry run of
//!    `ChainView::verify_inclusion`), checked by the program in the
//!    transaction.
//!
//! Each message is first run here on records fetched from the sequencer as
//! the run asks for them (a dry run); it is sent with the records it uses as
//! claims, their accounts declared. Prints each transaction's gas, and the
//! program's image id and immutability as the program loader holds them.
//!
//! ```text
//! LEE_WALLET_HOME_DIR=<wallet> attestation_smoke <attestation.bin> <payer> [<attestation>]
//! LEE_WALLET_HOME_DIR=<wallet> attestation_smoke fraud <attestation.bin> <payer> [<attestation>]
//! LEE_WALLET_HOME_DIR=<wallet> attestation_smoke private-step <attestation.bin> <payer> <private account> [<attestation>]
//! attestation_smoke local <attestation.bin>
//! ```
//!
//! `fraud` drives an attestation in `FraudProof` mode instead: stakes,
//! claims and real RandomX disputes (see the `fraud` module);
//! `private-step` proves a dispute's last step in a privacy-preserving
//! transaction (`fraud::private`); `local` runs the messages in process on
//! LEZ's state machine, with no sequencer or wallet, and prints their cycles
//! (the `local` module).
//!
//! `payer` is a funded public account of the wallet (base58); it signs every
//! message and submits the headers. With a program address the program is
//! not deployed again (an attestation initializes once).

mod duties;
mod fraud;
mod local;
mod proven;

use std::{collections::BTreeMap, time::Duration};

use anyhow::{anyhow, bail, Context as _, Result};
use common::transaction::LeeTransaction;
use lee::{
    public_transaction::{Message as TxMessage, WitnessSet},
    signature::{initial_key, Signer},
    AccountId, Actor, Authority, FeeDeclaration, PublicAccountEvidence, PublicTransaction,
};
use lee_core::{
    program::{PdaSeed, PROGRAM_LOADER_ACCOUNT_ID},
    signing_key::KeyType,
};
use monero_attestation_types::{
    self as attestation,
    devnet::{self, Header},
    record_account, state_seed, Attestation, AttestationHead, AttestationMessage, PowMode,
};
use monero_lightclient::{chain::ChainView, store::RunError};
use program_loader_core::{LoaderEntry, MAX_SEGMENT_DATA_LEN};
use sequencer_service_rpc::RpcClient as _;
use wallet::{max_fee_for, program_facades::program_loader::ProgramLoader, WalletCore};

type Wallet = WalletCore<sequencer_service_rpc::SequencerClient>;

/// How far behind the wall clock `now` is put, so the next block's stamp is in the window.
const LAG: u64 = 5_000;

/// The program and the payer.
struct Smoke {
    w: Wallet,
    payer: AccountId,
    att: AccountId,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().is_some_and(|a| a == "fraud") {
        return fraud::run(WalletCore::from_env()?, &args[1..]).await;
    }
    if args.first().is_some_and(|a| a == "local") {
        return local::run(&args[1..]);
    }
    if args.first().is_some_and(|a| a == "duties") {
        return local::run_duties(&args[1..]);
    }
    if args.first().is_some_and(|a| a == "private-step") {
        return fraud::private::run(WalletCore::from_env()?, &args[1..]).await;
    }
    let [att_bin, payer, rest @ ..] = args.as_slice() else {
        bail!("usage: attestation_smoke <attestation.bin> <payer> [<attestation>]");
    };
    let payer: AccountId = payer.trim_start_matches("Public/").parse().map_err(|e| anyhow!("payer: {e:?}"))?;
    let mut w = WalletCore::from_env()?;
    let att = match rest {
        [a] => a.parse().map_err(|e| anyhow!("program: {e:?}"))?,
        [] => deploy(&mut w, "attestation", std::fs::read(att_bin).context("attestation binary")?, payer).await?,
        _ => bail!("give the attestation's address or none"),
    };
    let mut s = Smoke { w, payer, att };
    let (image, immutable) = s.program_header(att).await?;
    println!("attestation {att} image id {} immutable {immutable}", hex::encode(image));

    // A synthetic chain whose tip, after the two headers below, is the wall clock.
    let now_s = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs();
    let blocks = monero_lightclient::difficulty::DIFFICULTY_BLOCKS_COUNT as u64 + 2;
    let cp = devnet::checkpoint_from(now_s - blocks * devnet::BLOCK_TIME);
    let now = now_ms()? - LAG;
    let records: Vec<Vec<u8>> = cp.start(PowMode::Unchecked, now)?.records().into_iter().map(|(k, _)| k).collect();
    let init = AttestationMessage::Initialize { checkpoint: borsh::to_vec(&cp)?, now, pow: PowMode::Unchecked };
    s.send_to("initialize", &init, &records, true).await?;
    let head = s.att_root().await?;
    println!("config {} hash {}", brief(&head), hex::encode(head.config.hash()));

    let mut relay = devnet::Relay::at(&cp);
    let tx = [0x42; 32];
    s.submit_header("header 1", &relay.next(&[])).await?;
    s.submit_header("header 2 (with a transaction)", &relay.next(&[tx])).await?;
    let block = relay.last;

    // Read it as a program would: where it places the transaction, and an
    // `Expect` of the root and the records that placement used.
    let proof = relay.prove_in(&block, &tx).ok_or(anyhow!("no inclusion proof"))?;
    let root = s.root_bytes(att).await?;
    let (place, claims) = s.att_dry(|a| a.verify_inclusion(&tx, &proof)).await?;
    let place = place.map_err(|e| anyhow!("locate: {e:?}"))?;
    println!(
        "the attestation places the transaction at height {} with {} confirmations, from {} records",
        place.height,
        place.confirmations,
        claims.len()
    );
    let keys: Vec<Vec<u8>> = claims.iter().map(|c| c.key.clone()).collect();
    let expect = AttestationMessage::Expect { root, claims };
    s.send_to("expect (a read)", &expect, &keys, false).await?;
    println!("done");
    Ok(())
}

/// The config, briefly.
fn brief(head: &AttestationHead) -> String {
    let c = head.config;
    format!(
        "{{network {:?}, checkpoint {} {}, fork depth {}, retention {}, pow {:?}}}",
        c.network,
        c.checkpoint.height,
        hex::encode(c.checkpoint.hash),
        c.max_fork_depth,
        c.retention,
        c.pow
    )
}

impl Smoke {
    /// The image id and immutability the program loader holds for `program`.
    async fn program_header(&self, program: AccountId) -> Result<([u8; 32], bool)> {
        let view = self
            .w
            .client_owned()
            .get_account_view(Actor::new(program, PROGRAM_LOADER_ACCOUNT_ID))
            .await
            .map_err(|e| anyhow!("{e}"))?
            .ok_or(anyhow!("{program}: not deployed"))?;
        let entry: LoaderEntry = borsh::from_slice(view.data.actor_state(PROGRAM_LOADER_ACCOUNT_ID))?;
        let LoaderEntry::Header(h) = entry else { bail!("{program}: not a program header") };
        let mut image = [0u8; 32];
        for (i, word) in h.image_id.iter().enumerate() {
            image[4 * i..4 * i + 4].copy_from_slice(&word.to_le_bytes());
        }
        Ok((image, h.immutable))
    }

    /// Submit `header` to the attestation, on the records a dry run finds.
    async fn submit_header(&mut self, what: &str, header: &Header) -> Result<()> {
        let now = now_ms()? - LAG;
        let (out, claims) = self
            .att_dry(|a: &mut Attestation| a.submit_header(&header.header, &header.tx_root, header.tx_count, now))
            .await?;
        out.map_err(|e| anyhow!("{what}: refused in the dry run: {e:?}"))?;
        let keys: Vec<Vec<u8>> = claims.iter().map(|c| c.key.clone()).collect();
        self.send_to(what, &header.submit(now, claims), &keys, false).await?;
        Ok(())
    }

    /// Send `message` to the attestation's root, declaring its records
    /// `records` and the payer's actor (signing). `initialize` gives the
    /// root PDA's admission evidence, which only `Initialize` needs: it
    /// creates the root, the root of that transaction, which no seed grant
    /// can reach. The root admits each record it creates or checks by
    /// granting the seed.
    async fn send_to(
        &mut self,
        what: &str,
        message: &impl borsh::BorshSerialize,
        records: &[Vec<u8>],
        initialize: bool,
    ) -> Result<u64> {
        let program = self.att;
        let state = AccountId::for_public_pda(&program, &PdaSeed::new(state_seed()));
        let root = Actor::new(state, program);
        let mut actors = vec![(root, Authority::None), (Actor::new(self.payer, program), Authority::Signer)];
        for key in records {
            let account = AccountId::new(record_account(program.value(), key));
            actors.push((Actor::new(account, program), Authority::None));
        }
        let pda = initialize.then(|| PublicAccountEvidence::Pda { program, seed: PdaSeed::new(state_seed()) });
        let gas = self.submit_with(what, root, message, actors, &[], &[], pda).await?;
        println!("  {} records; exec gas {gas}", records.len());
        Ok(gas)
    }

    /// Send `message` to `root` signed by the payer and `signers`, with key
    /// evidence for the accounts `new` the transaction creates.
    async fn submit(
        &mut self,
        what: &str,
        root: Actor,
        message: &impl borsh::BorshSerialize,
        actors: Vec<(Actor, Authority)>,
        signers: &[AccountId],
        new: &[AccountId],
    ) -> Result<u64> {
        self.submit_with(what, root, message, actors, signers, new, None).await
    }

    #[allow(clippy::too_many_arguments)]
    async fn submit_with(
        &mut self,
        what: &str,
        root: Actor,
        message: &impl borsh::BorshSerialize,
        actors: Vec<(Actor, Authority)>,
        signers: &[AccountId],
        new: &[AccountId],
        pda: Option<PublicAccountEvidence>,
    ) -> Result<u64> {
        let evidence: Vec<PublicAccountEvidence> = pda.into_iter().collect();
        let (success, gas) = self.submit_raw(what, root, message, actors, signers, new, evidence).await?;
        if !success {
            bail!("{what} reverted");
        }
        Ok(gas)
    }

    /// Send `message` to `root`, signed by the payer and `signers`, with key
    /// evidence for the accounts `new` the transaction creates and the
    /// admission evidence `evidence`: whether it succeeded, and its
    /// execution gas.
    #[allow(clippy::too_many_arguments)]
    async fn submit_raw(
        &mut self,
        what: &str,
        root: Actor,
        message: &impl borsh::BorshSerialize,
        actors: Vec<(Actor, Authority)>,
        signers: &[AccountId],
        new: &[AccountId],
        mut evidence: Vec<PublicAccountEvidence>,
    ) -> Result<(bool, u64)> {
        let w = &self.w;
        let mut accounts = vec![self.payer];
        accounts.extend(signers.iter().filter(|a| **a != self.payer));
        let nonces = w.get_accounts_nonces(&accounts).await?;
        let mut keys = Vec::new();
        for (account, nonce) in accounts.iter().zip(&nonces) {
            let secret = w.storage().key_chain().pub_account_secret(*account).ok_or(anyhow!("{account}: no key"))?;
            if new.contains(account) {
                evidence.push(PublicAccountEvidence::Key(initial_key(secret)));
            }
            keys.push(Signer::new(secret, *nonce, KeyType::Schnorr, KeyType::Schnorr));
        }
        let gas_limit = w.config().gas_limit;
        let fee = FeeDeclaration::new(self.payer, gas_limit, 0, max_fee_for(gas_limit));
        let bytes = borsh::to_vec(message)?;
        let nonces = accounts.iter().copied().zip(nonces).collect();
        let tx_message = TxMessage::new(root, bytes.clone(), actors, nonces, Some(fee), evidence);
        let witness = WitnessSet::sign(&tx_message, &w.zone().await?, &keys);
        let tx = PublicTransaction::new(tx_message, witness);
        let client = w.client_owned();
        let hash = client.send_transaction(LeeTransaction::Public(tx)).await.map_err(|e| anyhow!("{what}: {e}"))?;
        for _ in 0..120 {
            if let Some(receipt) = client.get_transaction_receipt(hash).await.map_err(|e| anyhow!("{e}"))? {
                println!(
                    "{what}: {} message bytes, success {}, gas exec {} stor {}",
                    bytes.len(),
                    receipt.success,
                    receipt.fee.gas_exec,
                    receipt.fee.gas_stor
                );
                return Ok((receipt.success, receipt.fee.gas_exec));
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        bail!("{what}: not included")
    }

    /// Dry-run `f` on the attestation's records, fetching them as it asks:
    /// what it returned and the claims a message running it carries.
    async fn att_dry<T>(&self, mut f: impl FnMut(&mut Attestation) -> T) -> Result<(T, Vec<attestation::Claim>)> {
        let head = self.att_root().await?;
        let mut fetched: BTreeMap<Vec<u8>, Option<Vec<u8>>> = BTreeMap::new();
        loop {
            let fetch = |k: &[u8]| fetched.get(k).cloned().ok_or_else(|| k.to_vec());
            match attestation::dry_run(&head, fetch, &mut f) {
                Ok((out, _, claims)) => return Ok((out, claims)),
                Err(RunError::Fetch(key)) => {
                    let value = self.record_bytes(self.att, &key).await?;
                    fetched.insert(key, value);
                }
                Err(e) => bail!("dry run: {e:?}"),
            }
        }
    }

    /// A record of `program`'s, `None` if absent.
    async fn record_bytes(&self, program: AccountId, key: &[u8]) -> Result<Option<Vec<u8>>> {
        let account = AccountId::new(record_account(program.value(), key));
        let view =
            self.w.client_owned().get_account_view(Actor::new(account, program)).await.map_err(|e| anyhow!("{e}"))?;
        let bytes: Option<Vec<u8>> = view.map(|a| a.data.actor_state(program).to_vec());
        Ok(bytes.filter(|b| !b.is_empty()))
    }

    async fn root_bytes(&self, program: AccountId) -> Result<Vec<u8>> {
        let state = AccountId::for_public_pda(&program, &PdaSeed::new(state_seed()));
        let account = self
            .w
            .client_owned()
            .get_account_view(Actor::new(state, program))
            .await
            .map_err(|e| anyhow!("{e}"))?
            .ok_or(anyhow!("no root account"))?;
        Ok(account.data.actor_state(program).to_vec())
    }

    async fn att_root(&self) -> Result<AttestationHead> {
        Ok(borsh::from_slice(&self.root_bytes(self.att).await?)?)
    }
}

fn now_ms() -> Result<u64> {
    Ok(u64::try_from(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_millis())?)
}

async fn deploy(w: &mut Wallet, name: &str, bytecode: Vec<u8>, payer: AccountId) -> Result<AccountId> {
    let segments = risc0_binfmt::ProgramBinary::decode(&bytecode)
        .map_err(|e| anyhow!("invalid program binary: {e}"))?
        .user_elf
        .len()
        .div_ceil(MAX_SEGMENT_DATA_LEN);
    let header = w.create_new_account_public(None).0;
    let segments: Vec<AccountId> =
        std::iter::repeat_with(|| w.create_new_account_public(None).0).take(segments).collect();
    w.store_persistent_data()?;
    let program = ProgramLoader(w).deploy(header, &segments, bytecode, true, Some(payer)).await?;
    println!("deployed {name} at {program} in {} segments", segments.len());
    Ok(program)
}
