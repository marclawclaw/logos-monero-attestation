# The Monero state attestation LEZ program, against LEZ v0.4.1 and SPEL
# v0.8.1. See the README at the repository's root.
#
#   make guest            build the guest locally (risc0 toolchain, no Docker)
#   make idl              attestation-idl.json, with SPEL's `spel generate-idl`
#   make smoke PAYER=..   deploy to the sequencer and drive it (Unchecked)
#   make fraud PAYER=..   the same in FraudProof mode, with RandomX disputes
#   make program-id       the guest's ImageID
#
# LEE_WALLET_HOME_DIR names the wallet; the sequencer is the wallet's.

SHELL := /bin/bash
SPEL ?= spel
ATTESTATION := target/riscv-guest/monero-attestation-methods/monero-attestation-guest/riscv32im-risc0-zkvm-elf/release/attestation.bin
# Set PROGRAM to the attestation's address from an earlier deploy to reuse it.
PROGRAM ?=

.PHONY: guest idl smoke fraud program-id

guest:
	cargo build --release -p monero-attestation-methods
	@ls -l $(ATTESTATION)

idl:
	cd .. && $(SPEL) generate-idl monero_attestation_types --message AttestationMessage > program/attestation-idl.json

smoke: guest
	@test -n "$(PAYER)" || { echo "PAYER=<funded public account of the wallet> is required"; exit 1; }
	cargo run --release -p monero-attestation-smoke -- $(ATTESTATION) $(PAYER) $(PROGRAM)

fraud: guest
	@test -n "$(PAYER)" || { echo "PAYER=<funded public account of the wallet> is required"; exit 1; }
	cargo run --release -p monero-attestation-smoke -- fraud $(ATTESTATION) $(PAYER) $(PROGRAM)

program-id: guest
	$(SPEL) program-id $(ATTESTATION)
