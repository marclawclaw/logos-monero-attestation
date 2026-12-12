//! Builds the attestation guest with risc0's toolchain on this machine, or,
//! with `RISC0_USE_DOCKER` set, in risc0's pinned Docker image from the
//! repository root: the reproducible build, whose image id does not depend
//! on the machine or the checkout's path. That is the build
//! `monero_attestation_module` ships the image id of (CI's `guest-docker`).

use std::{collections::HashMap, path::PathBuf};

use risc0_build::{DockerOptionsBuilder, GuestOptionsBuilder};

fn main() {
    println!("cargo:rerun-if-env-changed=RISC0_USE_DOCKER");
    let mut options = HashMap::new();
    if std::env::var_os("RISC0_USE_DOCKER").is_some() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let docker = DockerOptionsBuilder::default().root_dir(root).build().expect("docker options");
        let guest = GuestOptionsBuilder::default().use_docker(docker).build().expect("guest options");
        options.insert("monero-attestation-guest", guest);
    }
    risc0_build::embed_methods_with_options(options);
}
