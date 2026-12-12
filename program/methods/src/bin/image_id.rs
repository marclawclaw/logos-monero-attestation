//! Print the attestation guest's image id, as hex of its eight
//! little-endian words (as LEZ's program loader and the smoke print it).

fn main() {
    let id: String = monero_attestation_methods::ATTESTATION_ID
        .iter()
        .flat_map(|w| w.to_le_bytes())
        .map(|b| format!("{b:02x}"))
        .collect();
    println!("{id}");
}
