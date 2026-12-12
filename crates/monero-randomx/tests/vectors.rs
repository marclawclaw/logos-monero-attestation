//! RandomX's own test vectors (`RandomX/src/tests/tests.cpp`), run through
//! the step machine.

use std::sync::OnceLock;

use monero_randomx::{cache, hash, machine, memory::word, Cache, FullMemory, Memory, Region};

fn test_key_000() -> &'static Cache {
    static CACHE: OnceLock<Cache> = OnceLock::new();
    CACHE.get_or_init(|| cache(b"test key 000").unwrap().0)
}

fn test_key_001() -> &'static Cache {
    static CACHE: OnceLock<Cache> = OnceLock::new();
    CACHE.get_or_init(|| cache(b"test key 001").unwrap().0)
}

fn check(c: &Cache, input: &[u8], want: &str) {
    assert_eq!(hex::encode(hash(c, input).0), want);
}

#[test]
fn cache_initialization() {
    let c = test_key_000();
    let word_at = |i: usize| u64::from_le_bytes(c.memory[8 * i..8 * i + 8].try_into().unwrap());
    assert_eq!(word_at(0), 0x191e0e1d23c02186);
    assert_eq!(word_at(1568413), 0xf1b62fe6210bf8b1);
    assert_eq!(word_at(33554431), 0x1f47f056d05cd99b);
}

#[test]
fn dataset_items() {
    let c = test_key_000();
    let mut mem = monero_randomx::LightMemory::new(&c.memory);
    for (item, want) in [
        (0, 0x680588a85ae222db),
        (10000000, 0x7943a1f6186ffb72),
        (20000000, 0x9035244d718095e1),
        (30000000, 0x145a5091f7853099),
    ] {
        assert_eq!(machine::dataset_item(&mut mem, &c.programs, item)[0], want, "item {item}");
    }
}

#[test]
fn hash_1a() {
    check(test_key_000(), b"This is a test", "639183aae1bf4c9a35884cb46b09cad9175f04efd7684e7262a0ac1c2f0b4e3f");
}

#[test]
fn hash_1b() {
    check(
        test_key_000(),
        b"Lorem ipsum dolor sit amet",
        "300a0adb47603dedb42228ccb2b211104f4da45af709cd7547cd049e9489c969",
    );
}

#[test]
fn hash_1c() {
    check(
        test_key_000(),
        b"sed do eiusmod tempor incididunt ut labore et dolore magna aliqua",
        "c36d4ed4191e617309867ed66a443be4075014e2b061bcdaf9ce7b721d2b77a8",
    );
}

#[test]
fn hash_1d() {
    check(
        test_key_001(),
        b"sed do eiusmod tempor incididunt ut labore et dolore magna aliqua",
        "e9ff4503201c0c2cca26d285c93ae883f9b1d30c9eb240b820756f2d5a7905fc",
    );
}

#[test]
fn hash_1e() {
    let input = hex::decode("0b0b98bea7e805e0010a2126d287a2a0cc833d312cb786385a7c2f9de69d25537f584a9bc9977b00000000666fd8753bf61a8631f12984e3fd44f4014eca629276817b56f32e9b68bd82f416").unwrap();
    check(test_key_001(), &input, "c56414121acda1713c2f2a819d8ae38aed7c80c35c2a769298d34f03833cd5f1");
}

#[test]
fn hash_1f_isub_r_edge_case() {
    // A 31-byte key: the reference test drops the array's last byte.
    let key = [
        0x77, 0x97, 0x37, 0x3e, 0xa4, 0x63, 0x31, 0x94, 0x64, 0x0b, 0xf8, 0xd8, 0xc3, 0xb6, 0x67, 0x24, 0xd6, 0xaa,
        0x7b, 0xd2, 0xdc, 0x20, 0xe0, 0x09, 0xdf, 0x2f, 0x8f, 0x17, 0x10, 0xab, 0xe8,
    ];
    let (c, _) = cache(&key).unwrap();
    let input = hex::decode("1010e1eaf8cf067b37b5f0ee031ab23ed1755e090a3af4415830145853e2be3e1f6821fed84dae58d00e00da5214d6c1f2d0622e0abd51f9373d04e0b0f8e6d6514d90689721c4aac5a9bb0d").unwrap();
    check(&c, &input, "78af2a1864c42abce36d2e8983e13df99b2af0ce1362999af09fab004d4435a8");
}

#[test]
fn keys_over_60_bytes_are_refused() {
    assert!(monero_randomx::State::cache(&[0; 61]).is_none());
    assert!(monero_randomx::State::cache(&[0; 60]).is_some());
}

#[test]
fn halted_states_step_to_themselves() {
    let c = test_key_000();
    let mut state = monero_randomx::State::hash(c.programs.clone(), b"This is a test");
    let mut mem = monero_randomx::LightMemory::new(&c.memory);
    monero_randomx::run(&mut state, &mut mem);
    let halted = state.clone();
    monero_randomx::step(&mut state, &mut mem);
    assert_eq!(state, halted);
    // A full memory works for the hash part too.
    let mut full = FullMemory::new();
    full.cache.copy_from_slice(&c.memory);
    let mut again = monero_randomx::State::hash(c.programs.clone(), b"This is a test");
    monero_randomx::run(&mut again, &mut full);
    assert_eq!(again.result(), state.result());
    assert_eq!(word(&full.read(Region::Scratchpad, 0), 0), word(&mem.read(Region::Scratchpad, 0), 0));
}

#[test]
fn a_state_survives_borsh_mid_run() {
    use borsh::BorshDeserialize;
    let c = test_key_000();
    let mut state = monero_randomx::State::hash(c.programs.clone(), b"This is a test");
    let mut mem = monero_randomx::LightMemory::new(&c.memory);
    // Stop inside the first program's loop, then go on from a decoded copy.
    for _ in 0..100_000 {
        monero_randomx::step(&mut state, &mut mem);
    }
    assert_eq!(state.phase, monero_randomx::Phase::Instruction);
    let bytes = borsh::to_vec(&state).unwrap();
    let mut copy = monero_randomx::State::try_from_slice(&bytes).unwrap();
    assert_eq!(copy, state);
    monero_randomx::run(&mut copy, &mut mem);
    assert_eq!(hex::encode(copy.result().unwrap()), "639183aae1bf4c9a35884cb46b09cad9175f04efd7684e7262a0ac1c2f0b4e3f");
}

#[test]
fn empty_input() {
    // From the reference C library (randomx_calculate_hash with size 0);
    // randomx-rs refuses empty inputs, so the cross-check cannot cover it.
    check(test_key_000(), b"", "7bfae546a780892da6142b5b1316ac1d97c091ef529e66ab49a37867a984f0f5");
}
