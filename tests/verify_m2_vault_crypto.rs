//! Independent C-reference Argon2/libsodium vectors. All fixture data is public synthetic data.
use acpflow::vault::crypto::{self, Sealed, SecretKey};
fn bytes(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0);
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}
const PASSWORD: &str =
    "696e646570656e64656e742d7661756c742d706173737068726173652d303100757466383ae7a798";
const SALT: &str = "000102030405060708090a0b0c0d0e0f";
const EXPECTED_KEK: &str = "30a7d23b170b2be79467ed7419872592f0c1182a8dca6bd5b27d1052d88366d7";
const KEY: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
const NONCE: &str = "000102030405060708090a0b0c0d0e0f1011121314151617";
const PLAIN: &str = "696e646570656e64656e742062696e61727920706c61696e7465787400ff";
const AAD: &str = "7b22666f726d6174223a22616370666c6f772d7661756c742f31222c226b65795f65706f6368223a312c226e616d65223a2244454d4f5f544f4b454e222c227265766973696f6e223a227265766973696f6e2d303031222c227661756c745f75756964223a2273796e7468657469632d7661756c742d303031227d";
const CIPHER: &str =
    "f7ac6b1ae0b7e3ca562a52eea93bc689393e08d591b774850b7f47c23d52c92e26b136096ec16b2c9b2b4ea1f691";
const KDF_CIPHER: &str =
    "460970363e622d2d8e884afff66af7ace7fe211adbde362b5f1003140d4309eeeecd5784f2aeeed819050fee43f2";
const CHANGED_AAD: [&str; 5] = [
    "7b22666f726d6174223a22616370666c6f772d7661756c742f312d6368616e676564222c226b65795f65706f6368223a312c226e616d65223a2244454d4f5f544f4b454e222c227265766973696f6e223a227265766973696f6e2d303031222c227661756c745f75756964223a2273796e7468657469632d7661756c742d303031227d",
    "7b22666f726d6174223a22616370666c6f772d7661756c742f31222c226b65795f65706f6368223a312c226e616d65223a2244454d4f5f544f4b454e222c227265766973696f6e223a227265766973696f6e2d303031222c227661756c745f75756964223a2273796e7468657469632d7661756c742d3030312d6368616e676564227d",
    "7b22666f726d6174223a22616370666c6f772d7661756c742f31222c226b65795f65706f6368223a312c226e616d65223a2244454d4f5f544f4b454e2d6368616e676564222c227265766973696f6e223a227265766973696f6e2d303031222c227661756c745f75756964223a2273796e7468657469632d7661756c742d303031227d",
    "7b22666f726d6174223a22616370666c6f772d7661756c742f31222c226b65795f65706f6368223a312c226e616d65223a2244454d4f5f544f4b454e222c227265766973696f6e223a227265766973696f6e2d3030312d6368616e676564222c227661756c745f75756964223a2273796e7468657469632d7661756c742d303031227d",
    "7b22666f726d6174223a22616370666c6f772d7661756c742f31222c226b65795f65706f6368223a322c226e616d65223a2244454d4f5f544f4b454e222c227265766973696f6e223a227265766973696f6e2d303031222c227661756c745f75756964223a2273796e7468657469632d7661756c742d303031227d",
];

fn sealed(cipher: &str) -> Sealed {
    Sealed {
        nonce: bytes(NONCE).try_into().unwrap(),
        ciphertext: bytes(cipher),
    }
}
fn assert_unavailable<T>(result: Result<T, crypto::Unavailable>) {
    match result {
        Ok(_) => panic!("accepted unauthenticated input"),
        Err(e) => {
            assert_eq!(e.to_string(), "vault cryptography unavailable");
            assert_eq!(format!("{e:?}"), "Unavailable");
        }
    }
}
#[test]
fn independent_argon2id_matches_c_reference_via_external_key_confirmation() {
    assert_eq!(
        (crypto::MEMORY_KIB, crypto::ITERATIONS, crypto::LANES),
        (65536, 3, 4)
    );
    let salt: [u8; 16] = bytes(SALT).try_into().unwrap();
    let key = SecretKey::derive(&bytes(PASSWORD), &salt).unwrap();
    let imported = SecretKey::import(&bytes(EXPECTED_KEK)).unwrap();
    let reference = sealed(KDF_CIPHER);
    assert_eq!(
        &*crypto::open(&key, &reference, &bytes(AAD)).unwrap(),
        &bytes(PLAIN)
    );
    assert_eq!(
        &*crypto::open(&imported, &reference, &bytes(AAD)).unwrap(),
        &bytes(PLAIN)
    );
    let repeat = SecretKey::derive(&bytes(PASSWORD), &salt).unwrap();
    assert_eq!(
        &*crypto::open(&repeat, &reference, &bytes(AAD)).unwrap(),
        &bytes(PLAIN)
    );
    let wrong = SecretKey::derive(b"different-public-synthetic-password", &salt).unwrap();
    assert_unavailable(crypto::open(&wrong, &reference, &bytes(AAD)));
    let mut changed = salt;
    changed[0] ^= 1;
    let wrong_salt = SecretKey::derive(&bytes(PASSWORD), &changed).unwrap();
    assert_unavailable(crypto::open(&wrong_salt, &reference, &bytes(AAD)));
}
#[test]
fn independent_libsodium_golden_and_five_aad_dimensions_authenticate() {
    let key = SecretKey::import(&bytes(KEY)).unwrap();
    let reference = sealed(CIPHER);
    assert_eq!(
        &*crypto::open(&key, &reference, &bytes(AAD)).unwrap(),
        &bytes(PLAIN)
    );
    for aad in CHANGED_AAD {
        assert_unavailable(crypto::open(&key, &reference, &bytes(aad)));
    }
    let mut raw = bytes(KEY);
    raw[0] ^= 1;
    assert_unavailable(crypto::open(
        &SecretKey::import(&raw).unwrap(),
        &reference,
        &bytes(AAD),
    ));
    let mut bad = reference.clone();
    bad.nonce[0] ^= 1;
    assert_unavailable(crypto::open(&key, &bad, &bytes(AAD)));
    for at in [
        0,
        reference.ciphertext.len() - 17,
        reference.ciphertext.len() - 16,
        reference.ciphertext.len() - 1,
    ] {
        let mut bad = reference.clone();
        bad.ciphertext[at] ^= 1;
        assert_unavailable(crypto::open(&key, &bad, &bytes(AAD)));
    }
    for len in [0, 1, 15, reference.ciphertext.len() - 1] {
        let mut bad = reference.clone();
        bad.ciphertext.truncate(len);
        assert_unavailable(crypto::open(&key, &bad, &bytes(AAD)));
    }
}
#[test]
fn independent_random_nonce_seal_is_exported_for_external_c_verification() {
    let key = SecretKey::import(&bytes(KEY)).unwrap();
    let one = crypto::seal(&key, &bytes(PLAIN), &bytes(AAD)).unwrap();
    let two = crypto::seal(&key, &bytes(PLAIN), &bytes(AAD)).unwrap();
    assert_eq!(one.ciphertext.len(), bytes(PLAIN).len() + 16);
    assert_ne!(one.nonce, two.nonce); // wiring check, not a statistical RNG proof
    for sealed in [&one, &two] {
        assert_eq!(
            &*crypto::open(&key, sealed, &bytes(AAD)).unwrap(),
            &bytes(PLAIN)
        );
    }
    if let Some(path) = std::env::var_os("ACPFLOW_INDEPENDENT_CRYPTO_SEAL_EXPORT") {
        std::fs::write(path, serde_json::to_vec(&vec![one, two]).unwrap()).unwrap();
    }
    let generated = SecretKey::generate().unwrap();
    let s = crypto::seal(
        &generated,
        b"public synthetic generated-key roundtrip",
        b"opaque",
    )
    .unwrap();
    assert_eq!(
        &*crypto::open(&generated, &s, b"opaque").unwrap(),
        b"public synthetic generated-key roundtrip"
    );
    assert_eq!(crypto::salt().unwrap().len(), 16);
}
#[test]
fn independent_lengths_and_unknown_wire_fail_without_partial_plaintext() {
    for len in [0, 1, 31, 33, 65536] {
        assert_unavailable(SecretKey::import(&vec![0; len]));
    }
    let key = SecretKey::import(&bytes(KEY)).unwrap();
    let salt: [u8; 16] = bytes(SALT).try_into().unwrap();
    assert_unavailable(SecretKey::derive(&vec![0; 65537], &salt));
    let limit = vec![42; 65520];
    let aad = vec![43; 65536];
    let good = crypto::seal(&key, &limit, &aad).unwrap();
    assert_eq!(good.ciphertext.len(), 65536);
    assert_eq!(&*crypto::open(&key, &good, &aad).unwrap(), &limit);
    assert_unavailable(crypto::seal(&key, &vec![0; 65521], b""));
    assert_unavailable(crypto::seal(&key, b"", &vec![0; 65537]));
    assert_unavailable(crypto::open(&key, &good, &vec![0; 65537]));
    let mut long = good;
    long.ciphertext.push(0);
    assert_unavailable(crypto::open(&key, &long, b""));
    let empty = crypto::seal(&key, b"", b"").unwrap();
    assert_eq!(empty.ciphertext.len(), 16);
    assert!(crypto::open(&key, &empty, b"").unwrap().is_empty());
    let base = serde_json::to_value(sealed(CIPHER)).unwrap();
    for n in [0, 23, 25] {
        let mut bad = base.clone();
        bad["nonce"] = serde_json::json!(vec![0; n]);
        assert!(serde_json::from_value::<Sealed>(bad).is_err());
    }
    let mut unknown = base.clone();
    unknown["unexpected"] = serde_json::json!("synthetic value");
    assert!(serde_json::from_value::<Sealed>(unknown).is_err());
    let mut missing = base;
    missing.as_object_mut().unwrap().remove("ciphertext");
    assert!(serde_json::from_value::<Sealed>(missing).is_err());
}
#[test]
fn independent_debug_is_opaque_and_errors_cannot_embed_fixture_values() {
    let key = SecretKey::import(&bytes(KEY)).unwrap();
    assert_eq!(format!("{key:?}"), "SecretKey([REDACTED])");
    let sealed = sealed(CIPHER);
    let debug = format!("{sealed:?}");
    assert!(!debug.contains(CIPHER));
    assert!(!debug.contains(NONCE));
    assert!(!debug.contains(PLAIN));
    assert!(debug.contains("ciphertext_bytes"));
    assert_unavailable(crypto::open(&key, &sealed, b"wrong aad"));
}
