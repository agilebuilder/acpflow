//! Independent keyring codec checks with public synthetic keys and values only.
use acpflow::vault::{
    crypto::{self, SecretKey, Unavailable},
    keyring::Keyring,
};
use serde_json::{Value, json};
use std::sync::OnceLock;

const VAULT: &str = "9b7342d1-c046-4a5c-8834-81a07dadc9a1";
const OTHER_VAULT: &str = "a17342d1-c046-4a5c-8834-81a07dadc9a1";
const REVISION: &str = "ab2542d1-c046-4a5c-8834-81a07dadc9a1";
const OTHER_REVISION: &str = "bb2542d1-c046-4a5c-8834-81a07dadc9a1";
const PASSWORD: &[u8] = b"public-synthetic-password-marker";
const VALUE: &str = "public-synthetic-secret-value-marker";

fn denied<T>(result: Result<T, Unavailable>) {
    match result {
        Ok(_) => panic!("invalid codec input was accepted"),
        Err(error) => {
            assert_eq!(error.to_string(), "vault cryptography unavailable");
            assert_eq!(format!("{error:?}"), "Unavailable");
        }
    }
}
fn header(vault: &str, generation: u64) -> Value {
    json!({
        "format": 1, "vault_id": vault, "generation": generation,
        "salt": vec![7u8; 16],
        "kdf": { "algorithm": "argon2id", "version": 19, "memory_kib": 65536,
            "iterations": 3, "lanes": 4, "output_bytes": 32 }
    })
}
fn payload(entries: &[(u64, u8)]) -> Vec<u8> {
    let mut bytes = vec![entries.len() as u8];
    for (epoch, marker) in entries {
        bytes.extend_from_slice(&epoch.to_be_bytes());
        bytes.extend_from_slice(&[*marker; 32]);
    }
    bytes
}
fn fixture(vault: &str, generation: u64, bytes: &[u8]) -> Vec<u8> {
    static KEK: OnceLock<SecretKey> = OnceLock::new();
    let kek = KEK.get_or_init(|| SecretKey::derive(PASSWORD, &[7; 16]).unwrap());
    let header = header(vault, generation);
    let aad = serde_json::to_vec(&("acpflow/vault/keyring", &header)).unwrap();
    let sealed = crypto::seal(kek, bytes, &aad).unwrap();
    serde_json::to_vec(&json!({"header": header, "sealed": sealed})).unwrap()
}
fn imported(vault: &str, generation: u64, entries: &[(u64, u8)]) -> Keyring {
    Keyring::decode(&fixture(vault, generation, &payload(entries)), PASSWORD).unwrap()
}
fn bytes(value: &Value) -> Vec<u8> {
    serde_json::to_vec(value).unwrap()
}
fn value_aad(vault: &str, name: &str, revision: &str, epoch: u64) -> Vec<u8> {
    serde_json::to_vec(&("acpflow/vault/value", 1, vault, name, revision, epoch)).unwrap()
}

#[test]
fn independent_external_authenticated_document_and_value_interchange() {
    let ring = imported(VAULT, 23, &[(5, 49)]);
    assert_eq!(ring.vault_id(), VAULT);
    assert_eq!(ring.generation(), 23);
    assert_eq!(ring.epochs().collect::<Vec<_>>(), [5]);
    let master = SecretKey::import(&[49; 32]).unwrap();
    let sealed = ring.seal_value("AUTH_TOKEN", REVISION, 5, VALUE).unwrap();
    let opened = crypto::open(
        &master,
        &sealed,
        &value_aad(VAULT, "AUTH_TOKEN", REVISION, 5),
    )
    .unwrap();
    assert!(opened.as_slice() == VALUE.as_bytes());
    let external = crypto::seal(
        &master,
        VALUE.as_bytes(),
        &value_aad(VAULT, "AUTH_TOKEN", REVISION, 5),
    )
    .unwrap();
    assert!(
        ring.open_value("AUTH_TOKEN", REVISION, 5, &external)
            .unwrap()
            .as_slice()
            == VALUE.as_bytes()
    );
}

#[test]
fn independent_strict_fields_fixed_parameters_and_bounded_document() {
    let encoded = fixture(VAULT, 1, &payload(&[(1, 49)]));
    let original: Value = serde_json::from_slice(&encoded).unwrap();
    for pointer in ["", "/header", "/header/kdf", "/sealed"] {
        let mut changed = original.clone();
        changed
            .pointer_mut(pointer)
            .unwrap()
            .as_object_mut()
            .unwrap()
            .insert("unknown".into(), json!(true));
        denied(Keyring::decode(&bytes(&changed), PASSWORD));
    }
    for (pointer, value) in [
        ("/header/format", json!(2)),
        ("/header/generation", json!(0)),
        (
            "/header/vault_id",
            json!("00000000-0000-0000-0000-000000000000"),
        ),
        ("/header/vault_id", json!(VAULT.to_uppercase())),
        ("/header/kdf/algorithm", json!("argon2i")),
        ("/header/kdf/version", json!(16)),
        ("/header/kdf/memory_kib", json!(u64::MAX)),
        ("/header/kdf/iterations", json!(4)),
        ("/header/kdf/lanes", json!(1)),
        ("/header/kdf/output_bytes", json!(64)),
    ] {
        let mut changed = original.clone();
        *changed.pointer_mut(pointer).unwrap() = value;
        denied(Keyring::decode(&bytes(&changed), PASSWORD));
    }
    let text = String::from_utf8(encoded).unwrap();
    let duplicate_header = text.replacen("\"format\":1", "\"format\":1,\"format\":1", 1);
    assert_ne!(duplicate_header, text);
    denied(Keyring::decode(duplicate_header.as_bytes(), PASSWORD));
    let duplicate_top = format!("{{\"header\":{},{}", original["header"], &text[1..]);
    denied(Keyring::decode(duplicate_top.as_bytes(), PASSWORD));
    for field in ["header", "sealed"] {
        let mut changed = original.clone();
        changed.as_object_mut().unwrap().remove(field);
        denied(Keyring::decode(&bytes(&changed), PASSWORD));
    }
    denied(Keyring::decode(&vec![b' '; 65537], PASSWORD));
    denied(Keyring::decode(b"{} trailing", PASSWORD));
    denied(Keyring::new("not-an-id"));
}

#[test]
fn independent_header_authentication_and_uniform_password_failure() {
    let encoded = fixture(VAULT, 12, &payload(&[(1, 49)]));
    let original: Value = serde_json::from_slice(&encoded).unwrap();
    for (pointer, value) in [
        ("/header/vault_id", json!(OTHER_VAULT)),
        ("/header/generation", json!(13)),
        ("/header/salt/0", json!(9)),
        (
            "/sealed/nonce/0",
            json!((original["sealed"]["nonce"][0].as_u64().unwrap() + 1) % 256),
        ),
        (
            "/sealed/ciphertext/0",
            json!((original["sealed"]["ciphertext"][0].as_u64().unwrap() + 1) % 256),
        ),
    ] {
        let mut changed = original.clone();
        *changed.pointer_mut(pointer).unwrap() = value;
        denied(Keyring::decode(&bytes(&changed), PASSWORD));
    }
    denied(Keyring::decode(&encoded, b"public-wrong-password-marker"));
    denied(Keyring::decode(&encoded, &vec![b'x'; 65537]));
}

#[test]
fn independent_authenticated_malformed_payload_is_rejected() {
    let valid = payload(&[(1, 49)]);
    let mut trailing = valid.clone();
    trailing.push(0);
    for malformed in [
        Vec::new(),
        vec![0],
        payload(&[(1, 49), (2, 50), (3, 51)]),
        valid[..valid.len() - 1].to_vec(),
        trailing,
        payload(&[(0, 49)]),
        payload(&[(2, 49), (1, 50)]),
        payload(&[(1, 49), (1, 50)]),
    ] {
        // These inputs have a valid AEAD tag, so payload validation is exercised.
        denied(Keyring::decode(&fixture(VAULT, 1, &malformed), PASSWORD));
    }
}

#[test]
fn independent_aad_rejects_cross_dimension_transplants() {
    // Deliberately identical public keys isolate epoch/vault AAD from key changes.
    let ring = imported(VAULT, 1, &[(1, 49), (2, 49)]);
    let other_vault = imported(OTHER_VAULT, 1, &[(1, 49), (2, 49)]);
    let sealed = ring.seal_value("TOKEN", REVISION, 1, VALUE).unwrap();
    denied(ring.open_value("OTHER", REVISION, 1, &sealed));
    denied(ring.open_value("TOKEN", OTHER_REVISION, 1, &sealed));
    denied(ring.open_value("TOKEN", REVISION, 2, &sealed));
    denied(other_vault.open_value("TOKEN", REVISION, 1, &sealed));
    let master = SecretKey::import(&[49; 32]).unwrap();
    for aad in [
        serde_json::to_vec(&("other-domain", 1, VAULT, "TOKEN", REVISION, 1)).unwrap(),
        serde_json::to_vec(&("acpflow/vault/value", 2, VAULT, "TOKEN", REVISION, 1)).unwrap(),
    ] {
        let foreign = crypto::seal(&master, VALUE.as_bytes(), &aad).unwrap();
        denied(ring.open_value("TOKEN", REVISION, 1, &foreign));
    }
    let mut damaged = sealed;
    let last = damaged.ciphertext.len() - 1;
    damaged.ciphertext[last] ^= 1;
    denied(ring.open_value("TOKEN", REVISION, 1, &damaged));
}

#[test]
fn independent_epoch_limits_rewrap_and_generation_overflow() {
    let mut ring = imported(VAULT, 1, &[(4, 49)]);
    let old = ring.seal_value("TOKEN", REVISION, 4, VALUE).unwrap();
    for epoch in [0, 3, 4] {
        denied(ring.add_epoch(epoch));
    }
    assert_eq!(ring.generation(), 1);
    assert_eq!(ring.epochs().collect::<Vec<_>>(), [4]);
    ring.add_epoch(5).unwrap();
    assert_eq!(ring.generation(), 2);
    denied(ring.add_epoch(6));
    denied(ring.remove_epoch(5));
    denied(ring.remove_epoch(99));
    let opened = ring.open_value("TOKEN", REVISION, 4, &old).unwrap();
    let rewrapped = ring
        .seal_value("TOKEN", REVISION, 5, std::str::from_utf8(&opened).unwrap())
        .unwrap();
    assert!(
        ring.open_value("TOKEN", REVISION, 5, &rewrapped)
            .unwrap()
            .as_slice()
            == VALUE.as_bytes()
    );
    ring.remove_epoch(4).unwrap();
    assert_eq!(ring.generation(), 3);
    assert_eq!(ring.epochs().collect::<Vec<_>>(), [5]);
    denied(ring.open_value("TOKEN", REVISION, 4, &old));
    assert!(
        ring.open_value("TOKEN", REVISION, 5, &rewrapped)
            .unwrap()
            .as_slice()
            == VALUE.as_bytes()
    );
    denied(ring.remove_epoch(5));
    for entries in [vec![(1, 49)], vec![(1, 49), (2, 50)]] {
        let mut overflow = imported(VAULT, u64::MAX, &entries);
        if entries.len() == 1 {
            denied(overflow.add_epoch(2));
        } else {
            denied(overflow.remove_epoch(1));
        }
        assert_eq!(overflow.generation(), u64::MAX);
        assert_eq!(
            overflow.epochs().collect::<Vec<_>>(),
            entries.iter().map(|e| e.0).collect::<Vec<_>>()
        );
    }
}

#[test]
fn independent_repeated_encoding_and_password_rewrap_preserve_data_key() {
    let ring = imported(VAULT, 6, &[(1, 49)]);
    let first = ring.encode(PASSWORD).unwrap();
    let second = ring.encode(PASSWORD).unwrap();
    let a: Value = serde_json::from_slice(&first).unwrap();
    let b: Value = serde_json::from_slice(&second).unwrap();
    assert_ne!(a["header"]["salt"], b["header"]["salt"]);
    assert_ne!(a["sealed"]["nonce"], b["sealed"]["nonce"]);
    let sealed = ring.seal_value("TOKEN", REVISION, 1, VALUE).unwrap();
    let next = ring.encode(b"public-next-password-marker").unwrap();
    let reopened = Keyring::decode(&next, b"public-next-password-marker").unwrap();
    assert_eq!(reopened.generation(), 6);
    assert!(
        reopened
            .open_value("TOKEN", REVISION, 1, &sealed)
            .unwrap()
            .as_slice()
            == VALUE.as_bytes()
    );
    denied(Keyring::decode(&next, PASSWORD));
    let text = String::from_utf8(first).unwrap();
    assert!(!text.contains(std::str::from_utf8(PASSWORD).unwrap()));
    assert!(!text.contains(VALUE));
    assert!(!text.contains(&serde_json::to_string(&vec![49u8; 32]).unwrap()));
    assert_eq!(a.as_object().unwrap().len(), 2);
    assert_eq!(a["sealed"].as_object().unwrap().len(), 2);
    assert_eq!(format!("{ring:?}"), "Keyring([REDACTED])");
}

#[test]
fn independent_name_unicode_character_and_byte_boundaries() {
    let ring = imported(VAULT, 1, &[(1, 49)]);
    for valid in ["1_NAME".to_string(), "n".repeat(128)] {
        let sealed = ring.seal_value(&valid, REVISION, 1, VALUE).unwrap();
        assert!(ring.open_value(&valid, REVISION, 1, &sealed).is_ok());
    }
    for invalid in [
        "".to_string(),
        "n".repeat(129),
        "BAD-NAME".into(),
        "NAME\0".into(),
        "\u{e9}".into(),
    ] {
        denied(ring.seal_value(&invalid, REVISION, 1, VALUE));
    }
    for invalid in ["not-an-id", "00000000-0000-0000-0000-000000000000"] {
        denied(ring.seal_value("TOKEN", invalid, 1, VALUE));
    }
    denied(ring.seal_value("TOKEN", REVISION, 99, VALUE));
    denied(ring.seal_value("TOKEN", REVISION, 1, &"\u{1f642}".repeat(7)));
    for value in ["\u{1f642}".repeat(8), "x".repeat(16384)] {
        let sealed = ring.seal_value("TOKEN", REVISION, 1, &value).unwrap();
        assert!(
            ring.open_value("TOKEN", REVISION, 1, &sealed)
                .unwrap()
                .as_slice()
                == value.as_bytes()
        );
    }
    denied(ring.seal_value("TOKEN", REVISION, 1, &"x".repeat(16385)));
    let master = SecretKey::import(&[49; 32]).unwrap();
    for invalid in [vec![b'x'; 7], vec![b'x'; 16385], vec![255; 8]] {
        let sealed =
            crypto::seal(&master, &invalid, &value_aad(VAULT, "TOKEN", REVISION, 1)).unwrap();
        denied(ring.open_value("TOKEN", REVISION, 1, &sealed));
    }
}
