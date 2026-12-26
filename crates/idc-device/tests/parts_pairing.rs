//! Pairing: sha256, the digests of the Python service, the identity file and the server list.

use std::fs;

use idc_device::pairing::{
    digest, hex, is_lower_hex, is_uuid, parse_identity, payload, prepare_with, server_origins,
    sha256, sha256_hex, show_code, validate_service, FixedRandom, Identity, CODE_DOMAIN,
    CREDENTIAL_DOMAIN,
};

const CREDENTIAL: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const CODE: &str = "fedcba9876543210fedcba9876543210";

/// The reference values are taken from python3 -c "import hashlib; ...".
#[test]
fn sha256_matches_the_reference_vectors() {
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        sha256_hex(b"the quick brown fox jumps over the lazy dog"),
        "05c6e08f1d9fdafa03147fcb8f82f124c76d2f70e3d989dc8aadb5e7d7450bec"
    );
    assert_eq!(
        sha256_hex(&vec![b'a'; 1_000_000]),
        "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
    );
    assert_eq!(sha256(b"abc").len(), 32);
}

#[test]
fn digests_match_the_python_service() {
    // python3: hashlib.sha256(("kassentra-device-v1:"+credential).encode()).hexdigest()
    assert_eq!(
        digest(CREDENTIAL_DOMAIN, CREDENTIAL),
        "9528a0576cdd2827d9dbbb0cec0140ddda7409922f61c389d8b3d3ff24bc82d7"
    );
    // python3: hashlib.sha256(("kassentra-pairing-v1:"+code).encode()).hexdigest()
    assert_eq!(
        digest(CODE_DOMAIN, CODE),
        "ef238c82e0bd4395706cb6b0d8e57f446b91124a27b5e2b6640d6ba15d4173ed"
    );
}

#[test]
fn the_payload_has_only_the_digests() {
    let identity = Identity {
        device_id: "0189d6a0-1b2c-4d3e-8f90-0123456789ab".to_string(),
        credential: CREDENTIAL.to_string(),
        code: CODE.to_string(),
    };
    let body = payload(&identity);
    let object = body.as_object().expect("object");
    assert_eq!(object.len(), 3);
    assert_eq!(object["device_id"], identity.device_id.as_str());
    assert_eq!(
        object["credential_digest"],
        digest(CREDENTIAL_DOMAIN, &identity.credential).as_str()
    );
    assert_eq!(
        object["code_digest"],
        digest(CODE_DOMAIN, &identity.code).as_str()
    );
    // The secrets are not in the request.
    let text = body.to_string();
    assert!(!text.contains(CREDENTIAL));
    assert!(!text.contains(CODE));
}

#[test]
fn prepare_and_load_round_trip() {
    let dir = std::env::temp_dir().join("idc-pairing-round-trip");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("temp dir");
    let path = dir.join("identity.json");
    let mut rng = FixedRandom {
        bytes: (0u8..64).collect(),
        position: 0,
    };
    let identity = prepare_with(&path, &mut rng).expect("prepare");
    assert!(is_uuid(&identity.device_id), "{}", identity.device_id);
    assert_eq!(identity.credential.len(), 64);
    assert_eq!(identity.code.len(), 32);
    assert!(is_lower_hex(&identity.credential, 64));
    assert!(is_lower_hex(&identity.code, 32));
    // The uuid has the version 4 and the variant bits.
    assert_eq!(&identity.device_id[14..15], "4");
    let loaded = idc_device::pairing::load(&path).expect("load");
    assert_eq!(loaded, identity);
    // The file is private (0600) and contains the three fields.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&path).expect("metadata").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "mode {mode:o}");
    }
    let raw = fs::read_to_string(&path).expect("read");
    assert!(raw.starts_with('{') && raw.ends_with('}'));
    assert_eq!(raw.matches(":").count(), 3);
    assert!(raw.contains(&format!("\"device_id\":\"{}\"", identity.device_id)));
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn prepare_does_not_overwrite_an_existing_file() {
    let dir = std::env::temp_dir().join("idc-pairing-exclusive");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("temp dir");
    let path = dir.join("identity.json");
    let mut rng = FixedRandom {
        bytes: (0u8..64).collect(),
        position: 0,
    };
    prepare_with(&path, &mut rng).expect("prepare");
    let mut rng2 = FixedRandom {
        bytes: (0u8..64).collect(),
        position: 0,
    };
    assert!(prepare_with(&path, &mut rng2).is_err());
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn the_identity_format_is_checked() {
    let good = format!(
        "{{\"device_id\": \"0189d6a0-1b2c-4d3e-8f90-0123456789ab\", \"credential\": \"{CREDENTIAL}\", \"code\": \"{CODE}\"}}"
    );
    assert!(parse_identity(good.as_bytes()).is_ok());
    // A missing field.
    let short = format!(
        "{{\"device_id\": \"0189d6a0-1b2c-4d3e-8f90-0123456789ab\", \"credential\": \"{CREDENTIAL}\"}}"
    );
    assert!(parse_identity(short.as_bytes()).is_err());
    // An extra field.
    let extra = format!(
        "{{\"device_id\": \"0189d6a0-1b2c-4d3e-8f90-0123456789ab\", \"credential\": \"{CREDENTIAL}\", \"code\": \"{CODE}\", \"extra\": 1}}"
    );
    assert!(parse_identity(extra.as_bytes()).is_err());
    // A short credential.
    let short_credential = format!(
        "{{\"device_id\": \"0189d6a0-1b2c-4d3e-8f90-0123456789ab\", \"credential\": \"0123\", \"code\": \"{CODE}\"}}"
    );
    assert!(parse_identity(short_credential.as_bytes()).is_err());
    // A bad device id.
    let bad_id = format!(
        "{{\"device_id\": \"not-a-uuid\", \"credential\": \"{CREDENTIAL}\", \"code\": \"{CODE}\"}}"
    );
    assert!(parse_identity(bad_id.as_bytes()).is_err());
    // Not a JSON object.
    assert!(parse_identity(b"[]").is_err());
    assert!(parse_identity(b"not json").is_err());
}

#[test]
fn the_identity_file_must_be_private() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join("idc-pairing-private");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join("identity.json");
        fs::write(
            &path,
            format!(
                "{{\"device_id\": \"0189d6a0-1b2c-4d3e-8f90-0123456789ab\", \"credential\": \"{CREDENTIAL}\", \"code\": \"{CODE}\"}}"
            ),
        )
        .expect("write");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("chmod");
        assert!(idc_device::pairing::load(&path).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
        assert!(idc_device::pairing::load(&path).is_ok());
        fs::remove_dir_all(&dir).ok();
    }
}

#[cfg(unix)]
#[test]
fn a_symlink_is_not_the_identity_file() {
    let dir = std::env::temp_dir().join("idc-pairing-symlink");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("temp dir");
    let path = dir.join("identity.json");
    let mut rng = FixedRandom {
        bytes: (0u8..64).collect(),
        position: 0,
    };
    prepare_with(&path, &mut rng).expect("prepare");
    let link = dir.join("link");
    std::os::unix::fs::symlink(&path, &link).expect("symlink");
    // The link is not followed (O_NOFOLLOW).
    assert!(idc_device::pairing::load(&link).is_err());
    // The file itself is read.
    assert!(idc_device::pairing::load(&path).is_ok());
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn the_server_file_is_parsed() {
    let dir = std::env::temp_dir().join("idc-pairing-servers");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("temp dir");
    // C380: without the file there is no server at all (no built-in author host).
    assert!(server_origins(&dir).is_err());
    fs::write(dir.join("server"), "https://one.example.com\n").expect("write");
    assert_eq!(
        server_origins(&dir).expect("origins"),
        vec!["https://one.example.com".to_string()]
    );
    fs::write(
        dir.join("server"),
        "https://one.example.com https://two.example.com\n",
    )
    .expect("write");
    assert_eq!(
        server_origins(&dir).expect("origins"),
        vec![
            "https://one.example.com".to_string(),
            "https://two.example.com".to_string()
        ]
    );
    // Not https, not a host name, too many servers.
    fs::write(dir.join("server"), "http://one.example.com\n").expect("write");
    assert!(server_origins(&dir).is_err());
    fs::write(dir.join("server"), "https://ONE.example.com\n").expect("write");
    assert!(server_origins(&dir).is_err());
    fs::write(
        dir.join("server"),
        "https://one.example.com https://two.example.com https://three.example.com https://four.example.com https://five.example.com\n",
    )
    .expect("write");
    assert!(server_origins(&dir).is_err());
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn the_service_credential_is_required_without_the_server_file() {
    let dir = std::env::temp_dir().join("idc-pairing-service");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("temp dir");
    assert!(validate_service("short", &dir).is_err());
    assert!(validate_service(&"s".repeat(40), &dir).is_ok());
    fs::write(dir.join("server"), "https://one.example.com\n").expect("write");
    assert!(validate_service("short", &dir).is_ok());
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn show_code_never_prints_the_credential() {
    let identity = Identity {
        device_id: "0189d6a0-1b2c-4d3e-8f90-0123456789ab".to_string(),
        credential: CREDENTIAL.to_string(),
        code: CODE.to_string(),
    };
    let text = show_code(&identity);
    assert_eq!(idc_device::pairing::short_code(&identity), "E7JN-YEX9");
    assert!(text.contains("SHORT_CODE E7JN-YEX9"));
    assert!(text.contains("DEVICE_ID 0189d6a0-1b2c-4d3e-8f90-0123456789ab"));
    assert!(text.contains(&format!("PAIRING_CODE {CODE}")));
    assert!(!text.contains(CREDENTIAL));
    // The debug output is redacted as well.
    let debug = format!("{:?}", identity);
    assert!(!debug.contains(CREDENTIAL));
    assert!(!debug.contains(CODE));
    assert!(debug.contains("redacted"));
}

#[test]
fn the_hex_and_the_uuid_helpers_are_strict() {
    assert_eq!(hex(&[0x00, 0x0f, 0xff]), "000fff");
    assert!(is_lower_hex("00ff", 4));
    assert!(!is_lower_hex("00FF", 4));
    assert!(!is_lower_hex("00f", 4));
    assert!(is_uuid("0189d6a0-1b2c-4d3e-8f90-0123456789ab"));
    assert!(!is_uuid("0189d6a0-1b2c-4d3e-8f90-0123456789a"));
    assert!(!is_uuid("0189d6a0-1b2c-4d3e-8f90"));
}
