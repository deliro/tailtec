#![allow(clippy::disallowed_macros)]

use tailtec_core::control_key::{KeyError, parse_keys};

const PUBLIC: &str = "mkey:0101010101010101010101010101010101010101010101010101010101010101";
const ZERO: &str = "mkey:0000000000000000000000000000000000000000000000000000000000000000";

#[test]
fn reads_both_key_fields_and_optional_legacy_field() {
    let body = format!("{{\"legacyPublicKey\": \"{ZERO}\", \"publicKey\": \"{PUBLIC}\"}}\n\t");
    let keys = parse_keys(body.as_bytes()).unwrap();
    assert_eq!(keys.public, [1; 32]);
    assert_eq!(keys.legacy, Some([0; 32]));

    let body = format!("{{\"publicKey\": \"{PUBLIC}\"}}");
    assert_eq!(parse_keys(body.as_bytes()).unwrap().legacy, None);
}

#[test]
fn rejects_ambiguous_payloads_and_malformed_keys() {
    for (body, expected) in [
        (
            format!("{{\"publicKey\": \"{PUBLIC}\"}} {{}}"),
            KeyError::Json,
        ),
        (
            format!("{{\"publicKey\": \"{PUBLIC}\", \"publicKey\": \"{PUBLIC}\"}}"),
            KeyError::Json,
        ),
        (
            format!("{{\"legacyPublicKey\": \"{PUBLIC}\"}}"),
            KeyError::Json,
        ),
        (format!("{{\"publicKey\": \"{ZERO}\"}}"), KeyError::Public),
        (r#"{"publicKey":"mkey:bad"}"#.to_owned(), KeyError::Public),
        (
            format!("{{\"publicKey\": \"{PUBLIC}\", \"legacyPublicKey\": \"mkey:bad\"}}"),
            KeyError::Legacy,
        ),
        (
            format!("{{\"publicKey\": \"{PUBLIC}\", \"other\": [[[[[[[[0]]]]]]]]}}"),
            KeyError::Json,
        ),
        (
            format!("{{\"publicKey\": \"{PUBLIC}\", \"other\": fals}}"),
            KeyError::Json,
        ),
    ] {
        assert_eq!(parse_keys(body.as_bytes()), Err(expected));
    }
}
