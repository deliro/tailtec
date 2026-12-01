#![allow(clippy::disallowed_macros)]

use tailtec_core::registration::{
    MAX_AUTH_URL_BYTES, MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES, RegisterRequest, RegisterResponse,
    RequestError, ResponseError, node_key_text,
};

const NODE_KEY: [u8; 32] = [0xab; 32];
const NETWORK_LOCK_KEY: [u8; 32] = [0xcd; 32];
const BACKEND_LOG_ID: [u8; 32] = [0xef; 32];
const AUTH_URL: &str = "https://login.tailscale.com/a/test?x=1&y=%22";

const fn request() -> RegisterRequest<'static> {
    RegisterRequest {
        version: 148,
        node_key: &NODE_KEY,
        old_node_key: None,
        network_lock_key: Some(&NETWORK_LOCK_KEY),
        backend_log_id: &BACKEND_LOG_ID,
        hostname: "tailtec",
        followup: None,
    }
}

#[test]
fn matches_interactive_request_wire_fields() {
    let mut output = [0; MAX_REQUEST_BYTES];
    let body = request().encode(&mut output).unwrap();
    let expected = concat!(
        "{\"Version\":148,\"NodeKey\":\"nodekey:abababababababababababababababababababababababababababababababab\",",
        "\"OldNodeKey\":\"nodekey:0000000000000000000000000000000000000000000000000000000000000000\",",
        "\"NLKey\":\"nlpub:cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\",",
        "\"Expiry\":\"0001-01-01T00:00:00Z\",\"Followup\":\"\",",
        "\"Hostinfo\":{\"BackendLogID\":\"efefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefef\",",
        "\"Hostname\":\"tailtec\"},\"NodeKeySignature\":null}"
    );
    assert_eq!(body, expected.as_bytes());
    assert_eq!(
        node_key_text(&NODE_KEY).unwrap().as_str(),
        "nodekey:abababababababababababababababababababababababababababababababab"
    );
}

#[test]
fn omits_tailnet_lock_key_for_a_client_without_one() {
    let request = RegisterRequest {
        network_lock_key: None,
        ..request()
    };
    let mut output = [0; MAX_REQUEST_BYTES];
    let body = core::str::from_utf8(request.encode(&mut output).unwrap()).unwrap();
    assert!(!body.contains("NLKey"));
    assert!(body.contains("\"NodeKeySignature\":null"));
}

#[test]
fn decoded_auth_url_stays_in_the_unescape_buffer_for_later_delivery() {
    let expected = "https://login.tailscale.com/a/test?x=1&y=%22";
    let mut scratch = [0xa5; MAX_AUTH_URL_BYTES];
    for response in [
        br#"{"AuthURL":"https://login.tailscale.com/a/test?x=1&y=%22"}"#.as_slice(),
        br#"{"AuthURL":"https:\/\/login.tailscale.com\/a\/test?x=1\u0026y=%22"}"#,
    ] {
        let RegisterResponse::OpenAuthUrl(url) =
            RegisterResponse::decode(response, &mut scratch).unwrap()
        else {
            panic!("expected browser authorization");
        };
        let len = url.len();
        let stored = scratch.get(..len).unwrap();
        assert_eq!(core::str::from_utf8(stored), Ok(expected));
    }
}

#[test]
fn reuses_the_candidate_key_and_decoded_auth_url_for_followup() {
    let response = br#"{"MachineAuthorized":false,"AuthURL":"https:\/\/login.tailscale.com\/a\/test?x=1\u0026y=%22","NodeKeySignature":null}"#;
    let mut scratch = [0; MAX_AUTH_URL_BYTES];
    let RegisterResponse::OpenAuthUrl(url) =
        RegisterResponse::decode(response, &mut scratch).unwrap()
    else {
        panic!("expected browser authorization");
    };
    assert_eq!(url, AUTH_URL);
    let mut output = [0; MAX_REQUEST_BYTES];
    let followup = RegisterRequest {
        followup: Some(url),
        ..request()
    };
    let body = core::str::from_utf8(followup.encode(&mut output).unwrap()).unwrap();
    assert!(body.contains(&format!("\"Followup\":\"{AUTH_URL}\"")));
    assert!(body.contains(node_key_text(&NODE_KEY).unwrap().as_str()));
}

#[test]
fn limits_request_fields_and_serializes_with_a_caller_buffer() {
    assert_eq!(request().encode(&mut [0; 16]), Err(RequestError::Buffer));
    let hostname = "\"".repeat(63);
    let prefix = "https://login.tailscale.com/a/";
    let max_url = format!(
        "{prefix}{}",
        "1".repeat(MAX_AUTH_URL_BYTES.saturating_sub(prefix.len()))
    );
    assert_eq!(max_url.len(), MAX_AUTH_URL_BYTES);
    let largest = RegisterRequest {
        hostname: &hostname,
        followup: Some(&max_url),
        ..request()
    };
    let mut output = [0; MAX_REQUEST_BYTES];
    let body = largest.encode(&mut output).unwrap();
    assert!(body.len() < MAX_REQUEST_BYTES);
    let invalid = RegisterRequest {
        followup: Some("http://login.tailscale.com/a/test"),
        ..request()
    };
    assert_eq!(
        invalid.encode(&mut output),
        Err(RequestError::InvalidAuthUrl)
    );
}

#[test]
fn distinguishes_registration_states_and_ignores_unknown_nested_fields() {
    let mut scratch = [0; MAX_AUTH_URL_BYTES];
    assert!(matches!(
        RegisterResponse::decode(
            br#"{"MachineAuthorized":true,"User":{"ID":42,"Groups":[{},null,true,-123.4E+5]}}"#,
            &mut scratch
        ),
        Ok(RegisterResponse::Authorized)
    ));
    assert!(matches!(
        RegisterResponse::decode(br#"{"MachineAuthorized":false,"AuthURL":""}"#, &mut scratch),
        Ok(RegisterResponse::AwaitingMachineApproval)
    ));
    assert!(matches!(
        RegisterResponse::decode(br#"{"Error":"denied","NodeKeySignature":"YQ==","NodeKeyExpired":true,"MachineAuthorized":true}"#, &mut scratch),
        Ok(RegisterResponse::Rejected)
    ));
    assert!(matches!(
        RegisterResponse::decode(
            br#"{"NodeKeySignature":"YQ==","NodeKeyExpired":true,"MachineAuthorized":true}"#,
            &mut scratch
        ),
        Ok(RegisterResponse::TailnetLockSignatureRequired)
    ));
    assert!(matches!(
        RegisterResponse::decode(
            br#"{"NodeKeyExpired":true,"AuthURL":"http://example.org","MachineAuthorized":true}"#,
            &mut scratch
        ),
        Ok(RegisterResponse::NodeKeyExpired)
    ));
}

#[test]
fn rejects_duplicate_decisions_and_malformed_ignored_fields() {
    let mut scratch = [0; MAX_AUTH_URL_BYTES];
    let cases: &[&[u8]] = &[
        br#"{"MachineAuthorized":true,"MachineAuthorized":false}"#,
        br#"{"AuthURL":null,"Auth\u0055RL":"https://login.tailscale.com/a/test"}"#,
        br#"{"Error":"","Err\u006fr":"denied","MachineAuthorized":true}"#,
        br#"{"NodeKeyExpired":false,"NodeKeyExpired":true,"MachineAuthorized":true}"#,
        br#"{"NodeKeySignature":null,"NodeKeySignature":"YQ==","MachineAuthorized":true}"#,
        br#"{"MachineAuthorized":true,"future":{"field":truth}}"#,
        br#"{"MachineAuthorized":true,"future":[true false]}"#,
        br#"{"MachineAuthorized":true,"future":{"field":01}}"#,
        br#"{"MachineAuthorized":true,"future":9.}"#,
        br#"{"MachineAuthorized":true,"future":9e-}"#,
        br#"{"MachineAuthorized":true,"future":"bad\q"}"#,
        b"{\"MachineAuthorized\":true,\"future\":\"bad\x01\"}",
        br#"{"MachineAuthorized":true,"future":{"field":true,}}"#,
        br#"{"MachineAuthorized":true} {}"#,
    ];
    for body in cases {
        assert!(matches!(
            RegisterResponse::decode(body, &mut scratch),
            Err(ResponseError::InvalidJson)
        ));
    }
}

#[test]
fn caps_response_body_nesting_and_url_size() {
    let mut scratch = [0; MAX_AUTH_URL_BYTES];
    let nested = |depth| {
        format!(
            "{{\"MachineAuthorized\":true,\"data\":{}null{}}}",
            "[".repeat(depth),
            "]".repeat(depth)
        )
    };
    assert!(matches!(
        RegisterResponse::decode(nested(7).as_bytes(), &mut scratch),
        Ok(RegisterResponse::Authorized)
    ));
    assert!(matches!(
        RegisterResponse::decode(nested(8).as_bytes(), &mut scratch),
        Err(ResponseError::TooDeep)
    ));
    let authorized = br#"{"MachineAuthorized":true}"#;
    let mut full_body = authorized.to_vec();
    full_body.resize(MAX_RESPONSE_BYTES, b' ');
    assert!(matches!(
        RegisterResponse::decode(&full_body, &mut scratch),
        Ok(RegisterResponse::Authorized)
    ));
    full_body.push(b' ');
    assert!(matches!(
        RegisterResponse::decode(&full_body, &mut scratch),
        Err(ResponseError::TooLarge)
    ));
    let prefix = "https://login.tailscale.com/a/";
    let mut url = format!(
        "{prefix}{}",
        "x".repeat(MAX_AUTH_URL_BYTES.saturating_sub(prefix.len()))
    );
    let body = format!("{{\"AuthURL\":\"{url}\"}}");
    assert!(matches!(
        RegisterResponse::decode(body.as_bytes(), &mut scratch),
        Ok(RegisterResponse::OpenAuthUrl(decoded)) if decoded == url
    ));
    url.push('x');
    let body = format!("{{\"AuthURL\":\"{url}\"}}");
    assert!(matches!(
        RegisterResponse::decode(body.as_bytes(), &mut scratch),
        Err(ResponseError::InvalidAuthUrl)
    ));
    assert!(matches!(
        RegisterResponse::decode(
            br#"{"AuthURL":"https://user:pass@control.example/a/test"}"#,
            &mut scratch
        ),
        Err(ResponseError::InvalidAuthUrl)
    ));
    assert!(matches!(
        RegisterResponse::decode(br#"{"User":{"ID":42}}"#, &mut scratch),
        Err(ResponseError::MissingResult)
    ));
}
