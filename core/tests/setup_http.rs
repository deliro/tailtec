#![allow(
    clippy::disallowed_macros,
    reason = "Assertions are used only in tests."
)]

use tailtec_core::setup_http::{
    Error, MAX_BODY_BYTES, MAX_HEAD_BYTES, Request, deletion, form, request,
};

const FORM_HEAD: &str = "POST /configure HTTP/1.1\r\nHost: 192.168.4.1\r\nContent-Type: application/x-www-form-urlencoded";
const BODY: &str = "ssid=Test+Wi-Fi&password=test+pw%2B%26%25%3D";

#[test]
fn parses_phone_form_after_all_bytes_arrive() {
    let bytes = format!(
        "{FORM_HEAD}; charset=UTF-8\r\nOrigin: http://192.168.4.1\r\nContent-Length: {}\r\n\r\n{BODY}",
        BODY.len()
    );
    for length in 0..bytes.len() {
        assert!(matches!(
            request(bytes.as_bytes().get(..length).unwrap_or_default()),
            Ok(None)
        ));
    }
    let Ok(Some(Request::Submit(body))) = request(bytes.as_bytes()) else {
        panic!("missing form submission");
    };
    let (mut ssid, mut password) = ([0; 32], [0; 64]);
    assert_eq!(
        form(body, &mut ssid, &mut password),
        Ok(("Test Wi-Fi", "test pw+&%="))
    );
}

#[test]
fn accepts_the_portal_route_on_its_numeric_host() {
    assert!(matches!(
        request(b"GET / HTTP/1.1\r\nHost: 192.168.4.1:80\r\n\r\n"),
        Ok(Some(Request::ShowForm))
    ));
    assert!(matches!(
        request(b"GET /favicon.ico HTTP/1.1\r\nHost: 192.168.4.1\r\n\r\n"),
        Err(Error::NotFound)
    ));
    assert!(matches!(
        request(b"GET / HTTP/1.1\r\nHost: outside.example\r\n\r\n"),
        Err(Error::BadRequest)
    ));
}

#[test]
fn deletion_requires_a_post_and_the_setup_origin() {
    let head = "POST /delete HTTP/1.1\r\nHost: 192.168.4.1\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 7\r\n";
    let request_bytes = format!("{head}\r\nssid=41");
    assert_eq!(
        request(request_bytes.as_bytes()).err(),
        Some(Error::Forbidden)
    );
    let request_bytes = format!("{head}Origin: http://other.example\r\n\r\nssid=41");
    assert_eq!(
        request(request_bytes.as_bytes()).err(),
        Some(Error::Forbidden)
    );
    let request_bytes = format!("{head}Origin: http://192.168.4.1\r\n\r\nssid=41");
    assert!(matches!(
        request(request_bytes.as_bytes()),
        Ok(Some(Request::Delete(b"ssid=41")))
    ));
    assert!(matches!(
        request(b"GET /delete HTTP/1.1\r\nHost: 192.168.4.1\r\n\r\n"),
        Err(Error::NotFound)
    ));
}

#[test]
fn decodes_the_exact_ssid_in_the_delete_form() {
    let mut ssid = [0; 32];
    assert_eq!(
        deletion(b"ssid=205465737420220d0ac38920", &mut ssid),
        Ok(" Test \"\r\nÉ ")
    );
    let invalid: &[&[u8]] = &[
        b"ssid=",
        b"ssid=4",
        b"ssid=00",
        b"ssid=ff",
        b"ssid=41&ssid=42",
        b"ssid=4%",
    ];
    for body in invalid {
        assert_eq!(deletion(body, &mut ssid), Err(Error::BadRequest));
    }
}

#[test]
fn rejects_ambiguous_http_framing_and_foreign_form_origins() {
    let cases = [
        ("Content-Length: 1\r\nContent-Length: 1", Error::BadRequest),
        (
            "Transfer-Encoding: chunked\r\nContent-Length: 1",
            Error::BadRequest,
        ),
        ("Content-Length: +1", Error::BadRequest),
        ("Content-Length: 1\r", Error::BadRequest),
        (
            "Content-Length: 9999999999999999999999999999999",
            Error::TooLarge,
        ),
        (
            "Content-Length: 1\r\nOrigin: http://outside.example",
            Error::Forbidden,
        ),
    ];
    for (headers, expected) in cases {
        let bytes = format!("{FORM_HEAD}\r\n{headers}\r\n\r\nx");
        assert_eq!(request(bytes.as_bytes()).err(), Some(expected));
    }
    assert!(matches!(
        request(b"POST /configure HTTP/1.1\r\nHost: 192.168.4.1\r\nContent-Length: 1\r\n\r\nx"),
        Err(Error::MediaType)
    ));
}

#[test]
fn enforces_header_and_body_limits() {
    let header_start = "GET / HTTP/1.1\r\nHost: 192.168.4.1\r\nFill: ";
    let header_end = "\r\n\r\n";
    let filler = MAX_HEAD_BYTES.saturating_sub(header_start.len().saturating_add(header_end.len()));
    for (extra, expected) in [(0, true), (1, false)] {
        let request_bytes = format!(
            "{header_start}{}{header_end}",
            "a".repeat(filler.saturating_add(extra))
        );
        assert_eq!(
            matches!(
                request(request_bytes.as_bytes()),
                Ok(Some(Request::ShowForm))
            ),
            expected
        );
    }
    for (extra, expected) in [(0, true), (1, false)] {
        let length = MAX_BODY_BYTES.saturating_add(extra);
        let request_bytes = format!(
            "{FORM_HEAD}\r\nContent-Length: {length}\r\n\r\n{}",
            "a".repeat(length)
        );
        assert_eq!(
            matches!(
                request(request_bytes.as_bytes()),
                Ok(Some(Request::Submit(_)))
            ),
            expected
        );
    }
}

#[test]
fn decodes_utf8_and_preserves_whitespace_in_either_field_order() {
    let (mut ssid, mut password) = ([0; 32], [0; 64]);
    assert_eq!(
        form(
            b"password=+testpw+%3D&ssid=%C3%89tage",
            &mut ssid,
            &mut password
        ),
        Ok(("Étage", " testpw ="))
    );
}

#[test]
fn rejects_incomplete_duplicate_and_overlong_form_values() {
    let (mut ssid, mut password) = ([0; 32], [0; 64]);
    let invalid: &[&[u8]] = &[
        b"ssid=Test+Network",
        b"ssid=Test+Network&ssid=Test+Backup",
        b"ssid=Test+Network&password=testpw01&extra=1",
        b"ssid=Test+Network&password=testpw%",
        b"ssid=Test+Network&password=testpw01%Z1",
        b"ssid=%FF&password=testpw01",
        b"ssid=123456789012345678901234567890123&password=testpw01",
        b"ssid=Test+Network&password=12345678901234567890123456789012345678901234567890123456789012345",
    ];
    for body in invalid {
        assert_eq!(form(body, &mut ssid, &mut password), Err(Error::BadRequest));
    }
}
