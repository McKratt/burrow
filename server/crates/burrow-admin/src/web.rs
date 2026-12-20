//! Helpers shared by every page: HTML escaping, form and cookie parsing,
//! the page layout, security headers and the peer address filter.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use axum::http::{HeaderMap, HeaderValue, header};
use axum::response::Response;
use percent_encoding::percent_decode;

const MAX_FORM_BYTES: usize = 64 * 1024;
const MAX_FORM_FIELDS: usize = 32;

/// The only stylesheet; served at `/style.css` so the CSP can stay `style-src 'self'`.
pub const STYLE_CSS: &str = "\
:root { color-scheme: light; }
body { font-family: system-ui, -apple-system, \"Segoe UI\", sans-serif; max-width: 60rem; margin: 0 auto; padding: 1rem; color: #1a1a1a; background: #ffffff; line-height: 1.5; }
header { border-bottom: 1px solid #c8c8c8; margin-bottom: 1rem; }
h1 { font-size: 1.5rem; margin: 0.5rem 0; }
nav a { margin-right: 1rem; color: #0b57a4; }
table { border-collapse: collapse; width: 100%; margin: 1rem 0; }
th, td { border-bottom: 1px solid #d8d8d8; padding: 0.4rem 0.6rem; text-align: left; }
form { margin: 1rem 0; }
label { display: block; margin: 0.5rem 0 0.2rem; font-weight: 600; }
input, textarea, select { font: inherit; width: 100%; max-width: 30rem; box-sizing: border-box; padding: 0.4rem; border: 1px solid #767676; border-radius: 4px; }
textarea { min-height: 8rem; font-family: ui-monospace, Menlo, monospace; }
button { font: inherit; margin-top: 0.75rem; padding: 0.4rem 1rem; border: 1px solid #1a1a1a; border-radius: 4px; background: #1a1a1a; color: #ffffff; cursor: pointer; }
.flash { padding: 0.75rem 1rem; margin: 1rem 0; border: 1px solid; border-radius: 4px; }
.flash-ok { background: #e6f4ea; color: #0d5a1f; border-color: #1e7a34; }
.flash-error { background: #fbe9e9; color: #8a1111; border-color: #b42323; }
pre { overflow-x: auto; padding: 0.75rem; background: #f3f3f3; border: 1px solid #d8d8d8; }
";

/// Escapes the five HTML special characters. Every dynamic value goes through it.
pub fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(c),
        }
    }
    out
}

/// Parses an `application/x-www-form-urlencoded` body. `None` when it is over 64 KiB
/// or has more than 32 fields; a repeated key keeps its last value.
pub fn parse_form(body: &[u8]) -> Option<HashMap<String, String>> {
    if body.len() > MAX_FORM_BYTES {
        return None;
    }
    let mut fields = HashMap::new();
    let pairs = body.split(|b| *b == b'&').filter(|pair| !pair.is_empty());
    for (index, pair) in pairs.enumerate() {
        if index >= MAX_FORM_FIELDS {
            return None;
        }
        let (key, value) = match pair.iter().position(|b| *b == b'=') {
            Some(at) => (&pair[..at], &pair[at + 1..]),
            None => (pair, &pair[pair.len()..]),
        };
        fields.insert(decode(key), decode(value));
    }
    Some(fields)
}

fn decode(raw: &[u8]) -> String {
    let spaced: Vec<u8> = raw
        .iter()
        .map(|b| if *b == b'+' { b' ' } else { *b })
        .collect();
    percent_decode(&spaced).decode_utf8_lossy().into_owned()
}

/// Returns the value of a cookie that appears exactly once. A duplicate name (in one
/// header or across headers), a non-UTF-8 header or an empty value yields `None`.
pub fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    let mut found: Option<String> = None;
    for value in headers.get_all(header::COOKIE) {
        let text = value.to_str().ok()?;
        for pair in text.split(';') {
            let Some((key, val)) = pair.trim().split_once('=') else {
                continue;
            };
            if key == name {
                if found.is_some() {
                    return None;
                }
                found = Some(val.to_owned());
            }
        }
    }
    found.filter(|value| !value.is_empty())
}

/// Wraps a page in the one HTML document shell. `body_html` must already be safe HTML;
/// `title` is escaped here.
pub fn layout(title: &str, nav: bool, body_html: &str) -> String {
    let nav_html = if nav {
        "<nav><a href=\"/\">Status</a><a href=\"/users\">Users</a><a href=\"/devices\">Devices</a><a href=\"/enroll\">Enroll</a><a href=\"/ca\">CA</a><a href=\"/password\">Password</a></nav>"
    } else {
        ""
    };
    format!(
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<title>{} - Burrow admin</title>\n<link rel=\"stylesheet\" href=\"/style.css\">\n</head>\n<body>\n<header><h1>Burrow admin</h1>{nav_html}</header>\n<main>\n{body_html}\n</main>\n</body>\n</html>\n",
        escape(title)
    )
}

/// Sets the security headers on a response, replacing any value a handler set.
pub fn apply_security_headers(mut response: Response) -> Response {
    let headers = response.headers_mut();
    let policy = [
        (
            header::CONTENT_SECURITY_POLICY,
            "default-src 'none'; style-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
        ),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::REFERRER_POLICY, "same-origin"),
        (header::CACHE_CONTROL, "no-store"),
        (header::STRICT_TRANSPORT_SECURITY, "max-age=31536000"),
    ];
    for (name, value) in policy {
        headers.insert(name, HeaderValue::from_static(value));
    }
    response
}

/// Whether a TCP peer may reach the admin UI: loopback, RFC 1918, link-local IPv4,
/// `::1`, unique-local `fc00::/7` and link-local `fe80::/10`. IPv4-mapped addresses
/// are judged as the IPv4 address they carry.
pub fn allowed_peer(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => allowed_v4(v4),
        IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            v6 == Ipv6Addr::LOCALHOST || (first & 0xfe00) == 0xfc00 || (first & 0xffc0) == 0xfe80
        }
    }
}

fn allowed_v4(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    ip.is_loopback() || ip.is_private() || (a == 169 && b == 254)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{HeaderMap, HeaderValue, Response, header};

    #[test]
    fn escape_replaces_every_special_character() {
        assert_eq!(escape("&"), "&amp;");
        assert_eq!(escape("<"), "&lt;");
        assert_eq!(escape(">"), "&gt;");
        assert_eq!(escape("\""), "&quot;");
        assert_eq!(escape("'"), "&#x27;");
        assert_eq!(escape("plain"), "plain");
    }

    #[test]
    fn escape_neutralises_a_script_tag() {
        assert_eq!(
            escape("<script>alert(1)</script>"),
            "&lt;script&gt;alert(1)&lt;/script&gt;"
        );
    }

    #[test]
    fn parse_form_decodes_percent_and_plus() {
        let form = parse_form(b"a=1&b=x%20y+z").expect("small form");
        assert_eq!(form.get("a").map(String::as_str), Some("1"));
        assert_eq!(form.get("b").map(String::as_str), Some("x y z"));
    }

    #[test]
    fn parse_form_keeps_empty_values() {
        let form = parse_form(b"a=&b").expect("small form");
        assert_eq!(form.get("a").map(String::as_str), Some(""));
        assert_eq!(form.get("b").map(String::as_str), Some(""));
    }

    #[test]
    fn parse_form_last_duplicate_wins() {
        let form = parse_form(b"a=1&a=2").expect("small form");
        assert_eq!(form.get("a").map(String::as_str), Some("2"));
    }

    #[test]
    fn parse_form_refuses_a_body_over_64_kib() {
        let mut body = b"a=".to_vec();
        body.resize(64 * 1024 + 1, b'x');
        assert!(parse_form(&body).is_none());
    }

    #[test]
    fn parse_form_refuses_more_than_32_fields() {
        let body = (0..33)
            .map(|i| format!("f{i}=v"))
            .collect::<Vec<_>>()
            .join("&");
        assert!(parse_form(body.as_bytes()).is_none());
        let body = (0..32)
            .map(|i| format!("f{i}=v"))
            .collect::<Vec<_>>()
            .join("&");
        assert!(parse_form(body.as_bytes()).is_some());
    }

    fn headers_with(values: &[&str]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for value in values {
            headers.append(header::COOKIE, HeaderValue::from_str(value).unwrap());
        }
        headers
    }

    #[test]
    fn cookie_finds_the_named_value() {
        let headers = headers_with(&["theme=dark; sid=abc123; other=1"]);
        assert_eq!(cookie(&headers, "sid").as_deref(), Some("abc123"));
    }

    #[test]
    fn cookie_matches_the_whole_name_only() {
        let headers = headers_with(&["xsid=1; sid2=2"]);
        assert_eq!(cookie(&headers, "sid"), None);
    }

    #[test]
    fn cookie_keeps_equal_signs_in_the_value() {
        let headers = headers_with(&["sid=a=b"]);
        assert_eq!(cookie(&headers, "sid").as_deref(), Some("a=b"));
    }

    #[test]
    fn cookie_missing_or_empty_is_none() {
        assert_eq!(cookie(&headers_with(&["theme=dark"]), "sid"), None);
        assert_eq!(cookie(&headers_with(&["sid="]), "sid"), None);
        assert_eq!(cookie(&HeaderMap::new(), "sid"), None);
    }

    #[test]
    fn cookie_duplicate_in_one_header_is_none() {
        let headers = headers_with(&["sid=a; sid=b"]);
        assert_eq!(cookie(&headers, "sid"), None);
    }

    #[test]
    fn cookie_duplicate_across_headers_is_none() {
        let headers = headers_with(&["sid=a", "sid=b"]);
        assert_eq!(cookie(&headers, "sid"), None);
    }

    #[test]
    fn cookie_non_utf8_header_is_none() {
        let mut headers = HeaderMap::new();
        headers.append(
            header::COOKIE,
            HeaderValue::from_bytes(b"sid=\xff").unwrap(),
        );
        assert_eq!(cookie(&headers, "sid"), None);
    }

    #[test]
    fn layout_escapes_the_title_and_embeds_the_body_as_is() {
        let page = layout("<script>x</script>", false, "<p>body</p>");
        assert!(page.contains("&lt;script&gt;x&lt;/script&gt;"));
        assert!(!page.contains("<script>x"));
        assert!(page.contains("<p>body</p>"));
        assert!(page.contains("/style.css"));
        assert_eq!(page.matches("<html").count(), 1);
    }

    #[test]
    fn layout_nav_is_optional() {
        assert!(layout("Login", true, "").contains("href=\"/users\""));
        assert!(!layout("Login", false, "").contains("href=\"/users\""));
    }

    #[test]
    fn allowed_peer_table() {
        let table = [
            ("10.0.0.1", true),
            ("172.16.0.1", true),
            ("172.31.255.255", true),
            ("172.32.0.1", false),
            ("192.168.1.1", true),
            ("8.8.8.8", false),
            ("127.0.0.1", true),
            ("169.254.10.10", true),
            ("::1", true),
            ("fd00::1", true),
            ("fc00::1", true),
            ("fe80::1", true),
            ("febf::1", true),
            ("fec0::1", false),
            ("2001:db8::1", false),
            ("::ffff:8.8.8.8", false),
            ("::ffff:192.168.1.1", true),
        ];
        for (text, expected) in table {
            let ip: IpAddr = text.parse().unwrap();
            assert_eq!(allowed_peer(ip), expected, "{text}");
        }
    }

    #[test]
    fn security_headers_are_applied() {
        let response = apply_security_headers(Response::new(Body::empty()));
        let headers = response.headers();
        let expect = |name: &str, value: &str| {
            assert_eq!(headers.get(name).unwrap(), value, "{name}");
        };
        expect(
            "content-security-policy",
            "default-src 'none'; style-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
        );
        expect("x-content-type-options", "nosniff");
        expect("referrer-policy", "same-origin");
        expect("cache-control", "no-store");
        expect("strict-transport-security", "max-age=31536000");
    }

    #[test]
    fn style_sheet_has_no_external_resources() {
        assert!(!STYLE_CSS.contains("url("));
        assert!(!STYLE_CSS.contains("@import"));
        assert!(STYLE_CSS.contains("max-width: 60rem"));
    }
}
