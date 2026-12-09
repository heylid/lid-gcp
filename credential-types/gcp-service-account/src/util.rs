//! Small pure helpers: base64 (standard and URL-safe, unpadded) and URL encoding.

const STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn encode(input: &[u8], table: &[u8; 64], pad: bool) -> String {
    let mut s = String::with_capacity(input.len().div_ceil(3) * 4);
    for c in input.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        s.push(table[(n >> 18) as usize & 63] as char);
        s.push(table[(n >> 12) as usize & 63] as char);
        if c.len() > 1 {
            s.push(table[(n >> 6) as usize & 63] as char);
        } else if pad {
            s.push('=');
        }
        if c.len() > 2 {
            s.push(table[n as usize & 63] as char);
        } else if pad {
            s.push('=');
        }
    }
    s
}

/// Standard base64 with padding.
pub fn base64(input: &[u8]) -> String {
    encode(input, STD, true)
}

/// URL-safe base64 without padding (JWT's `base64url`).
pub fn base64url(input: &[u8]) -> String {
    encode(input, URL, false)
}

/// Decodes URL-safe base64 without padding (a JWT's segments); `None` for anything else.
pub fn base64url_decode(input: &str) -> Option<Vec<u8>> {
    let val = |b: u8| -> Option<u32> { URL.iter().position(|&c| c == b).map(|p| p as u32) };
    let bytes = input.as_bytes();
    if bytes.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    for chunk in bytes.chunks(4) {
        let mut n = 0u32;
        for &b in chunk {
            n = n << 6 | val(b)?;
        }
        n <<= 6 * (4 - chunk.len()) as u32;
        let raw = [(n >> 16) as u8, (n >> 8) as u8, n as u8];
        out.extend_from_slice(&raw[..chunk.len() - 1]);
    }
    Some(out)
}

fn unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~')
}

/// Every byte but `A-Za-z0-9-_.~` as `%XX`, upper-case hex.
pub fn uri_encode(input: &[u8], keep_slash: bool) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut s = String::with_capacity(input.len());
    for &b in input {
        if unreserved(b) || (keep_slash && b == b'/') {
            s.push(b as char);
        } else {
            s.push('%');
            s.push(HEX[(b >> 4) as usize] as char);
            s.push(HEX[(b & 15) as usize] as char);
        }
    }
    s
}

/// `application/x-www-form-urlencoded` body from pairs.
pub fn form_encode(pairs: &[(&str, &str)]) -> String {
    pairs
        .iter()
        .map(|(k, v)| {
            format!(
                "{}={}",
                uri_encode(k.as_bytes(), false),
                uri_encode(v.as_bytes(), false)
            )
        })
        .collect::<Vec<_>>()
        .join("&")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encoding() {
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64(b"foob"), "Zm9vYg==");
        assert_eq!(base64url(b"f"), "Zg");
        assert_eq!(base64url(b"fo"), "Zm8");
        assert_eq!(base64url(&[0xfb, 0xff, 0xfe]), "-__-");
        assert_eq!(base64url(b""), "");
        for s in [&b""[..], b"f", b"fo", b"foo", b"foob", &[0xfb, 0xff, 0xfe]] {
            assert_eq!(base64url_decode(&base64url(s)).as_deref(), Some(s));
        }
        assert_eq!(base64url_decode("a"), None);
        assert_eq!(base64url_decode("a+b="), None);
        assert_eq!(uri_encode(b"a b/c~%", true), "a%20b/c~%25");
        assert_eq!(uri_encode(b"a/b", false), "a%2Fb");
        assert_eq!(
            form_encode(&[
                ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
                ("assertion", "a.b")
            ]),
            "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion=a.b"
        );
    }
}
