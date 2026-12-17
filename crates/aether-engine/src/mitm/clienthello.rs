//! Reads just enough of a TLS ClientHello to learn the SNI and the ALPN list
//! (ADR-0022). The bytes are kept and replayed unchanged, whether the
//! connection is then decrypted or passed through.

/// What the MITM decision needs from a ClientHello.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HelloInfo {
    /// `server_name` extension (host name type), lower-cased.
    pub sni: Option<String>,
    /// ALPN protocols in the client's order; empty when the extension is absent.
    pub alpn: Vec<Vec<u8>>,
}

impl HelloInfo {
    /// The client would accept HTTP/1.1: no ALPN at all, or `http/1.1` offered.
    #[must_use]
    pub fn accepts_http1(&self) -> bool {
        self.alpn.is_empty() || self.alpn.iter().any(|p| p.as_slice() == b"http/1.1")
    }
}

/// Outcome of looking at the bytes read so far.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Peek {
    /// More bytes are needed.
    Incomplete,
    /// Not a TLS ClientHello (or malformed): pass the connection through.
    NotTls,
    Hello(HelloInfo),
}

const RECORD_HANDSHAKE: u8 = 0x16;
const HANDSHAKE_CLIENT_HELLO: u8 = 0x01;
const EXT_SERVER_NAME: u16 = 0x0000;
const EXT_ALPN: u16 = 0x0010;
/// Largest TLS record payload (RFC 8446 §5.1).
const MAX_RECORD: usize = 16 * 1024;

/// Inspects the bytes a client sent first. The ClientHello may span several
/// handshake records; their payloads are joined before parsing.
#[must_use]
pub fn peek(buf: &[u8]) -> Peek {
    let mut handshake = Vec::new();
    let mut rest = buf;
    loop {
        let Some(header) = rest.get(..5) else {
            return if rest.first().is_some_and(|&b| b != RECORD_HANDSHAKE) {
                Peek::NotTls
            } else {
                Peek::Incomplete
            };
        };
        let (typ, major, len) = match header {
            [t, maj, _min, hi, lo] => (*t, *maj, usize::from(u16::from_be_bytes([*hi, *lo]))),
            _ => return Peek::Incomplete,
        };
        if typ != RECORD_HANDSHAKE || major != 3 || len == 0 || len > MAX_RECORD {
            return Peek::NotTls;
        }
        let Some(payload) = rest.get(5..5 + len) else {
            return Peek::Incomplete;
        };
        handshake.extend_from_slice(payload);
        rest = rest.get(5 + len..).unwrap_or_default();
        match handshake_len(&handshake) {
            None => {}
            Some(Err(())) => return Peek::NotTls,
            Some(Ok(total)) if handshake.len() >= total => {
                return match parse_client_hello(handshake.get(4..total).unwrap_or_default()) {
                    Some(info) => Peek::Hello(info),
                    None => Peek::NotTls,
                };
            }
            Some(Ok(_)) => {}
        }
        if handshake.len() > 4 * MAX_RECORD {
            return Peek::NotTls;
        }
    }
}

/// `Some(Ok(total bytes incl. the 4-byte header))` once the header is known.
fn handshake_len(hs: &[u8]) -> Option<Result<usize, ()>> {
    let &[typ, a, b, c] = hs.get(..4)? else {
        return None;
    };
    if typ != HANDSHAKE_CLIENT_HELLO {
        return Some(Err(()));
    }
    let len = (usize::from(a) << 16) | (usize::from(b) << 8) | usize::from(c);
    if len > 4 * MAX_RECORD {
        return Some(Err(()));
    }
    Some(Ok(len + 4))
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let head = self.0.get(..n)?;
        self.0 = self.0.get(n..)?;
        Some(head)
    }
    fn u8(&mut self) -> Option<u8> {
        self.take(1)?.first().copied()
    }
    fn u16(&mut self) -> Option<u16> {
        let b = self.take(2)?;
        Some(u16::from_be_bytes([*b.first()?, *b.get(1)?]))
    }
    fn vec8(&mut self) -> Option<&'a [u8]> {
        let n = usize::from(self.u8()?);
        self.take(n)
    }
    fn vec16(&mut self) -> Option<&'a [u8]> {
        let n = usize::from(self.u16()?);
        self.take(n)
    }
}

fn parse_client_hello(body: &[u8]) -> Option<HelloInfo> {
    let mut r = Reader(body);
    r.take(2)?; // legacy_version
    r.take(32)?; // random
    r.vec8()?; // legacy_session_id
    r.vec16()?; // cipher_suites
    r.vec8()?; // legacy_compression_methods
    let mut info = HelloInfo::default();
    if r.0.is_empty() {
        return Some(info); // no extensions
    }
    let mut exts = Reader(r.vec16()?);
    while !exts.0.is_empty() {
        let typ = exts.u16()?;
        let data = exts.vec16()?;
        match typ {
            EXT_SERVER_NAME => info.sni = parse_sni(data),
            EXT_ALPN => info.alpn = parse_alpn(data)?,
            _ => {}
        }
    }
    Some(info)
}

fn parse_sni(data: &[u8]) -> Option<String> {
    let mut list = Reader(Reader(data).vec16()?);
    while !list.0.is_empty() {
        let kind = list.u8()?;
        let name = list.vec16()?;
        if kind == 0 {
            let s = std::str::from_utf8(name).ok()?;
            if s.is_empty() || !s.bytes().all(|b| b.is_ascii_graphic()) {
                return None;
            }
            return Some(s.trim_end_matches('.').to_ascii_lowercase());
        }
    }
    None
}

fn parse_alpn(data: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut list = Reader(Reader(data).vec16()?);
    let mut out = Vec::new();
    while !list.0.is_empty() {
        out.push(list.vec8()?.to_vec());
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    /// A real ClientHello from rustls, captured through a channel.
    fn rustls_hello(sni: &str, alpn: &[&[u8]]) -> Vec<u8> {
        use std::sync::Arc;
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
        let name = rustls::pki_types::ServerName::try_from(sni.to_string()).unwrap();
        let mut conn = rustls::ClientConnection::new(Arc::new(cfg), name).unwrap();
        let mut out = Vec::new();
        conn.write_tls(&mut out).unwrap();
        out
    }

    #[test]
    fn reads_sni_and_alpn_from_a_real_hello() {
        let hello = rustls_hello("Www.Example.com", &[b"h2", b"http/1.1"]);
        let Peek::Hello(info) = peek(&hello) else {
            panic!("not parsed")
        };
        assert_eq!(info.sni.as_deref(), Some("www.example.com"));
        assert_eq!(info.alpn, vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
        assert!(info.accepts_http1());
    }

    #[test]
    fn h2_only_and_no_alpn() {
        let Peek::Hello(info) = peek(&rustls_hello("a.com", &[b"h2"])) else {
            panic!()
        };
        assert!(!info.accepts_http1());
        let Peek::Hello(info) = peek(&rustls_hello("a.com", &[])) else {
            panic!()
        };
        assert!(info.alpn.is_empty() && info.accepts_http1());
    }

    #[test]
    fn every_prefix_is_incomplete_and_split_records_join() {
        let hello = rustls_hello("split.example.com", &[b"http/1.1"]);
        for cut in 0..hello.len() {
            assert_eq!(peek(&hello[..cut]), Peek::Incomplete, "cut {cut}");
        }
        // Re-frame the handshake message as two records.
        let payload = &hello[5..];
        let (a, b) = payload.split_at(40);
        let mut two = Vec::new();
        for part in [a, b] {
            two.extend_from_slice(&[0x16, 3, 1]);
            two.extend_from_slice(&u16::try_from(part.len()).unwrap().to_be_bytes());
            two.extend_from_slice(part);
        }
        let Peek::Hello(info) = peek(&two) else {
            panic!()
        };
        assert_eq!(info.sni.as_deref(), Some("split.example.com"));
    }

    #[test]
    fn plain_http_and_garbage_are_not_tls() {
        assert_eq!(peek(b"GET / HTTP/1.1\r\n"), Peek::NotTls);
        assert_eq!(peek(&[0x16, 3, 1, 0, 0]), Peek::NotTls);
        assert_eq!(peek(&[0x16, 3, 1, 0x40, 1]), Peek::NotTls); // over 16 KiB
        assert_eq!(peek(&[0x16, 3, 1, 0, 4, 2, 0, 0, 0]), Peek::NotTls); // ServerHello
        assert_eq!(peek(&[0x16, 3, 1, 0, 4, 1, 0, 0, 0]), Peek::NotTls); // empty body
    }
}
