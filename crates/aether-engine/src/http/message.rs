//! HTTP/1.1 message heads and body framing (RFC 9112), just enough for a
//! rewriting relay: request / status lines, ordered headers, and bodies
//! delimited by `Content-Length`, `chunked` or connection close.
//!
//! Header text is kept as Latin-1 (one `char` per byte), so any byte
//! sequence survives a parse / serialize round trip unchanged.

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::limits;

/// Ordered header list; names keep their original case.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Headers(pub Vec<(String, String)>);

impl Headers {
    /// First value of `name` (case-insensitive).
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn remove(&mut self, name: &str) {
        self.0.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
    }

    pub fn append(&mut self, name: &str, value: &str) {
        self.0.push((name.to_string(), value.to_string()));
    }

    /// Replaces every `name` header with one `name: value`, or appends it.
    pub fn set(&mut self, name: &str, value: &str) {
        if let Some(pos) = self
            .0
            .iter()
            .position(|(k, _)| k.eq_ignore_ascii_case(name))
        {
            if let Some(slot) = self.0.get_mut(pos) {
                slot.1 = value.to_string();
            }
            let mut i = 0usize;
            self.0.retain(|(k, _)| {
                let keep = i <= pos || !k.eq_ignore_ascii_case(name);
                i += 1;
                keep
            });
        } else {
            self.append(name, value);
        }
    }

    /// True when a comma-separated `name` header lists `token`.
    #[must_use]
    pub fn has_token(&self, name: &str, token: &str) -> bool {
        self.0
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .flat_map(|(_, v)| v.split(','))
            .any(|t| t.trim().eq_ignore_ascii_case(token))
    }

    /// `Name: value` lines joined by `\r\n` (no trailing line break).
    #[must_use]
    pub fn to_block(&self) -> String {
        let mut out = String::new();
        for (i, (k, v)) in self.0.iter().enumerate() {
            if i > 0 {
                out.push_str("\r\n");
            }
            out.push_str(k);
            out.push_str(": ");
            out.push_str(v);
        }
        out
    }

    /// Parses `Name: value` lines (CRLF or LF); lines without a colon or
    /// with an empty name are dropped.
    #[must_use]
    pub fn from_block(block: &str) -> Self {
        let mut out = Vec::new();
        for line in block.split('\n') {
            let line = line.trim_end_matches('\r');
            if let Some((k, v)) = line.split_once(':') {
                let k = k.trim();
                if !k.is_empty() && is_token(k) {
                    out.push((k.to_string(), ows_trim(v).to_string()));
                }
            }
        }
        Self(out)
    }

    fn write_to(&self, out: &mut Vec<u8>) {
        for (k, v) in &self.0 {
            push_latin1(out, k);
            out.extend_from_slice(b": ");
            push_latin1(out, v);
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"\r\n");
    }
}

/// `HTTP/1.x` minor version.
pub type Minor = u8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestHead {
    pub method: String,
    pub target: String,
    pub minor: Minor,
    pub headers: Headers,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponseHead {
    pub minor: Minor,
    pub status: u16,
    pub reason: String,
    pub headers: Headers,
}

fn latin1(bytes: &[u8]) -> String {
    bytes.iter().map(|&b| char::from(b)).collect()
}

fn push_latin1(out: &mut Vec<u8>, s: &str) {
    // Every char came from one byte (or is ASCII from a rule); anything
    // wider is written as UTF-8.
    for c in s.chars() {
        match u8::try_from(u32::from(c)) {
            Ok(b) => out.push(b),
            Err(_) => {
                let mut tmp = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut tmp).as_bytes());
            }
        }
    }
}

/// Trims HTTP optional whitespace (space / tab only; a Latin-1 0xA0 byte
/// is data).
fn ows_trim(s: &str) -> &str {
    s.trim_matches([' ', '\t'])
}

fn is_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

fn parse_version(v: &str) -> Option<Minor> {
    match v {
        "HTTP/1.1" => Some(1),
        "HTTP/1.0" => Some(0),
        _ => None,
    }
}

/// Splits a head (without the final blank line) into its first line and
/// headers. `None` when a header line is malformed or there are too many.
fn split_head(head: &[u8]) -> Option<(String, Headers)> {
    let text = latin1(head);
    let mut lines = text.split('\n').map(|l| l.trim_end_matches('\r'));
    let first = lines.next()?.to_string();
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            return None; // obsolete line folding
        }
        let (k, v) = line.split_once(':')?;
        if !is_token(k) {
            return None;
        }
        headers.push((k.to_string(), ows_trim(v).to_string()));
        if headers.len() > limits::HTTP_MAX_HEADERS {
            return None;
        }
    }
    Some((first, Headers(headers)))
}

impl RequestHead {
    /// Parses a request head. `None` when it is not an HTTP/1.x request.
    #[must_use]
    pub fn parse(head: &[u8]) -> Option<Self> {
        let (first, headers) = split_head(head)?;
        let mut parts = first.split(' ');
        let method = parts.next()?;
        let target = parts.next()?;
        let minor = parse_version(parts.next()?)?;
        if parts.next().is_some() || !is_token(method) || target.is_empty() {
            return None;
        }
        Some(Self {
            method: method.to_string(),
            target: target.to_string(),
            minor,
            headers,
        })
    }

    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        push_latin1(&mut out, &self.method);
        out.push(b' ');
        push_latin1(&mut out, &self.target);
        out.extend_from_slice(if self.minor == 0 {
            b" HTTP/1.0\r\n"
        } else {
            b" HTTP/1.1\r\n"
        });
        self.headers.write_to(&mut out);
        out
    }

    /// Body framing of this request; `None` when the framing is invalid.
    #[must_use]
    pub fn framing(&self) -> Option<Framing> {
        if self.headers.get("transfer-encoding").is_some() {
            return is_chunked_last(&self.headers).then_some(Framing::Chunked);
        }
        match content_length(&self.headers)? {
            Some(0) | None => Some(Framing::None),
            Some(n) => Some(Framing::Length(n)),
        }
    }

    /// The client wants the connection kept open after this exchange.
    #[must_use]
    pub fn keep_alive(&self) -> bool {
        keep_alive(self.minor, &self.headers)
    }
}

impl ResponseHead {
    #[must_use]
    pub fn parse(head: &[u8]) -> Option<Self> {
        let (first, headers) = split_head(head)?;
        let mut parts = first.splitn(3, ' ');
        let minor = parse_version(parts.next()?)?;
        let code = parts.next()?;
        if code.len() != 3 {
            return None;
        }
        let status = code
            .parse::<u16>()
            .ok()
            .filter(|s| (100..=999).contains(s))?;
        Some(Self {
            minor,
            status,
            reason: parts.next().unwrap_or("").to_string(),
            headers,
        })
    }

    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(if self.minor == 0 {
            b"HTTP/1.0 "
        } else {
            b"HTTP/1.1 "
        });
        out.extend_from_slice(self.status.to_string().as_bytes());
        out.push(b' ');
        push_latin1(&mut out, &self.reason);
        out.extend_from_slice(b"\r\n");
        self.headers.write_to(&mut out);
        out
    }

    /// Body framing of this response to a request with `method`.
    #[must_use]
    pub fn framing(&self, method: &str) -> Option<Framing> {
        if method.eq_ignore_ascii_case("HEAD")
            || (100..200).contains(&self.status)
            || self.status == 204
            || self.status == 304
        {
            return Some(Framing::None);
        }
        if self.headers.get("transfer-encoding").is_some() {
            return Some(if is_chunked_last(&self.headers) {
                Framing::Chunked
            } else {
                Framing::Close
            });
        }
        match content_length(&self.headers)? {
            Some(0) => Some(Framing::None),
            Some(n) => Some(Framing::Length(n)),
            None => Some(Framing::Close),
        }
    }

    #[must_use]
    pub fn keep_alive(&self) -> bool {
        keep_alive(self.minor, &self.headers)
    }
}

fn keep_alive(minor: Minor, headers: &Headers) -> bool {
    if headers.has_token("connection", "close") {
        return false;
    }
    minor >= 1 || headers.has_token("connection", "keep-alive")
}

fn is_chunked_last(headers: &Headers) -> bool {
    headers
        .0
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("transfer-encoding"))
        .flat_map(|(_, v)| v.split(','))
        .map(str::trim)
        .rfind(|t| !t.is_empty())
        .is_some_and(|t| t.eq_ignore_ascii_case("chunked"))
}

/// `Ok(None)` without the header; `None` when values are invalid or differ.
fn content_length(headers: &Headers) -> Option<Option<u64>> {
    let mut found: Option<u64> = None;
    for (_, v) in headers
        .0
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("content-length"))
    {
        for part in v.split(',') {
            let part = part.trim();
            if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let n = part.parse::<u64>().ok()?;
            if found.is_some_and(|f| f != n) {
                return None;
            }
            found = Some(n);
        }
    }
    Some(found)
}

/// How a body is delimited.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Framing {
    None,
    Length(u64),
    Chunked,
    /// Until the connection closes (responses only).
    Close,
}

/// A stream with a read-ahead buffer.
pub struct Conn<S> {
    pub io: S,
    buf: Vec<u8>,
}

impl<S: AsyncRead + Unpin> Conn<S> {
    pub fn new(io: S, prefix: Vec<u8>) -> Self {
        Self { io, buf: prefix }
    }

    /// Bytes already read but not consumed.
    pub fn take_buffered(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.buf)
    }

    async fn fill(&mut self) -> std::io::Result<usize> {
        let mut chunk = vec![0u8; limits::HTTP_READ_PIECE];
        let n = self.io.read(&mut chunk).await?;
        self.buf
            .extend_from_slice(chunk.get(..n).unwrap_or_default());
        Ok(n)
    }

    /// Whether the stream starts like an HTTP request line (an upper-case
    /// method and a space). `None` when it closes before the first byte.
    pub async fn looks_like_http(&mut self) -> std::io::Result<Option<bool>> {
        loop {
            let start = self
                .buf
                .iter()
                .position(|&b| b != b'\r' && b != b'\n')
                .unwrap_or(self.buf.len());
            let line = self.buf.get(start..).unwrap_or_default();
            if let Some(sp) = line.iter().position(|&b| b == b' ') {
                let method = line.get(..sp).unwrap_or_default();
                return Ok(Some(
                    (1..=16).contains(&method.len()) && method.iter().all(u8::is_ascii_uppercase),
                ));
            }
            if line.len() > 16 || line.iter().any(|b| !b.is_ascii_uppercase()) {
                return Ok(Some(false));
            }
            if self.fill().await? == 0 {
                return Ok(if self.buf.is_empty() {
                    None
                } else {
                    Some(false)
                });
            }
        }
    }

    /// Reads one head up to and excluding the blank line. `Ok(None)` on a
    /// clean close before the first byte (leading blank lines are skipped).
    pub async fn read_head(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        let mut searched = 0usize;
        loop {
            while self.buf.first() == Some(&b'\r') || self.buf.first() == Some(&b'\n') {
                self.buf.remove(0);
            }
            if let Some(end) = find_head_end(&self.buf, searched) {
                let rest = self.buf.split_off(end.1);
                let mut head = std::mem::replace(&mut self.buf, rest);
                head.truncate(end.0);
                return Ok(Some(head));
            }
            searched = self.buf.len().saturating_sub(3);
            if self.buf.len() > limits::HTTP_HEAD_MAX {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "HTTP head too large",
                ));
            }
            if self.fill().await? == 0 {
                return if self.buf.is_empty() {
                    Ok(None)
                } else {
                    Err(std::io::ErrorKind::UnexpectedEof.into())
                };
            }
        }
    }

    async fn read_line(&mut self) -> std::io::Result<Vec<u8>> {
        loop {
            if let Some(pos) = self.buf.iter().position(|&b| b == b'\n') {
                let rest = self.buf.split_off(pos + 1);
                let mut line = std::mem::replace(&mut self.buf, rest);
                line.pop();
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                return Ok(line);
            }
            if self.buf.len() > limits::HTTP_CHUNK_LINE_MAX {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "chunk line too long",
                ));
            }
            if self.fill().await? == 0 {
                return Err(std::io::ErrorKind::UnexpectedEof.into());
            }
        }
    }

    /// Up to `max` bytes; empty at end of stream.
    async fn read_up_to(&mut self, max: usize) -> std::io::Result<Vec<u8>> {
        if self.buf.is_empty() && self.fill().await? == 0 {
            return Ok(Vec::new());
        }
        let n = self.buf.len().min(max);
        let rest = self.buf.split_off(n);
        Ok(std::mem::replace(&mut self.buf, rest))
    }
}

/// End of the head: (end of head text, start of what follows).
fn find_head_end(buf: &[u8], from: usize) -> Option<(usize, usize)> {
    let mut i = from;
    while let Some(&b) = buf.get(i) {
        if b == b'\n' {
            let text_end = if i > 0 && buf.get(i - 1) == Some(&b'\r') {
                i - 1
            } else {
                i
            };
            if buf.get(i + 1) == Some(&b'\n') {
                return Some((text_end, i + 2));
            }
            if buf.get(i + 1) == Some(&b'\r') && buf.get(i + 2) == Some(&b'\n') {
                return Some((text_end, i + 3));
            }
        }
        i += 1;
    }
    None
}

/// Reads one body piece by piece, decoding `chunked`.
pub struct BodyReader {
    framing: Framing,
    remaining: u64,
    in_chunk: bool,
    done: bool,
}

impl BodyReader {
    #[must_use]
    pub fn new(framing: Framing) -> Self {
        Self {
            framing,
            remaining: match framing {
                Framing::Length(n) => n,
                _ => 0,
            },
            in_chunk: false,
            done: matches!(framing, Framing::None),
        }
    }

    /// Next piece of body data; `None` once the body is complete.
    pub async fn next<S: AsyncRead + Unpin>(
        &mut self,
        conn: &mut Conn<S>,
    ) -> std::io::Result<Option<Vec<u8>>> {
        if self.done {
            return Ok(None);
        }
        match self.framing {
            Framing::None => Ok(None),
            Framing::Length(_) => {
                let want = usize::try_from(self.remaining)
                    .unwrap_or(usize::MAX)
                    .min(limits::HTTP_READ_PIECE);
                let piece = conn.read_up_to(want).await?;
                if piece.is_empty() {
                    return Err(std::io::ErrorKind::UnexpectedEof.into());
                }
                self.remaining -= piece.len() as u64;
                self.done = self.remaining == 0;
                Ok(Some(piece))
            }
            Framing::Close => {
                let piece = conn.read_up_to(limits::HTTP_READ_PIECE).await?;
                if piece.is_empty() {
                    self.done = true;
                    return Ok(None);
                }
                Ok(Some(piece))
            }
            Framing::Chunked => loop {
                if self.in_chunk {
                    if self.remaining == 0 {
                        let crlf = conn.read_line().await?;
                        if !crlf.is_empty() {
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                "bad chunk terminator",
                            ));
                        }
                        self.in_chunk = false;
                        continue;
                    }
                    let want = usize::try_from(self.remaining)
                        .unwrap_or(usize::MAX)
                        .min(limits::HTTP_READ_PIECE);
                    let piece = conn.read_up_to(want).await?;
                    if piece.is_empty() {
                        return Err(std::io::ErrorKind::UnexpectedEof.into());
                    }
                    self.remaining -= piece.len() as u64;
                    return Ok(Some(piece));
                }
                let line = conn.read_line().await?;
                let size_text = latin1(&line);
                let size_text = size_text.split(';').next().unwrap_or("").trim();
                let size = u64::from_str_radix(size_text, 16).map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::InvalidData, "bad chunk size")
                })?;
                if size == 0 {
                    // Trailers are read and dropped.
                    loop {
                        if conn.read_line().await?.is_empty() {
                            break;
                        }
                    }
                    self.done = true;
                    return Ok(None);
                }
                self.remaining = size;
                self.in_chunk = true;
            },
        }
    }
}

/// Writes body pieces in the given framing (`Length` / `Close` / `None`
/// raw, `Chunked` re-chunked).
pub struct BodyWriter {
    chunked: bool,
}

impl BodyWriter {
    #[must_use]
    pub fn new(framing: Framing) -> Self {
        Self {
            chunked: framing == Framing::Chunked,
        }
    }

    pub async fn write<W: AsyncWrite + Unpin>(
        &mut self,
        w: &mut W,
        data: &[u8],
    ) -> std::io::Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        if self.chunked {
            w.write_all(format!("{:x}\r\n", data.len()).as_bytes())
                .await?;
            w.write_all(data).await?;
            w.write_all(b"\r\n").await
        } else {
            w.write_all(data).await
        }
    }

    pub async fn finish<W: AsyncWrite + Unpin>(&mut self, w: &mut W) -> std::io::Result<()> {
        if self.chunked {
            w.write_all(b"0\r\n\r\n").await?;
        }
        w.flush().await
    }
}

/// Streams a whole body from `src` to `dst`, keeping its framing.
pub async fn copy_body<R, W>(
    src: &mut Conn<R>,
    dst: &mut W,
    framing: Framing,
) -> std::io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut reader = BodyReader::new(framing);
    let mut writer = BodyWriter::new(framing);
    while let Some(piece) = reader.next(src).await? {
        writer.write(dst, &piece).await?;
    }
    writer.finish(dst).await
}

/// Reads a whole body up to `limit` bytes. `Err(collected)` (inside `Ok`)
/// when it is larger: the reader then stands right after `collected`.
pub async fn read_body_limited<S: AsyncRead + Unpin>(
    src: &mut Conn<S>,
    reader: &mut BodyReader,
    limit: usize,
) -> std::io::Result<Result<Vec<u8>, Vec<u8>>> {
    let mut out = Vec::new();
    while let Some(piece) = reader.next(src).await? {
        out.extend_from_slice(&piece);
        if out.len() > limit {
            return Ok(Err(out));
        }
    }
    Ok(Ok(out))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn request_round_trip_and_framing() {
        let raw =
            b"POST /a?b=1 HTTP/1.1\r\nHost: x.test\r\nContent-Length: 5\r\nX-B: \xe4\xbd\xa0\r\n";
        let req = RequestHead::parse(raw).unwrap();
        assert_eq!(req.method, "POST");
        assert_eq!(req.target, "/a?b=1");
        assert_eq!(req.framing(), Some(Framing::Length(5)));
        assert!(req.keep_alive());
        let mut expect = raw.to_vec();
        expect.extend_from_slice(b"\r\n");
        assert_eq!(req.to_bytes(), expect, "bytes survive unchanged");

        let chunked = RequestHead::parse(
            b"PUT / HTTP/1.1\r\nTransfer-Encoding: gzip, chunked\r\nContent-Length: 3",
        )
        .unwrap();
        assert_eq!(chunked.framing(), Some(Framing::Chunked));
        let bad = RequestHead::parse(b"GET / HTTP/1.1\r\nContent-Length: 3, 4").unwrap();
        assert_eq!(bad.framing(), None);
        assert!(RequestHead::parse(b"GET / HTTP/2\r\n").is_none());
        assert!(RequestHead::parse(b"\x16\x03\x01\x02").is_none());
        assert!(RequestHead::parse(b"GET / HTTP/1.1\r\n folded").is_none());
        let old = RequestHead::parse(b"GET / HTTP/1.0\r\nHost: a").unwrap();
        assert!(!old.keep_alive());
    }

    #[test]
    fn response_framing() {
        let r = ResponseHead::parse(b"HTTP/1.1 204 No Content\r\nContent-Length: 10").unwrap();
        assert_eq!(r.framing("GET"), Some(Framing::None));
        let r = ResponseHead::parse(b"HTTP/1.1 200 OK\r\nContent-Length: 10").unwrap();
        assert_eq!(r.framing("HEAD"), Some(Framing::None));
        assert_eq!(r.framing("GET"), Some(Framing::Length(10)));
        let r = ResponseHead::parse(b"HTTP/1.1 200 OK").unwrap();
        assert_eq!(r.framing("GET"), Some(Framing::Close));
        let r = ResponseHead::parse(b"HTTP/1.0 200").unwrap();
        assert_eq!(r.reason, "");
        assert!(!r.keep_alive());
    }

    #[test]
    fn header_edits() {
        let mut h = Headers::from_block("A: 1\r\nB: 2\r\na: 3\nbad line\r\n: x");
        assert_eq!(h.0.len(), 3);
        h.set("a", "9");
        assert_eq!(h.to_block(), "A: 9\r\nB: 2");
        h.remove("b");
        h.append("C", "x, keep-alive");
        assert!(h.has_token("c", "KEEP-ALIVE"));
    }

    #[tokio::test]
    async fn chunked_bodies_decode_and_reencode() {
        let wire = b"5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\nTrailer: x\r\n\r\nNEXT".to_vec();
        let mut conn = Conn::new(&wire[..], Vec::new());
        let mut out = Vec::new();
        copy_body(&mut conn, &mut out, Framing::Chunked)
            .await
            .unwrap();
        assert_eq!(out, b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n");
        assert_eq!(conn.take_buffered(), b"NEXT");

        let mut conn = Conn::new(&wire[..], Vec::new());
        let mut rd = BodyReader::new(Framing::Chunked);
        let body = read_body_limited(&mut conn, &mut rd, 64)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(body, b"hello world");
        let mut conn = Conn::new(&wire[..], Vec::new());
        let mut rd = BodyReader::new(Framing::Chunked);
        let over = read_body_limited(&mut conn, &mut rd, 4).await.unwrap();
        assert_eq!(over, Err(b"hello".to_vec()));
        assert_eq!(rd.next(&mut conn).await.unwrap(), Some(b" world".to_vec()));

        let mut conn = Conn::new(&b"5\r\nab"[..], Vec::new());
        let mut out = Vec::new();
        assert!(
            copy_body(&mut conn, &mut out, Framing::Chunked)
                .await
                .is_err()
        );
        let mut conn = Conn::new(&b"zz\r\n"[..], Vec::new());
        assert!(
            copy_body(&mut conn, &mut out, Framing::Chunked)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn http_is_told_from_other_bytes() {
        for (wire, want) in [
            (&b"GET / HTTP/1.1\r\n"[..], Some(true)),
            (b"\r\nPOST /", Some(true)),
            (b"\x16\x03\x01", Some(false)),
            (b"get / HTTP/1.1", Some(false)),
            (b"ABCDEFGHIJKLMNOPQ /", Some(false)),
            (b"GET", Some(false)),
            (b"", None),
        ] {
            let mut conn = Conn::new(wire, Vec::new());
            assert_eq!(conn.looks_like_http().await.unwrap(), want, "{wire:?}");
            if want.is_some() {
                assert_eq!(conn.take_buffered(), wire, "bytes stay buffered");
            }
        }
    }

    #[tokio::test]
    async fn heads_are_split_from_what_follows() {
        let wire = b"\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\nBODYGET /2 HTTP/1.1\n\n".to_vec();
        let mut conn = Conn::new(&wire[..], Vec::new());
        let h = conn.read_head().await.unwrap().unwrap();
        assert_eq!(h, b"GET / HTTP/1.1\r\nHost: a");
        let mut rd = BodyReader::new(Framing::Length(4));
        assert_eq!(rd.next(&mut conn).await.unwrap(), Some(b"BODY".to_vec()));
        assert_eq!(rd.next(&mut conn).await.unwrap(), None);
        let h = conn.read_head().await.unwrap().unwrap();
        assert_eq!(h, b"GET /2 HTTP/1.1");
        assert!(conn.read_head().await.unwrap().is_none());
        let mut truncated = Conn::new(&b"GET / HTTP/1.1\r\nHo"[..], Vec::new());
        assert!(truncated.read_head().await.is_err());
    }
}
