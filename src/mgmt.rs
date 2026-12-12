//! OpenVPN management interface client.
//!
//! Only the daemon connects to the management socket, because the management
//! interface accepts one client at a time.

use std::collections::HashMap;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::net::unix::OwnedWriteHalf;
use tokio::sync::mpsc;

/// Kind of a `>CLIENT:` notification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientEventKind {
    Connect,
    Reauth,
    Established,
    Disconnect,
}

/// A `>CLIENT:` notification with its environment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientEvent {
    pub kind: ClientEventKind,
    pub cid: u64,
    /// Key ID. Only CONNECT and REAUTH have it.
    pub kid: Option<u64>,
    pub env: HashMap<String, String>,
}

impl ClientEvent {
    pub fn env(&self, name: &str) -> Option<&str> {
        self.env.get(name).map(String::as_str)
    }
}

/// A message from the management interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    Client(ClientEvent),
    ByteCount {
        cid: u64,
        bytes_in: u64,
        bytes_out: u64,
    },
    Hold(String),
    Info(String),
    Success(String),
    Error(String),
    /// Other real-time notifications (for example `>LOG`, `>STATE`).
    Other(String),
}

/// Incremental parser. `>CLIENT:` notifications span several lines: the
/// header line, then `>CLIENT:ENV,name=value` lines, then `>CLIENT:ENV,END`.
#[derive(Debug, Default)]
pub struct Parser {
    pending: Option<ClientEvent>,
}

impl Parser {
    /// Feed one line (without the line end). Return a message when one is complete.
    pub fn feed(&mut self, line: &str) -> Option<Message> {
        let line = line.trim_end_matches('\r');
        if let Some(rest) = line.strip_prefix(">CLIENT:ENV,") {
            let ev = self.pending.as_mut()?;
            if rest == "END" {
                return self.pending.take().map(Message::Client);
            }
            if let Some((k, v)) = rest.split_once('=') {
                ev.env.insert(k.to_string(), v.to_string());
            }
            return None;
        }
        if let Some(rest) = line.strip_prefix(">CLIENT:") {
            if let Some(ev) = parse_client_header(rest) {
                self.pending = Some(ev);
                return None;
            }
            return Some(Message::Other(line.to_string()));
        }
        if let Some(rest) = line.strip_prefix(">BYTECOUNT_CLI:") {
            let mut it = rest.split(',').map(|s| s.trim().parse::<u64>());
            if let (Some(Ok(cid)), Some(Ok(bytes_in)), Some(Ok(bytes_out))) =
                (it.next(), it.next(), it.next())
            {
                return Some(Message::ByteCount {
                    cid,
                    bytes_in,
                    bytes_out,
                });
            }
            return Some(Message::Other(line.to_string()));
        }
        if let Some(rest) = line.strip_prefix(">HOLD:") {
            return Some(Message::Hold(rest.to_string()));
        }
        if let Some(rest) = line.strip_prefix(">INFO:") {
            return Some(Message::Info(rest.to_string()));
        }
        if let Some(rest) = line.strip_prefix("SUCCESS:") {
            return Some(Message::Success(rest.trim().to_string()));
        }
        if let Some(rest) = line.strip_prefix("ERROR:") {
            return Some(Message::Error(rest.trim().to_string()));
        }
        Some(Message::Other(line.to_string()))
    }
}

fn parse_client_header(rest: &str) -> Option<ClientEvent> {
    let (kind, cid, kid) = parse_client_fields(rest)?;
    Some(ClientEvent {
        kind,
        cid,
        kid,
        env: HashMap::new(),
    })
}

/// Parse `KIND,CID[,KID]` of a `>CLIENT:` line. CONNECT and REAUTH have a KID.
fn parse_client_fields(rest: &str) -> Option<(ClientEventKind, u64, Option<u64>)> {
    // Work on bytes: the management interface sends ASCII, and Kani is very
    // slow on UTF-8 decoding and on the Unicode whitespace of `str::trim`.
    let mut parts = rest.as_bytes().split(|b| *b == b',');
    let kind = match parts.next()? {
        b"CONNECT" => ClientEventKind::Connect,
        b"REAUTH" => ClientEventKind::Reauth,
        b"ESTABLISHED" => ClientEventKind::Established,
        b"DISCONNECT" => ClientEventKind::Disconnect,
        _ => return None,
    };
    let number =
        |part: &[u8]| -> Option<u64> { std::str::from_utf8(part.trim_ascii()).ok()?.parse().ok() };
    let cid = number(parts.next()?)?;
    let kid = match kind {
        ClientEventKind::Connect | ClientEventKind::Reauth => Some(number(parts.next()?)?),
        _ => None,
    };
    Some((kind, cid, kid))
}

/// Quote a string for a management command.
pub fn quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    // Find the special characters as bytes. They are ASCII, and no byte of a
    // multi-byte UTF-8 character is ASCII, so each index is a char boundary.
    // This needs no UTF-8 decoding, which is slow in Kani.
    let mut rest = s;
    while let Some(i) = rest
        .bytes()
        .position(|b| matches!(b, b'"' | b'\\' | b'\n' | b'\r'))
    {
        out.push_str(&rest[..i]);
        match rest.as_bytes()[i] {
            b'"' => out.push_str("\\\""),
            b'\\' => out.push_str("\\\\"),
            _ => {}
        }
        rest = &rest[i + 1..];
    }
    out.push_str(rest);
    out.push('"');
    out
}

/// Command: authorize a client without client-connect configuration.
pub fn cmd_client_auth(cid: u64, kid: u64) -> String {
    format!("client-auth-nt {cid} {kid}")
}

/// Command: deny a client. With `temporary`, clients 2.6 and later try again.
// ohmyrust:allow RAW_BOOL_PARAM reason="the bool adds the TEMP keyword of client-deny, and the doc comment names it"
pub fn cmd_client_deny(cid: u64, kid: u64, reason: &str, temporary: bool) -> String {
    if temporary {
        format!("client-deny {cid} {kid} {} \"TEMP\"", quote(reason))
    } else {
        format!("client-deny {cid} {kid} {}", quote(reason))
    }
}

/// Command: disconnect a client. With `halt`, the client does not reconnect.
// ohmyrust:allow RAW_BOOL_PARAM reason="the bool adds the HALT keyword of client-kill, and the doc comment names it"
pub fn cmd_client_kill(cid: u64, halt: bool) -> String {
    if halt {
        format!("client-kill {cid} HALT")
    } else {
        format!("client-kill {cid}")
    }
}

/// Connection to the management socket.
pub struct Connection {
    writer: OwnedWriteHalf,
}

impl Connection {
    /// Connect to the socket. OpenVPN creates it a short time after the start,
    /// so try again until `timeout`.
    pub async fn connect(
        path: &Path,
        timeout: Duration,
    ) -> Result<(Self, mpsc::Receiver<Message>)> {
        let deadline = tokio::time::Instant::now() + timeout;
        let stream = loop {
            match UnixStream::connect(path).await {
                Ok(s) => break s,
                Err(e) if tokio::time::Instant::now() < deadline => {
                    tracing::trace!("management socket not ready: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                Err(e) => {
                    return Err(e).with_context(|| {
                        format!("cannot connect to the management socket {}", path.display())
                    });
                }
            }
        };
        let (read, writer) = stream.into_split();
        let (tx, rx) = mpsc::channel(256);
        tokio::spawn(async move {
            let mut lines = BufReader::new(read).lines();
            let mut parser = Parser::default();
            loop {
                match lines.next_line().await {
                    Ok(Some(line)) => {
                        if let Some(msg) = parser.feed(&line)
                            && tx.send(msg).await.is_err()
                        {
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(e) => {
                        tracing::warn!("management socket read error: {e}");
                        break;
                    }
                }
            }
            // Dropping `tx` closes the channel. The daemon treats this as a lost connection.
        });
        Ok((Self { writer }, rx))
    }

    /// Send one command line. The answer (`SUCCESS:` or `ERROR:`) arrives as a [`Message`].
    pub async fn send(&mut self, cmd: &str) -> Result<()> {
        if cmd.contains('\n') {
            bail!("a management command must be one line");
        }
        tracing::debug!(
            command = cmd.split(' ').next().unwrap_or(""),
            "management command"
        );
        self.writer.write_all(cmd.as_bytes()).await?;
        self.writer.write_all(b"\n").await?;
        self.writer.flush().await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn feed_all(p: &mut Parser, lines: &[&str]) -> Vec<Message> {
        lines.iter().filter_map(|l| p.feed(l)).collect()
    }

    #[test]
    fn parses_connect_with_env() {
        let mut p = Parser::default();
        let msgs = feed_all(
            &mut p,
            &[
                ">INFO:OpenVPN Management Interface Version 5",
                ">CLIENT:CONNECT,3,1",
                ">CLIENT:ENV,common_name=abc",
                ">CLIENT:ENV,tls_serial_hex_0=0a:1b",
                ">CLIENT:ENV,untrusted_ip=198.51.100.7",
                ">CLIENT:ENV,END",
                "SUCCESS: client-auth command succeeded",
            ],
        );
        assert_eq!(msgs.len(), 3);
        assert!(matches!(msgs[0], Message::Info(_)));
        let Message::Client(ev) = &msgs[1] else {
            panic!("not a client event")
        };
        assert_eq!(ev.kind, ClientEventKind::Connect);
        assert_eq!((ev.cid, ev.kid), (3, Some(1)));
        assert_eq!(ev.env("tls_serial_hex_0"), Some("0a:1b"));
        assert_eq!(ev.env("untrusted_ip"), Some("198.51.100.7"));
        assert!(matches!(msgs[2], Message::Success(_)));
    }

    #[test]
    fn parses_disconnect_and_bytecount_and_hold() {
        let mut p = Parser::default();
        let msgs = feed_all(
            &mut p,
            &[
                ">HOLD:Waiting for hold release:0",
                ">CLIENT:DISCONNECT,9",
                ">CLIENT:ENV,bytes_received=10",
                ">CLIENT:ENV,END",
                ">BYTECOUNT_CLI:9,100,200",
                ">CLIENT:ADDRESS,9,10.13.20.2,1",
            ],
        );
        assert_eq!(msgs[0], Message::Hold("Waiting for hold release:0".into()));
        let Message::Client(ev) = &msgs[1] else {
            panic!("not a client event")
        };
        assert_eq!(
            (ev.kind, ev.cid, ev.kid),
            (ClientEventKind::Disconnect, 9, None)
        );
        assert_eq!(
            msgs[2],
            Message::ByteCount {
                cid: 9,
                bytes_in: 100,
                bytes_out: 200
            }
        );
        assert!(matches!(msgs[3], Message::Other(_)));
    }

    #[test]
    fn quote_escapes_and_drops_line_breaks() {
        assert_eq!(quote(""), r#""""#);
        assert_eq!(quote(r#"a\b"c"#), r#""a\\b\"c""#);
        assert_eq!(quote("x\r\ny\n"), r#""xy""#);
        assert_eq!(quote("\u{e9}\"\u{fc}"), "\"\u{e9}\\\"\u{fc}\"");
    }

    #[test]
    fn commands_are_formatted() {
        assert_eq!(cmd_client_auth(1, 2), "client-auth-nt 1 2");
        assert_eq!(
            cmd_client_deny(1, 2, "database timeout", true),
            "client-deny 1 2 \"database timeout\" \"TEMP\""
        );
        assert_eq!(
            cmd_client_deny(1, 2, "a\"b", false),
            "client-deny 1 2 \"a\\\"b\""
        );
        assert_eq!(cmd_client_kill(4, true), "client-kill 4 HALT");
        assert_eq!(cmd_client_kill(4, false), "client-kill 4");
    }
}

#[cfg(kani)]
mod verification {
    use super::*;
    use crate::kani_util::{any_decimal, any_str};

    /// Decode the output of [`quote`]. Return `None` if the text does not
    /// agree with the grammar: `"`, then bytes other than `"`, `\`, CR and LF
    /// or the escapes `\"` and `\\`, then `"`. The decoder works on bytes:
    /// all special characters are ASCII, and no byte of a multi-byte UTF-8
    /// character is ASCII. Kani is slow on UTF-8 decoding.
    fn unquote(q: &[u8]) -> Option<Vec<u8>> {
        let inner = q.strip_prefix(b"\"")?.strip_suffix(b"\"")?;
        let mut out = Vec::new();
        let mut bytes = inner.iter();
        while let Some(&b) = bytes.next() {
            match b {
                b'\\' => match bytes.next()? {
                    &e @ (b'"' | b'\\') => out.push(e),
                    _ => return None,
                },
                b'"' | b'\n' | b'\r' => return None,
                b => out.push(b),
            }
        }
        Some(out)
    }

    /// The output agrees with the grammar of `unquote`, and decodes to the
    /// input without CR and LF.
    #[kani::proof]
    #[kani::unwind(9)]
    fn quote_round_trip() {
        let bytes: [u8; 3] = kani::any();
        let Some(s) = any_str(&bytes) else { return };
        let q = quote(s);
        let expected: Vec<u8> = s.bytes().filter(|b| !matches!(b, b'\n' | b'\r')).collect();
        assert_eq!(unquote(q.as_bytes()), Some(expected));
        let has = |c: u8| s.as_bytes().contains(&c);
        kani::cover!(has(b'"') && has(b'\\'));
        kani::cover!(has(b'\n') && has(b'\r'));
        kani::cover!(s.len() == 3 && bytes[0] >= 0xe0);
    }

    /// No panic for any input.
    #[kani::proof]
    #[kani::unwind(8)]
    fn client_fields_no_panic() {
        let bytes: [u8; 6] = kani::any();
        let Some(s) = any_str(&bytes) else { return };
        let r = parse_client_fields(s);
        kani::cover!(r.is_none());
    }

    /// Make the header `NAME,CID[,KID]` of KIND with arbitrary 2-digit numbers,
    /// and check that the parse result is correct.
    fn check_round_trip(kind: ClientEventKind, name: &str) {
        let (cid, cid_text) = any_decimal::<2>();
        let (kid, kid_text) = any_decimal::<2>();
        let has_kid = matches!(kind, ClientEventKind::Connect | ClientEventKind::Reauth);
        let mut line = String::from(name);
        line.push(',');
        line.push_str(&cid_text);
        if has_kid {
            line.push(',');
            line.push_str(&kid_text);
        }
        assert_eq!(
            parse_client_fields(&line),
            Some((kind, cid, has_kid.then_some(kid)))
        );
        kani::cover!(cid == 99 && (!has_kid || kid == 99));
    }

    /// A header that OpenVPN sends is parsed correctly: one proof for each
    /// kind, because Kani is slow on an arbitrary choice between them.
    #[kani::proof]
    #[kani::unwind(17)]
    fn client_fields_connect() {
        check_round_trip(ClientEventKind::Connect, "CONNECT");
    }

    #[kani::proof]
    #[kani::unwind(17)]
    fn client_fields_reauth() {
        check_round_trip(ClientEventKind::Reauth, "REAUTH");
    }

    #[kani::proof]
    #[kani::unwind(17)]
    fn client_fields_established() {
        check_round_trip(ClientEventKind::Established, "ESTABLISHED");
    }

    #[kani::proof]
    #[kani::unwind(17)]
    fn client_fields_disconnect() {
        check_round_trip(ClientEventKind::Disconnect, "DISCONNECT");
    }
}
