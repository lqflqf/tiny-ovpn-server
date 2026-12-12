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
    // Work on bytes: the special characters are ASCII, and no byte of a
    // multi-byte UTF-8 character is ASCII. Kani is very slow on chars.
    let mut out = Vec::with_capacity(s.len() + 2);
    out.push(b'"');
    for &b in s.as_bytes() {
        if b == b'"' || b == b'\\' {
            out.push(b'\\');
        }
        if b != b'\n' && b != b'\r' {
            out.push(b);
        }
    }
    out.push(b'"');
    // The bytes are valid UTF-8, because only ASCII bytes were added or
    // removed. The Kani proof quote_grammar shows this for short inputs.
    String::from_utf8(out).unwrap_or_default()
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
    fn client_fields_of_each_kind() {
        use ClientEventKind::*;
        assert_eq!(
            parse_client_fields("CONNECT,5,1"),
            Some((Connect, 5, Some(1)))
        );
        assert_eq!(
            parse_client_fields("REAUTH, 7 , 2"),
            Some((Reauth, 7, Some(2)))
        );
        assert_eq!(
            parse_client_fields("ESTABLISHED,8"),
            Some((Established, 8, None))
        );
        assert_eq!(
            parse_client_fields("DISCONNECT,9"),
            Some((Disconnect, 9, None))
        );
        assert_eq!(parse_client_fields("CONNECT,5"), None);
        assert_eq!(parse_client_fields("CONNECT,x,1"), None);
        assert_eq!(parse_client_fields("ADDRESS,1,2"), None);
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
    use crate::kani_util::any_str;

    /// True if `q` agrees with the grammar of a quoted string: `"`, then
    /// bytes other than `"`, `\`, CR and LF or the escapes `\"` and `\\`,
    /// then `"`. The check works on bytes: all special characters are ASCII,
    /// and no byte of a multi-byte UTF-8 character is ASCII.
    fn agrees_with_grammar(q: &[u8]) -> bool {
        let Some(inner) = q.strip_prefix(b"\"").and_then(|r| r.strip_suffix(b"\"")) else {
            return false;
        };
        let mut bytes = inner.iter();
        while let Some(&b) = bytes.next() {
            match b {
                b'\\' => {
                    if !matches!(bytes.next(), Some(b'"' | b'\\')) {
                        return false;
                    }
                }
                b'"' | b'\n' | b'\r' => return false,
                _ => {}
            }
        }
        true
    }

    fn check_quote<const N: usize>() {
        let bytes: [u8; N] = kani::any();
        let Ok(s) = std::str::from_utf8(&bytes) else {
            return;
        };
        let q = quote(s);
        assert!(agrees_with_grammar(q.as_bytes()));
        let has = |c: u8| bytes.contains(&c);
        kani::cover!(has(b'"') && has(b'\\'));
        kani::cover!(has(b'\n') && has(b'\r'));
    }

    /// The output agrees with the grammar: it starts and ends
    /// with `"`, it has no CR or LF, and each `"` and `\` of the content has a
    /// `\` before it. One check for each length from 0 to 2 bytes: Kani is
    /// much faster on a fixed length. The unit tests check the content.
    #[kani::proof]
    #[kani::unwind(8)]
    #[kani::solver(kissat)]
    fn quote_grammar() {
        check_quote::<0>();
        check_quote::<1>();
        check_quote::<2>();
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
}
