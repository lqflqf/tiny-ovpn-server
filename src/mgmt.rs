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
    /// OpenVPN completed its start: the tunnel has its addresses.
    Connected,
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
        // `>STATE:TIME,NAME,...`
        if let Some(rest) = line.strip_prefix(">STATE:")
            && rest.split(',').nth(1) == Some("CONNECTED")
        {
            return Some(Message::Connected);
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
    // Work on bytes and trim only ASCII whitespace: the management interface
    // sends ASCII.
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
    // The bytes are valid UTF-8, because quote_bytes adds and removes only
    // ASCII bytes, and no byte of a multi-byte UTF-8 character is ASCII.
    String::from_utf8(quote_bytes(s.as_bytes())).unwrap_or_default()
}

/// The bytes of [`quote`]: `"`, the escape of each byte (see
/// [`escape_byte`]), then `"`.
fn quote_bytes(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 * s.len() + 2);
    out.push(b'"');
    for &b in s {
        let (escaped, len) = escape_byte(b);
        out.extend_from_slice(&escaped[..len]);
    }
    out.push(b'"');
    out
}

/// The escape of one byte for [`quote`], and its length: nothing for CR and
/// LF, `\` and the byte for `"` and `\`, and the byte for all other bytes.
fn escape_byte(b: u8) -> ([u8; 2], usize) {
    match b {
        b'\n' | b'\r' => ([0, 0], 0),
        b'"' | b'\\' => ([b'\\', b], 2),
        _ => ([b, 0], 1),
    }
}

/// Command: authorize a client without client-connect configuration.
pub fn cmd_client_auth(cid: u64, kid: u64) -> String {
    format!("client-auth-nt {cid} {kid}")
}

/// Command block: authorize a client and set its `data-ciphers` list. The
/// block has three lines and ends with a line end. The list must contain
/// only cipher names and `:`, because OpenVPN reads it as client config.
pub fn cmd_client_auth_ciphers(cid: u64, kid: u64, data_ciphers: &str) -> Result<String> {
    let valid = !data_ciphers.is_empty()
        && data_ciphers
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b':');
    if !valid {
        bail!("invalid data-ciphers list '{data_ciphers}'");
    }
    Ok(format!(
        "client-auth {cid} {kid}\ndata-ciphers {data_ciphers}\nEND\n"
    ))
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
        Ok(Self::from_stream(stream))
    }

    /// Use a connected stream. Start the task that reads the messages.
    fn from_stream(stream: UnixStream) -> (Self, mpsc::Receiver<Message>) {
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
        (Self { writer }, rx)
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

    /// Authorize a client and set its `data-ciphers` list
    /// ([`cmd_client_auth_ciphers`]). Write the complete block in one write.
    ///
    /// OpenVPN reads all lines after `client-auth` as client config until
    /// `END`. If the write fails, shut down the socket, so that OpenVPN does
    /// not read the next commands as config. The read task then stops, and
    /// the daemon sees a lost connection.
    pub async fn send_client_auth(&mut self, cid: u64, kid: u64, data_ciphers: &str) -> Result<()> {
        let block = cmd_client_auth_ciphers(cid, kid, data_ciphers)?;
        tracing::debug!(command = "client-auth", "management command");
        let written = match self.writer.write_all(block.as_bytes()).await {
            Ok(()) => self.writer.flush().await,
            Err(e) => Err(e),
        };
        if let Err(e) = written {
            if let Err(e2) = self.writer.shutdown().await {
                tracing::debug!("cannot shut down the management socket: {e2}");
            }
            return Err(e).context("cannot send client-auth");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::{all_bytes, each_str};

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
    fn parses_only_the_connected_state() {
        let mut p = Parser::default();
        let msgs = feed_all(
            &mut p,
            &[
                ">STATE:1798016058,ASSIGN_IP,,10.13.20.1,,,,",
                ">STATE:1798016058,CONNECTED,SUCCESS,10.13.20.1,,,127.0.0.1,443",
                ">STATE:1798016059,EXITING,CONNECTED,,,,,",
            ],
        );
        assert!(matches!(msgs[0], Message::Other(_)));
        assert_eq!(msgs[1], Message::Connected);
        assert!(matches!(msgs[2], Message::Other(_)));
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

    #[test]
    fn client_auth_block() {
        assert_eq!(
            cmd_client_auth_ciphers(3, 1, "AES-128-GCM:AES-256-GCM").unwrap(),
            "client-auth 3 1\ndata-ciphers AES-128-GCM:AES-256-GCM\nEND\n"
        );
        for bad in ["", "AES-128-GCM\nEND", "AES-128-GCM END", "a;b"] {
            assert!(cmd_client_auth_ciphers(3, 1, bad).is_err(), "{bad:?}");
        }
    }

    #[tokio::test]
    async fn client_auth_block_is_sent_complete() {
        use tokio::io::AsyncReadExt;
        let (ours, mut theirs) = UnixStream::pair().unwrap();
        let (mut conn, _rx) = Connection::from_stream(ours);
        conn.send_client_auth(7, 2, "CHACHA20-POLY1305:AES-256-GCM:AES-128-GCM")
            .await
            .unwrap();
        conn.send("status").await.unwrap();
        drop(conn);
        let mut got = String::new();
        theirs.read_to_string(&mut got).await.unwrap();
        assert_eq!(
            got,
            "client-auth 7 2\n\
             data-ciphers CHACHA20-POLY1305:AES-256-GCM:AES-128-GCM\n\
             END\n\
             status\n"
        );
    }

    /// Read a quoted string back as the management interface reads it.
    /// Return `None` if the string is not `"`, escaped content, `"`.
    fn unquote(q: &str) -> Option<String> {
        let mut chars = q.strip_prefix('"')?.chars();
        let mut out = String::new();
        loop {
            match chars.next()? {
                '"' => return chars.next().is_none().then_some(out),
                '\\' => match chars.next()? {
                    c @ ('"' | '\\') => out.push(c),
                    _ => return None,
                },
                '\r' | '\n' => return None,
                c => out.push(c),
            }
        }
    }

    /// For all inputs up to 3 bytes, and for longer inputs from the special
    /// characters: the output is one quoted string with no CR or LF, and its
    /// content is the input without CR and LF.
    #[test]
    fn quote_round_trip() {
        let check = |s: &str| {
            let expected: String = s.chars().filter(|c| !matches!(c, '\r' | '\n')).collect();
            assert_eq!(unquote(&quote(s)).as_deref(), Some(&*expected), "{s:?}");
        };
        each_str(&all_bytes(), 3, check);
        each_str(b"a\"\\\r\n \xc3\xa9", 6, check);
    }

    /// No panic for all inputs up to 3 bytes, and for each kind followed by
    /// short field text. A result has a KID only for CONNECT and REAUTH.
    #[test]
    fn client_fields_all_short_inputs() {
        use ClientEventKind::*;
        each_str(&all_bytes(), 3, |s| {
            assert_eq!(parse_client_fields(s), None)
        });
        let (mut some, mut none) = (0, 0);
        for kind in ["CONNECT", "REAUTH", "ESTABLISHED", "DISCONNECT", "CONNEC"] {
            each_str(b"09, -+x\xc3\xa9", 5, |rest| {
                match parse_client_fields(&format!("{kind}{rest}")) {
                    Some((k, _, kid)) => {
                        some += 1;
                        assert_eq!(kid.is_some(), matches!(k, Connect | Reauth));
                    }
                    None => none += 1,
                }
            });
        }
        assert!(some > 0 && none > 0);
        assert_eq!(parse_client_fields("CONNECT,18446744073709551616,1"), None);
    }
}
