//! Native Sendmail / Postfix Milter v6 binary wire protocol client
//! (modeled after Postfix `src/milter/milter8.c`).
//!
//! Connects over TCP to a Milter v6 filter daemon (such as `mxshield` or Rspamd),
//! negotiates protocol options (`SMFIC_OPTNEG`), streams envelope, headers, and body
//! chunks, and translates Milter actions into `crate::server::SpamVerdict`.

use std::net::IpAddr;
use std::time::Duration;

use async_trait::async_trait;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tracing::{debug, info_span, Instrument};

use crate::server::{EnvelopeContext, ServerError, SpamFilterHook, SpamVerdict};

/// Milter protocol version 6.
pub const MILTER_VERSION: u32 = 6;

/// Maximum incoming Milter packet payload size (anti-DoS bound: 1 MiB).
const MAX_MILTER_PACKET_LEN: usize = 1024 * 1024;

/// Maximum chunk size for `SMFIC_BODY` packets (Sendmail/Postfix standard 65,535 bytes).
const MILTER_CHUNK_SIZE: usize = 65_535;

// Milter action flags (SMFIF_*)
pub const SMFIF_ADDHDRS: u32 = 0x0000_0001;
pub const SMFIF_CHGBODY: u32 = 0x0000_0002;
pub const SMFIF_ADDRCPT: u32 = 0x0000_0004;
pub const SMFIF_DELRCPT: u32 = 0x0000_0008;
pub const SMFIF_CHGHDRS: u32 = 0x0000_0010;
pub const SMFIF_QUARANTINE: u32 = 0x0000_0020;

// Milter commands (MTA -> Filter)
const SMFIC_CONNECT: u8 = b'C';
const SMFIC_HELO: u8 = b'H';
const SMFIC_MAIL: u8 = b'M';
const SMFIC_RCPT: u8 = b'R';
const SMFIC_DATA: u8 = b'T';
const SMFIC_HEADER: u8 = b'L';
const SMFIC_EOH: u8 = b'N';
const SMFIC_BODY: u8 = b'B';
const SMFIC_BODYEOB: u8 = b'E';
const SMFIC_OPTNEG: u8 = b'O';
const SMFIC_QUIT: u8 = b'Q';

// Milter replies (Filter -> MTA)
const SMFIR_CONTINUE: u8 = b'c';
const SMFIR_ACCEPT: u8 = b'a';
const SMFIR_REJECT: u8 = b'r';
const SMFIR_TEMPFAIL: u8 = b't';
const SMFIR_DISCARD: u8 = b'd';
const SMFIR_REPLYCODE: u8 = b'y';
const SMFIR_ADDHEADER: u8 = b'h';
const SMFIR_INSHEADER: u8 = b'i';
const SMFIR_QUARANTINE: u8 = b'q';
const SMFIR_PROGRESS: u8 = b'p';

/// Native Milter v6 TCP client implementing `SpamFilterHook`.
#[derive(Debug, Clone)]
pub struct MilterClient {
    addr: String,
    io_timeout: Duration,
}

impl MilterClient {
    /// Create a new Milter v6 client targeting `addr` (e.g. `127.0.0.1:11332`).
    pub fn new(addr: impl Into<String>, io_timeout: Duration) -> Self {
        Self {
            addr: addr.into(),
            io_timeout,
        }
    }

    /// Execute a full Milter v6 inspection dialogue for an SMTP transaction and raw RFC 5322 message.
    pub async fn scan(
        &self,
        ctx: &EnvelopeContext,
        raw_message: &[u8],
    ) -> Result<SpamVerdict, ServerError> {
        let span = info_span!("milter_v6_scan", addr = %self.addr);
        self.scan_inner(ctx, raw_message).instrument(span).await
    }

    async fn scan_inner(
        &self,
        ctx: &EnvelopeContext,
        raw_message: &[u8],
    ) -> Result<SpamVerdict, ServerError> {
        let mut stream = timeout(self.io_timeout, TcpStream::connect(&self.addr))
            .await
            .map_err(|_| ServerError::Hook(format!("milter connect timeout to {}", self.addr)))?
            .map_err(|e| ServerError::Hook(format!("milter connect failed: {e}")))?;

        // 1. SMFIC_OPTNEG
        let mut opt_payload = Vec::with_capacity(12);
        opt_payload.extend_from_slice(&MILTER_VERSION.to_be_bytes());
        let actions = SMFIF_ADDHDRS | SMFIF_CHGHDRS | SMFIF_QUARANTINE;
        opt_payload.extend_from_slice(&actions.to_be_bytes());
        opt_payload.extend_from_slice(&0u32.to_be_bytes()); // protocol flags
        write_packet(&mut stream, SMFIC_OPTNEG, &opt_payload, self.io_timeout).await?;

        let (cmd, _payload) = read_packet(&mut stream, self.io_timeout).await?;
        if cmd != SMFIC_OPTNEG {
            return Err(ServerError::Hook(format!(
                "expected SMFIC_OPTNEG reply, got 0x{cmd:02x}"
            )));
        }

        // 2. SMFIC_CONNECT
        let mut conn_payload = Vec::new();
        let helo = ctx.helo_domain.as_deref().unwrap_or("unknown");
        conn_payload.extend_from_slice(helo.as_bytes());
        conn_payload.push(0);
        let family = match ctx.client_ip {
            IpAddr::V4(_) => b'4',
            IpAddr::V6(_) => b'6',
        };
        conn_payload.push(family);
        conn_payload.extend_from_slice(&0u16.to_be_bytes());
        conn_payload.extend_from_slice(ctx.client_ip.to_string().as_bytes());
        conn_payload.push(0);
        if let Some(v) = self
            .send_and_check_step(&mut stream, SMFIC_CONNECT, &conn_payload)
            .await?
        {
            let _ = write_packet(&mut stream, SMFIC_QUIT, &[], self.io_timeout).await;
            return Ok(v);
        }

        // 3. SMFIC_HELO
        let mut helo_payload = helo.as_bytes().to_vec();
        helo_payload.push(0);
        if let Some(v) = self
            .send_and_check_step(&mut stream, SMFIC_HELO, &helo_payload)
            .await?
        {
            let _ = write_packet(&mut stream, SMFIC_QUIT, &[], self.io_timeout).await;
            return Ok(v);
        }

        // 4. SMFIC_MAIL
        let mut mail_payload = format!("<{}>", ctx.reverse_path).into_bytes();
        mail_payload.push(0);
        if let Some(v) = self
            .send_and_check_step(&mut stream, SMFIC_MAIL, &mail_payload)
            .await?
        {
            let _ = write_packet(&mut stream, SMFIC_QUIT, &[], self.io_timeout).await;
            return Ok(v);
        }

        // 5. SMFIC_RCPT
        for rcpt in &ctx.forward_paths {
            let mut rcpt_payload = format!("<{rcpt}>").into_bytes();
            rcpt_payload.push(0);
            if let Some(v) = self
                .send_and_check_step(&mut stream, SMFIC_RCPT, &rcpt_payload)
                .await?
            {
                let _ = write_packet(&mut stream, SMFIC_QUIT, &[], self.io_timeout).await;
                return Ok(v);
            }
        }

        // 6. SMFIC_DATA
        if let Some(v) = self
            .send_and_check_step(&mut stream, SMFIC_DATA, &[])
            .await?
        {
            let _ = write_packet(&mut stream, SMFIC_QUIT, &[], self.io_timeout).await;
            return Ok(v);
        }

        // 7. Split headers & body and send SMFIC_HEADER + SMFIC_EOH + SMFIC_BODY
        let (headers, body) = split_headers_and_body(raw_message);
        for (name, value) in headers {
            let mut hdr_payload = Vec::with_capacity(name.len() + value.len() + 2);
            hdr_payload.extend_from_slice(name.as_bytes());
            hdr_payload.push(0);
            hdr_payload.extend_from_slice(value.as_bytes());
            hdr_payload.push(0);
            if let Some(v) = self
                .send_and_check_step(&mut stream, SMFIC_HEADER, &hdr_payload)
                .await?
            {
                let _ = write_packet(&mut stream, SMFIC_QUIT, &[], self.io_timeout).await;
                return Ok(v);
            }
        }

        if let Some(v) = self
            .send_and_check_step(&mut stream, SMFIC_EOH, &[])
            .await?
        {
            let _ = write_packet(&mut stream, SMFIC_QUIT, &[], self.io_timeout).await;
            return Ok(v);
        }

        for chunk in body.chunks(MILTER_CHUNK_SIZE) {
            if let Some(v) = self
                .send_and_check_step(&mut stream, SMFIC_BODY, chunk)
                .await?
            {
                let _ = write_packet(&mut stream, SMFIC_QUIT, &[], self.io_timeout).await;
                return Ok(v);
            }
        }

        // 8. SMFIC_BODYEOB: filter may emit zero or more modification actions (ADDHEADER/QUARANTINE)
        // followed by a final disposition (CONTINUE/ACCEPT/REJECT/TEMPFAIL/REPLYCODE/DISCARD).
        write_packet(&mut stream, SMFIC_BODYEOB, &[], self.io_timeout).await?;
        let mut pending_verdict: Option<SpamVerdict> = None;

        loop {
            let (rcmd, rpayload) = read_packet(&mut stream, self.io_timeout).await?;
            match rcmd {
                SMFIR_PROGRESS => {}
                SMFIR_ADDHEADER => {
                    if let Some((name, value)) = parse_nul_pair(&rpayload) {
                        pending_verdict = Some(SpamVerdict::AddHeader { name, value });
                    }
                }
                SMFIR_INSHEADER => {
                    if rpayload.len() > 4 {
                        if let Some((name, value)) = parse_nul_pair(&rpayload[4..]) {
                            pending_verdict = Some(SpamVerdict::AddHeader { name, value });
                        }
                    }
                }
                SMFIR_QUARANTINE => {
                    let reason = parse_cstr(&rpayload);
                    pending_verdict = Some(SpamVerdict::Quarantine {
                        reason,
                        headers: Vec::new(),
                    });
                }
                SMFIR_CONTINUE | SMFIR_ACCEPT => {
                    let _ = write_packet(&mut stream, SMFIC_QUIT, &[], self.io_timeout).await;
                    return Ok(pending_verdict.unwrap_or(SpamVerdict::Accept));
                }
                SMFIR_REJECT => {
                    let _ = write_packet(&mut stream, SMFIC_QUIT, &[], self.io_timeout).await;
                    return Ok(SpamVerdict::Reject {
                        code: 550,
                        reason: "Message rejected by Milter policy".to_string(),
                    });
                }
                SMFIR_TEMPFAIL => {
                    let _ = write_packet(&mut stream, SMFIC_QUIT, &[], self.io_timeout).await;
                    return Ok(SpamVerdict::TempFail {
                        reason: "Temporary Milter failure; please try again later".to_string(),
                    });
                }
                SMFIR_DISCARD => {
                    let _ = write_packet(&mut stream, SMFIC_QUIT, &[], self.io_timeout).await;
                    return Ok(SpamVerdict::Quarantine {
                        reason: "Milter requested discard".to_string(),
                        headers: Vec::new(),
                    });
                }
                SMFIR_REPLYCODE => {
                    let _ = write_packet(&mut stream, SMFIC_QUIT, &[], self.io_timeout).await;
                    return Ok(parse_replycode_verdict(&rpayload));
                }
                other => {
                    debug!(
                        reply = other,
                        "unhandled Milter EOB reply byte; treating as accept"
                    );
                    let _ = write_packet(&mut stream, SMFIC_QUIT, &[], self.io_timeout).await;
                    return Ok(pending_verdict.unwrap_or(SpamVerdict::Accept));
                }
            }
        }
    }

    async fn send_and_check_step(
        &self,
        stream: &mut TcpStream,
        cmd: u8,
        payload: &[u8],
    ) -> Result<Option<SpamVerdict>, ServerError> {
        write_packet(stream, cmd, payload, self.io_timeout).await?;
        loop {
            let (rcmd, rpayload) = read_packet(stream, self.io_timeout).await?;
            match rcmd {
                SMFIR_PROGRESS => {}
                SMFIR_ACCEPT => return Ok(Some(SpamVerdict::Accept)),
                SMFIR_REJECT => {
                    return Ok(Some(SpamVerdict::Reject {
                        code: 550,
                        reason: "Rejected by Milter policy".to_string(),
                    }));
                }
                SMFIR_TEMPFAIL => {
                    return Ok(Some(SpamVerdict::TempFail {
                        reason: "Temporary Milter failure".to_string(),
                    }));
                }
                SMFIR_DISCARD => {
                    return Ok(Some(SpamVerdict::Quarantine {
                        reason: "Milter requested discard".to_string(),
                        headers: Vec::new(),
                    }));
                }
                SMFIR_REPLYCODE => return Ok(Some(parse_replycode_verdict(&rpayload))),
                _ => return Ok(None),
            }
        }
    }
}

#[async_trait]
impl SpamFilterHook for MilterClient {
    async fn inspect(
        &self,
        ctx: &EnvelopeContext,
        raw_message: &[u8],
    ) -> Result<SpamVerdict, ServerError> {
        self.scan(ctx, raw_message).await
    }
}

async fn write_packet(
    stream: &mut TcpStream,
    cmd: u8,
    payload: &[u8],
    io_timeout: Duration,
) -> Result<(), ServerError> {
    let len = u32::try_from(payload.len() + 1)
        .map_err(|_| ServerError::Hook("milter packet too large".to_string()))?;
    let mut buf = Vec::with_capacity(5 + payload.len());
    buf.extend_from_slice(&len.to_be_bytes());
    buf.push(cmd);
    buf.extend_from_slice(payload);
    timeout(io_timeout, async {
        stream.write_all(&buf).await?;
        stream.flush().await
    })
    .await
    .map_err(|_| ServerError::Hook("milter write timeout".to_string()))?
    .map_err(|e| ServerError::Hook(format!("milter write error: {e}")))
}

async fn read_packet(
    stream: &mut TcpStream,
    io_timeout: Duration,
) -> Result<(u8, Vec<u8>), ServerError> {
    timeout(io_timeout, async {
        let mut len_buf = [0u8; 4];
        stream
            .read_exact(&mut len_buf)
            .await
            .map_err(|e| ServerError::Hook(format!("milter read length error: {e}")))?;
        let total = u32::from_be_bytes(len_buf) as usize;
        if total == 0 || total > MAX_MILTER_PACKET_LEN {
            return Err(ServerError::Hook(format!(
                "invalid milter packet length {total}"
            )));
        }
        let mut body = vec![0u8; total];
        stream
            .read_exact(&mut body)
            .await
            .map_err(|e| ServerError::Hook(format!("milter read payload error: {e}")))?;
        let cmd = body[0];
        Ok((cmd, body[1..].to_vec()))
    })
    .await
    .map_err(|_| ServerError::Hook("milter read timeout".to_string()))?
}

fn split_headers_and_body(raw: &[u8]) -> (Vec<(String, String)>, &[u8]) {
    let mut sep_end = raw.len();
    let mut header_end = raw.len();
    for i in 0..raw.len() {
        if i + 3 < raw.len()
            && raw[i] == b'\r'
            && raw[i + 1] == b'\n'
            && raw[i + 2] == b'\r'
            && raw[i + 3] == b'\n'
        {
            header_end = i;
            sep_end = i + 4;
            break;
        }
        if i + 1 < raw.len() && raw[i] == b'\n' && raw[i + 1] == b'\n' {
            header_end = i;
            sep_end = i + 2;
            break;
        }
    }

    let hdr_text = String::from_utf8_lossy(&raw[..header_end]);
    let mut headers: Vec<(String, String)> = Vec::new();
    for line in hdr_text.lines() {
        let line = line.trim_end_matches('\r');
        if (line.starts_with(' ') || line.starts_with('\t')) && !headers.is_empty() {
            if let Some(last) = headers.last_mut() {
                last.1.push(' ');
                last.1.push_str(line.trim());
            }
        } else if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    (headers, &raw[sep_end..])
}

fn parse_cstr(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).to_string()
}

fn parse_nul_pair(bytes: &[u8]) -> Option<(String, String)> {
    let first_nul = bytes.iter().position(|&b| b == 0)?;
    let name = String::from_utf8_lossy(&bytes[..first_nul]).to_string();
    let rest = &bytes[first_nul + 1..];
    let value = parse_cstr(rest);
    Some((name, value))
}

fn parse_replycode_verdict(payload: &[u8]) -> SpamVerdict {
    let text = parse_cstr(payload);
    let mut parts = text.splitn(2, ' ');
    let code = parts
        .next()
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(550);
    let reason = parts
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Rejected by Milter")
        .to_string();
    if (400..500).contains(&code) {
        SpamVerdict::TempFail { reason }
    } else {
        SpamVerdict::Reject { code, reason }
    }
}
