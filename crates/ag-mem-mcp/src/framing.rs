use ag_mem_types::{AppError, AppResult, ErrorCode};
use std::io::Write;

pub const MAX_MCP_MESSAGE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameMode {
    Lsp,
    Ndjson,
}

#[derive(Debug, Clone)]
pub struct ParsedFrame {
    pub mode: FrameMode,
    pub payload: serde_json::Value,
}

enum DiscardState {
    None,
    /// Discarding remaining bytes of an oversized NDJSON line until `\n`.
    UntilNewline,
    /// Discarding exact remaining bytes of an oversized LSP `Content-Length` body.
    ExactBytes(usize),
}

/// Incremental dual-framing buffer supporting both LSP `Content-Length` headers and NDJSON lines
/// with a strict 4MB message cap and a desync-proof discard state machine.
pub struct FrameDecoder {
    buf: Vec<u8>,
    discard: DiscardState,
}

impl Default for FrameDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl FrameDecoder {
    pub fn new() -> Self {
        Self {
            buf: Vec::with_capacity(8192),
            discard: DiscardState::None,
        }
    }

    pub fn push(&mut self, mut bytes: &[u8]) -> AppResult<()> {
        while !bytes.is_empty() {
            match self.discard {
                DiscardState::None => break,
                DiscardState::UntilNewline => {
                    if let Some(nl) = bytes.iter().position(|&b| b == b'\n') {
                        bytes = &bytes[(nl + 1)..];
                        self.discard = DiscardState::None;
                    } else {
                        return Ok(());
                    }
                }
                DiscardState::ExactBytes(rem) => {
                    if bytes.len() >= rem {
                        bytes = &bytes[rem..];
                        self.discard = DiscardState::None;
                    } else {
                        self.discard = DiscardState::ExactBytes(rem - bytes.len());
                        return Ok(());
                    }
                }
            }
        }
        if bytes.is_empty() {
            return Ok(());
        }
        if self.buf.len().saturating_add(bytes.len()) > MAX_MCP_MESSAGE_BYTES + 4096 {
            let has_nl = bytes.contains(&b'\n');
            if !has_nl {
                self.discard = DiscardState::UntilNewline;
            }
            self.buf.clear();
            return Err(AppError::coded(
                ErrorCode::InvalidArgument,
                "MCP frame exceeded 4MB cap",
            ));
        }
        self.buf.extend_from_slice(bytes);
        Ok(())
    }

    pub fn next_frame(&mut self) -> AppResult<Option<ParsedFrame>> {
        let trim_idx = self
            .buf
            .iter()
            .position(|&b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
            .unwrap_or(self.buf.len());
        if trim_idx > 0 {
            self.buf.drain(..trim_idx);
        }
        if self.buf.is_empty() {
            return Ok(None);
        }

        // NDJSON mode: starts with '{' or '['
        if self.buf[0] == b'{' || self.buf[0] == b'[' {
            let Some(nl) = self.buf.iter().position(|&b| b == b'\n') else {
                if self.buf.len() > MAX_MCP_MESSAGE_BYTES {
                    self.buf.clear();
                    self.discard = DiscardState::UntilNewline;
                    return Err(AppError::coded(
                        ErrorCode::InvalidArgument,
                        "NDJSON line exceeded 4MB cap",
                    ));
                }
                return Ok(None);
            };
            let line: Vec<u8> = self.buf.drain(..=nl).collect();
            let trimmed = String::from_utf8_lossy(&line).trim().to_string();
            let payload: serde_json::Value = serde_json::from_str(&trimmed)?;
            return Ok(Some(ParsedFrame {
                mode: FrameMode::Ndjson,
                payload,
            }));
        }

        // LSP Content-Length mode: search for "\r\n\r\n" or "\n\n"
        let header_end = find_header_end(&self.buf);
        let Some((hdr_len, sep_len)) = header_end else {
            if self.buf.len() > 16 * 1024 {
                self.buf.clear();
                self.discard = DiscardState::UntilNewline;
                return Err(AppError::coded(
                    ErrorCode::InvalidArgument,
                    "malformed MCP header exceeded 16KB",
                ));
            }
            return Ok(None);
        };

        let header_str = String::from_utf8_lossy(&self.buf[..hdr_len]);
        let mut content_len: Option<usize> = None;
        for line in header_str.lines() {
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("content-length") {
                    content_len = v.trim().parse::<usize>().ok();
                }
            }
        }
        let body_len = match content_len {
            Some(n) if n <= MAX_MCP_MESSAGE_BYTES => n,
            Some(oversized) => {
                self.buf.drain(..hdr_len + sep_len);
                let already = self.buf.len();
                if already >= oversized {
                    self.buf.drain(..oversized);
                } else {
                    self.buf.clear();
                    self.discard = DiscardState::ExactBytes(oversized - already);
                }
                return Err(AppError::coded(
                    ErrorCode::InvalidArgument,
                    "oversized Content-Length header",
                ));
            }
            None => {
                self.buf.drain(..hdr_len + sep_len);
                return Err(AppError::coded(
                    ErrorCode::InvalidArgument,
                    "missing or invalid Content-Length header",
                ));
            }
        };

        let total_needed = hdr_len + sep_len + body_len;
        if self.buf.len() < total_needed {
            return Ok(None);
        }

        self.buf.drain(..hdr_len + sep_len);
        let body: Vec<u8> = self.buf.drain(..body_len).collect();
        let payload: serde_json::Value = serde_json::from_slice(&body)?;
        Ok(Some(ParsedFrame {
            mode: FrameMode::Lsp,
            payload,
        }))
    }

    /// Flush a final NDJSON frame at EOF even when no trailing `\n` was written.
    pub fn flush_eof(&mut self) -> AppResult<Option<ParsedFrame>> {
        if !matches!(self.discard, DiscardState::None) {
            self.buf.clear();
            self.discard = DiscardState::None;
            return Ok(None);
        }
        let trim_idx = self
            .buf
            .iter()
            .position(|&b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
            .unwrap_or(self.buf.len());
        if trim_idx > 0 {
            self.buf.drain(..trim_idx);
        }
        if self.buf.is_empty() {
            return Ok(None);
        }
        if self.buf[0] == b'{' || self.buf[0] == b'[' {
            let raw = std::mem::take(&mut self.buf);
            let trimmed = String::from_utf8_lossy(&raw).trim().to_string();
            let payload: serde_json::Value = serde_json::from_str(&trimmed)?;
            return Ok(Some(ParsedFrame {
                mode: FrameMode::Ndjson,
                payload,
            }));
        }
        let _ = std::mem::take(&mut self.buf);
        Err(AppError::coded(
            ErrorCode::InvalidArgument,
            "truncated MCP frame at EOF",
        ))
    }
}

fn find_header_end(buf: &[u8]) -> Option<(usize, usize)> {
    for i in 0..buf.len() {
        if i + 4 <= buf.len() && &buf[i..i + 4] == b"\r\n\r\n" {
            return Some((i, 4));
        }
        if i + 2 <= buf.len() && &buf[i..i + 2] == b"\n\n" {
            return Some((i, 2));
        }
    }
    None
}

pub fn write_frame<W: Write>(
    writer: &mut W,
    mode: FrameMode,
    value: &serde_json::Value,
) -> std::io::Result<()> {
    let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    match mode {
        FrameMode::Lsp => {
            write!(writer, "Content-Length: {}\r\n\r\n", body.len())?;
            writer.write_all(&body)?;
            writer.flush()
        }
        FrameMode::Ndjson => {
            writer.write_all(&body)?;
            writer.write_all(b"\n")?;
            writer.flush()
        }
    }
}
