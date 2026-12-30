use ag_mem_types::{AppError, AppResult, ErrorCode};
use std::io::Write;

pub const MAX_MCP_MESSAGE_BYTES: usize = 4 * 1024 * 1024;
const MAX_HEADER_BYTES: usize = 16 * 1024;
/// Raw safety buffer cap in `push()`: strictly exceeds a maximum-size valid 4 MiB LSP/NDJSON
/// frame plus its header and a pipelined trailing `read(8192)` chunk so valid max-size frames
/// are never destroyed before `next_frame()` can drain them.
const MAX_FRAME_BUF_BYTES: usize = MAX_MCP_MESSAGE_BYTES + MAX_HEADER_BYTES + 64 * 1024;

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
        if self.buf.len().saturating_add(bytes.len()) > MAX_FRAME_BUF_BYTES {
            self.buf.clear();
            while !bytes.is_empty() {
                if let Some(nl) = bytes.iter().position(|&b| b == b'\n') {
                    // Preserve any valid frame(s) that arrived in the same read() chunk right after
                    // the oversized line's newline; if the tail itself still exceeds the cap, keep
                    // discarding additional oversized lines instead of losing a final valid frame.
                    let tail = &bytes[(nl + 1)..];
                    if tail.len() <= MAX_FRAME_BUF_BYTES {
                        self.buf.extend_from_slice(tail);
                        break;
                    }
                    bytes = tail;
                } else {
                    self.discard = DiscardState::UntilNewline;
                    break;
                }
            }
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
            let line_len = if nl > 0 && self.buf[nl - 1] == b'\r' {
                nl - 1
            } else {
                nl
            };
            let line: Vec<u8> = self.buf.drain(..=nl).collect();
            if line_len > MAX_MCP_MESSAGE_BYTES {
                return Err(AppError::coded(
                    ErrorCode::InvalidArgument,
                    "NDJSON line exceeded 4MB cap",
                ));
            }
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
            if self.buf.len() > MAX_HEADER_BYTES {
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
            if raw.len() > MAX_MCP_MESSAGE_BYTES {
                return Err(AppError::coded(
                    ErrorCode::InvalidArgument,
                    "NDJSON line exceeded 4MB cap",
                ));
            }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oversized_ndjson_with_trailing_frame_in_same_chunk_does_not_desync() {
        let mut dec = FrameDecoder::new();
        // Send an oversized NDJSON line (4 MiB + 100 bytes) ending in `\n` followed immediately
        // by a valid ping frame in the final 8 KiB chunk, streaming like server.rs.
        let mut stream = Vec::with_capacity(MAX_MCP_MESSAGE_BYTES + 4096);
        stream.extend_from_slice(br#"{"jsonrpc":"2.0","id":1,"pad":""#);
        let pad_len = MAX_MCP_MESSAGE_BYTES + 100 - stream.len() - 2;
        stream.resize(stream.len() + pad_len, b'a');
        stream.extend_from_slice(b"\"}\n");
        stream.extend_from_slice(br#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#);
        stream.push(b'\n');

        let mut errs = 0usize;
        let mut frames = Vec::new();
        for chunk in stream.chunks(8192) {
            if dec.push(chunk).is_err() {
                errs += 1;
            }
            loop {
                match dec.next_frame() {
                    Ok(Some(f)) => frames.push(f),
                    Ok(None) => break,
                    Err(_) => errs += 1,
                }
            }
        }
        assert!(errs >= 1, "oversized NDJSON line (> 4 MiB) MUST be rejected");
        assert_eq!(frames.len(), 1, "trailing valid frame MUST NOT be dropped or desynced");
        assert_eq!(frames[0].mode, FrameMode::Ndjson);
        assert_eq!(frames[0].payload["id"], 2);
        assert_eq!(frames[0].payload["method"], "ping");
    }

    #[test]
    fn valid_max_4mb_lsp_frame_with_pipelined_second_frame_in_same_chunk_succeeds() {
        let mut dec = FrameDecoder::new();
        // Build an exact MAX_MCP_MESSAGE_BYTES (4 MiB) valid JSON LSP frame followed immediately
        // by a second LSP frame so the final 8 KiB chunk contains both frames' boundary.
        let prefix = br#"{"jsonrpc":"2.0","id":1,"method":"ping","params":{"p":""#;
        let suffix = br#""}}"#;
        let pad_len = MAX_MCP_MESSAGE_BYTES - prefix.len() - suffix.len();
        let mut body1 = Vec::with_capacity(MAX_MCP_MESSAGE_BYTES);
        body1.extend_from_slice(prefix);
        body1.resize(body1.len() + pad_len, b'x');
        body1.extend_from_slice(suffix);
        assert_eq!(body1.len(), MAX_MCP_MESSAGE_BYTES);

        let body2 = br#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#;
        let mut stream = Vec::with_capacity(MAX_MCP_MESSAGE_BYTES + 256);
        stream.extend_from_slice(format!("Content-Length: {}\r\n\r\n", body1.len()).as_bytes());
        stream.extend_from_slice(&body1);
        stream.extend_from_slice(format!("Content-Length: {}\r\n\r\n", body2.len()).as_bytes());
        stream.extend_from_slice(body2);

        let mut frames = Vec::new();
        for chunk in stream.chunks(8192) {
            dec.push(chunk).expect("valid max-size pipelined LSP stream must not fail push");
            while let Some(f) = dec.next_frame().expect("valid LSP frame must parse cleanly") {
                frames.push(f);
            }
        }
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].mode, FrameMode::Lsp);
        assert_eq!(frames[0].payload["id"], 1);
        assert_eq!(frames[1].mode, FrameMode::Lsp);
        assert_eq!(frames[1].payload["id"], 2);
    }

    #[test]
    fn oversized_single_push_with_back_to_back_huge_lines_recovers_final_frame() {
        let mut dec = FrameDecoder::new();
        let mut mega = vec![b'{'; MAX_FRAME_BUF_BYTES + 128];
        mega.push(b'\n');
        mega.extend(std::iter::repeat_n(b'z', MAX_FRAME_BUF_BYTES + 128));
        mega.push(b'\n');
        mega.extend_from_slice(br#"{"jsonrpc":"2.0","id":9,"method":"ping"}"#);
        mega.push(b'\n');

        assert!(dec.push(&mega).is_err());
        let frame = dec
            .next_frame()
            .expect("final frame must parse cleanly")
            .expect("final valid frame after two oversized lines must be preserved");
        assert_eq!(frame.mode, FrameMode::Ndjson);
        assert_eq!(frame.payload["id"], 9);
    }
}
