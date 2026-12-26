use ag_mem_types::{AppError, AppResult, ErrorCode};
use std::io::Write;
use std::os::unix::io::RawFd;
use std::time::{Duration, Instant};

pub const MAX_HOOK_STDIN_BYTES: usize = 2 * 1024 * 1024;

/// Read bounded stdin for hook execution WITHOUT mutating `O_NONBLOCK` on `STDIN_FILENO`:
/// - Immediate `isatty(0)` check (never blocks when invoked from a human TTY).
/// - `poll(POLLIN)` loop with single `read(2)` per ready event so buffered bytes before
///   `POLLHUP` are always drained cleanly.
pub fn read_hook_stdin_bounded(
    mode: &str,
    timeout_ms: u64,
    max_bytes: usize,
) -> AppResult<Option<String>> {
    let fd: RawFd = libc::STDIN_FILENO;
    if unsafe { libc::isatty(fd) } != 0 {
        let _ = writeln!(
            std::io::stderr(),
            "ag-memory hook {mode}: stdin is a TTY; pipe hook JSON or redirect < /dev/null"
        );
        return Ok(None);
    }
    read_fd_bounded(fd, timeout_ms, max_bytes)
}

/// Lower-level `poll(2)` reader that never calls `fcntl(F_SETFL, O_NONBLOCK)`.
pub fn read_fd_bounded(fd: RawFd, timeout_ms: u64, max_bytes: usize) -> AppResult<Option<String>> {
    let deadline = Instant::now() + Duration::from_millis(timeout_ms.max(10));
    let mut buf: Vec<u8> = Vec::with_capacity(4096);
    let mut tmp = [0u8; 8192];

    loop {
        let now = Instant::now();
        if now >= deadline {
            return Ok(None);
        }
        let rem_ms = (deadline - now).as_millis().clamp(1, i32::MAX as u128) as i32;
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let pret = unsafe { libc::poll(&mut pfd, 1, rem_ms) };
        if pret < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Ok(None);
        }
        if pret == 0 {
            return Ok(None);
        }
        if (pfd.revents & (libc::POLLERR | libc::POLLNVAL)) != 0
            && (pfd.revents & (libc::POLLIN | libc::POLLHUP)) == 0
        {
            return Ok(None);
        }

        if (pfd.revents & (libc::POLLIN | libc::POLLHUP)) != 0 {
            let n = unsafe { libc::read(fd, tmp.as_mut_ptr().cast::<libc::c_void>(), tmp.len()) };
            if n > 0 {
                let n = n as usize;
                if buf.len().saturating_add(n) > max_bytes {
                    return Err(AppError::coded(
                        ErrorCode::InvalidArgument,
                        format!("hook stdin exceeded {max_bytes} byte cap"),
                    ));
                }
                buf.extend_from_slice(&tmp[..n]);
                continue;
            } else if n == 0 {
                return Ok(Some(String::from_utf8_lossy(&buf).into_owned()));
            } else {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted
                    || err.kind() == std::io::ErrorKind::WouldBlock
                {
                    continue;
                }
                return Ok(None);
            }
        }
    }
}
