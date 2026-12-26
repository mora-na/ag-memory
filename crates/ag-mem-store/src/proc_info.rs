/// Process metadata for ancestor chain auditing (`HumanPinGuard`) and PID-reuse-safe leases.
#[derive(Debug, Clone)]
pub struct AncestorInfo {
    pub pid: i32,
    pub ppid: i32,
    pub comm: String,
    pub path: String,
}

/// macOS `proc_pidinfo(PROC_PIDTBSDINFO)` process identity probe (zero hardcoded `kinfo_proc` offsets!).
#[cfg(target_os = "macos")]
pub fn proc_start_us(pid: i32) -> Option<i64> {
    if pid <= 0 {
        return None;
    }
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    let ret = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            (&mut info as *mut libc::proc_bsdinfo).cast::<libc::c_void>(),
            size,
        )
    };
    if ret <= 0 || (ret as usize) < std::mem::size_of::<libc::proc_bsdinfo>() {
        return None;
    }
    let sec = info.pbi_start_tvsec as i64;
    let usec = info.pbi_start_tvusec as i64;
    Some(sec.saturating_mul(1_000_000).saturating_add(usec))
}

#[cfg(target_os = "macos")]
fn c_char_array_to_string(buf: &[libc::c_char]) -> String {
    let bytes: Vec<u8> = buf
        .iter()
        .take_while(|&&c| c != 0)
        .map(|&c| c as u8)
        .collect();
    String::from_utf8_lossy(&bytes).to_string()
}

#[cfg(target_os = "macos")]
fn read_proc_info(pid: i32) -> Option<AncestorInfo> {
    if pid <= 0 {
        return None;
    }
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    let ret = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            (&mut info as *mut libc::proc_bsdinfo).cast::<libc::c_void>(),
            size,
        )
    };
    if ret > 0 && (ret as usize) >= std::mem::size_of::<libc::proc_bsdinfo>() {
        let ppid = info.pbi_ppid as i32;
        let name = c_char_array_to_string(&info.pbi_name);
        let comm = if !name.is_empty() {
            name
        } else {
            c_char_array_to_string(&info.pbi_comm)
        };
        let mut path_buf = vec![0u8; 4096];
        let plen = unsafe {
            libc::proc_pidpath(
                pid,
                path_buf.as_mut_ptr().cast::<libc::c_void>(),
                path_buf.len() as u32,
            )
        };
        let path = if plen > 0 {
            path_buf.truncate(plen as usize);
            String::from_utf8_lossy(&path_buf).to_string()
        } else {
            comm.clone()
        };
        return Some(AncestorInfo {
            pid,
            ppid,
            comm,
            path,
        });
    }

    // Cross-UID cold-path fallback via `/bin/ps` (no fragile kinfo_proc byte offsets!)
    let out = std::process::Command::new("/bin/ps")
        .args(["-o", "ppid=,comm=", "-p", &pid.to_string()])
        .stdin(std::process::Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let line = String::from_utf8_lossy(&out.stdout);
    let trimmed = line.trim();
    let (ppid_s, comm_s) = trimmed.split_once(char::is_whitespace)?;
    let ppid = ppid_s.trim().parse::<i32>().ok()?;
    let comm_full = comm_s.trim().to_string();
    let comm = comm_full
        .rsplit('/')
        .next()
        .unwrap_or(&comm_full)
        .to_string();
    Some(AncestorInfo {
        pid,
        ppid,
        comm,
        path: comm_full,
    })
}

#[cfg(target_os = "linux")]
fn parse_linux_proc_stat(stat: &str) -> Option<(i32, String, i64)> {
    let open = stat.find('(')?;
    let close = stat.rfind(')')?;
    if close <= open {
        return None;
    }
    let comm = stat[open + 1..close].to_string();
    let after = stat[close + 2..].split_whitespace().collect::<Vec<_>>();
    let ppid = after.get(1)?.parse::<i32>().ok()?;
    let starttime = after.get(19)?.parse::<i64>().ok()?;
    Some((ppid, comm, starttime))
}

#[cfg(target_os = "linux")]
pub fn proc_start_us(pid: i32) -> Option<i64> {
    if pid <= 0 {
        return None;
    }
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let (_, _, starttime) = parse_linux_proc_stat(&stat)?;
    Some(starttime)
}

#[cfg(target_os = "linux")]
fn read_proc_info(pid: i32) -> Option<AncestorInfo> {
    if pid <= 0 {
        return None;
    }
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let (ppid, comm, _) = parse_linux_proc_stat(&stat)?;
    let path = std::fs::read_link(format!("/proc/{pid}/exe"))
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|_| comm.clone());
    Some(AncestorInfo {
        pid,
        ppid,
        comm,
        path,
    })
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub fn proc_start_us(pid: i32) -> Option<i64> {
    if pid <= 0 {
        return None;
    }
    if unsafe { libc::kill(pid, 0) } == 0 {
        Some(1)
    } else {
        None
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn read_proc_info(_pid: i32) -> Option<AncestorInfo> {
    None
}

pub fn read_ancestor_chain(max_depth: usize) -> Vec<AncestorInfo> {
    let mut chain = Vec::new();
    let mut pid = unsafe { libc::getppid() };
    for _ in 0..max_depth {
        if pid <= 0 {
            break;
        }
        let Some(info) = read_proc_info(pid) else {
            break;
        };
        let next_ppid = info.ppid;
        chain.push(info);
        if pid == 1 || next_ppid == pid || next_ppid <= 0 {
            break;
        }
        pid = next_ppid;
    }
    chain
}

pub fn current_proc_identity() -> (i64, i64) {
    let pid = std::process::id() as i32;
    let start = proc_start_us(pid).unwrap_or(0);
    (i64::from(pid), start)
}

/// Returns `true` if `pid` is alive and matches `expected_start_us`.
/// When `expected_start_us == 0` (start time probe unavailable), falls back safely to `kill(pid, 0)`
/// so active leases can never be stolen in 0ms!
pub fn is_same_live_process(pid: i64, expected_start_us: i64) -> bool {
    if pid <= 0 || pid > i64::from(i32::MAX) {
        return false;
    }
    let ipid = pid as i32;
    if expected_start_us == 0 {
        let rc = unsafe { libc::kill(ipid, 0) };
        if rc == 0 {
            return true;
        }
        return std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM);
    }
    match proc_start_us(ipid) {
        Some(actual) => actual == expected_start_us,
        None => false,
    }
}
