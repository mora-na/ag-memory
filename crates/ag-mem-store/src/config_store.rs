use ag_mem_types::{DataLayout, LoadedConfig};
use arc_swap::ArcSwap;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::Arc;

#[derive(Debug, Clone, PartialEq, Eq)]
struct FileStatSig {
    mtime_sec: i64,
    mtime_nsec: i64,
    ctime_sec: i64,
    ctime_nsec: i64,
    ino: u64,
    len: u64,
}

impl FileStatSig {
    fn from_meta(m: &std::fs::Metadata) -> Self {
        Self {
            mtime_sec: m.mtime(),
            mtime_nsec: m.mtime_nsec(),
            ctime_sec: m.ctime(),
            ctime_nsec: m.ctime_nsec(),
            ino: m.ino(),
            len: m.len(),
        }
    }
}

struct CachedConfig {
    sig: Option<FileStatSig>,
    loaded: Arc<LoadedConfig>,
}

/// Lock-free `config.toml` cache backed by `ArcSwap` + nanosecond `(mtime, ctime, ino, len)`.
/// Eliminates redundant per-request disk reads and TOML parses in long-lived MCP processes.
pub struct ConfigStore {
    layout: DataLayout,
    cached: ArcSwap<CachedConfig>,
}

impl ConfigStore {
    pub fn new(layout: DataLayout) -> Self {
        let initial = Self::load_snapshot(&layout);
        Self {
            layout,
            cached: ArcSwap::from_pointee(initial),
        }
    }

    fn stat_sig(path: &Path) -> Option<FileStatSig> {
        std::fs::metadata(path).ok().map(|m| FileStatSig::from_meta(&m))
    }

    fn load_snapshot(layout: &DataLayout) -> CachedConfig {
        let sig = Self::stat_sig(&layout.config_path());
        let loaded = Arc::new(layout.load_config_full());
        CachedConfig { sig, loaded }
    }

    pub fn load_full(&self) -> Arc<LoadedConfig> {
        let cur = self.cached.load_full();
        let sig = Self::stat_sig(&self.layout.config_path());
        if cur.sig == sig {
            return cur.loaded.clone();
        }
        let fresh = Self::load_snapshot(&self.layout);
        let out = fresh.loaded.clone();
        self.cached.store(Arc::new(fresh));
        out
    }

    pub fn load(&self) -> ag_mem_types::Config {
        self.load_full().config.clone()
    }
}
