use ag_mem_store::{OpenProfile, VaultStore};
use ag_mem_text::{LearnedVocabSnapshot, MAX_ACTIVE_LEARNED_VOCAB};
use ag_mem_types::{AppError, AppResult};
use std::collections::HashMap;
use std::ops::Deref;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Weak};

pub const MAX_RO_VAULT_POOL: usize = 16;

/// Weak-referenced per-scope mutex table shared between write workers and background `HitBuffer`.
/// Always locks multiple keys in sorted lexicographical order to guarantee deadlock freedom.
#[derive(Clone, Default)]
pub struct ScopeLockTable {
    map: Arc<Mutex<HashMap<String, Weak<Mutex<()>>>>>,
}

impl ScopeLockTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get(&self, key: &str) -> Arc<Mutex<()>> {
        let mut g = self.map.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = g.get(key).and_then(Weak::upgrade) {
            return existing;
        }
        // Opportunistically prune dead weak entries when map grows
        if g.len() > 64 {
            g.retain(|_, w| w.strong_count() > 0);
        }
        let arc = Arc::new(Mutex::new(()));
        g.insert(key.to_string(), Arc::downgrade(&arc));
        arc
    }

    pub fn acquire_sorted(&self, mut keys: Vec<String>) -> Vec<Arc<Mutex<()>>> {
        keys.sort();
        keys.dedup();
        keys.into_iter().map(|k| self.get(&k)).collect()
    }
}

struct PoolEntry {
    vault: VaultStore,
    dev: u64,
    ino: u64,
    data_version: i64,
    learned_vocab: Arc<LearnedVocabSnapshot>,
    last_used: u64,
}

struct VaultRoPoolInner {
    entries: HashMap<PathBuf, PoolEntry>,
    clock: u64,
}

/// Bounded LRU pool of read-only vault connections (`<= 16` open handles).
/// Checks `(dev, ino)` on checkout and drops cancelled handles instead of returning them.
#[derive(Clone)]
pub struct VaultRoPool {
    inner: Arc<Mutex<VaultRoPoolInner>>,
}

impl Default for VaultRoPool {
    fn default() -> Self {
        Self::new()
    }
}

impl VaultRoPool {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(VaultRoPoolInner {
                entries: HashMap::new(),
                clock: 0,
            })),
        }
    }

    pub fn checkout(&self, path: &Path) -> AppResult<Option<PooledVault>> {
        let meta = match std::fs::metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if let Ok(mut g) = self.inner.lock() {
                    g.entries.remove(path);
                }
                return Ok(None);
            }
            Err(e) => return Err(AppError::Io(e)),
        };
        let dev = meta.dev();
        let ino = meta.ino();
        let key = path.to_path_buf();

        let cached = {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = g.entries.remove(&key) {
                if entry.dev == dev && entry.ino == ino {
                    Some((entry.vault, entry.data_version, entry.learned_vocab))
                } else {
                    drop(entry);
                    None
                }
            } else {
                None
            }
        };

        let (vault, data_version, learned_vocab) = match cached {
            Some((v, prev_dv, prev_vocab)) => {
                let cur_dv = v.data_version().unwrap_or(prev_dv);
                if cur_dv != prev_dv {
                    let vocab = v
                        .list_active_learned_vocab(MAX_ACTIVE_LEARNED_VOCAB)
                        .map(|entries| Arc::new(LearnedVocabSnapshot::from_entries(&entries)))
                        .unwrap_or(prev_vocab);
                    (v, cur_dv, vocab)
                } else {
                    (v, prev_dv, prev_vocab)
                }
            }
            None => match VaultStore::open_with_profile_ro(path, OpenProfile::McpRo)? {
                Some(v) => {
                    let cur_dv = v.data_version().unwrap_or(0);
                    let vocab = v
                        .list_active_learned_vocab(MAX_ACTIVE_LEARNED_VOCAB)
                        .map(|entries| Arc::new(LearnedVocabSnapshot::from_entries(&entries)))
                        .unwrap_or_else(|_| Arc::new(LearnedVocabSnapshot::default()));
                    (v, cur_dv, vocab)
                }
                None => return Ok(None),
            },
        };

        Ok(Some(PooledVault {
            pool: self.inner.clone(),
            path: key,
            dev,
            ino,
            data_version,
            learned_vocab,
            vault: Some(vault),
            drop_on_return: false,
        }))
    }

    pub fn cached_len(&self) -> usize {
        self.inner.lock().map(|g| g.entries.len()).unwrap_or(0)
    }
}

pub struct PooledVault {
    pool: Arc<Mutex<VaultRoPoolInner>>,
    path: PathBuf,
    dev: u64,
    ino: u64,
    data_version: i64,
    learned_vocab: Arc<LearnedVocabSnapshot>,
    vault: Option<VaultStore>,
    drop_on_return: bool,
}

impl PooledVault {
    pub fn mark_drop(&mut self) {
        self.drop_on_return = true;
    }

    pub fn learned_vocab(&self) -> &Arc<LearnedVocabSnapshot> {
        &self.learned_vocab
    }
}

impl Deref for PooledVault {
    type Target = VaultStore;
    fn deref(&self) -> &Self::Target {
        self.vault.as_ref().expect("PooledVault missing inner vault")
    }
}

impl Drop for PooledVault {
    fn drop(&mut self) {
        let Some(vault) = self.vault.take() else {
            return;
        };
        if self.drop_on_return {
            return;
        }
        let mut g = self.pool.lock().unwrap_or_else(|e| e.into_inner());
        g.clock = g.clock.wrapping_add(1);
        let tick = g.clock;
        if !g.entries.contains_key(&self.path) && g.entries.len() >= MAX_RO_VAULT_POOL {
            if let Some(lru_key) = g
                .entries
                .iter()
                .min_by_key(|(_, e)| e.last_used)
                .map(|(k, _)| k.clone())
            {
                g.entries.remove(&lru_key);
            }
        }
        g.entries.insert(
            self.path.clone(),
            PoolEntry {
                vault,
                dev: self.dev,
                ino: self.ino,
                data_version: self.data_version,
                learned_vocab: self.learned_vocab.clone(),
                last_used: tick,
            },
        );
    }
}
