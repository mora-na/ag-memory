pub mod backup;
pub mod config_cmds;
pub mod doctor;
pub mod install;
pub mod pins;
pub mod portability;
pub mod projects;

pub use backup::{cmd_backup, cmd_restore};
pub use config_cmds::{cmd_config, cmd_synonyms, ConfigAction, SynonymsAction};
pub use doctor::cmd_doctor;
pub use install::{cmd_install_plugin, default_binary_path};
pub use pins::{cmd_add_pin, cmd_review_pins, cmd_set_pin};
pub use portability::{cmd_export, cmd_import, cmd_reindex};
pub use projects::{cmd_project_merge, cmd_project_prune_unqualified};

use ag_mem_types::{sha256_hex, AppResult};
use std::collections::BTreeSet;
use std::path::{Component, Path};

fn walk_installed_files(root: &Path, dir: &Path, out: &mut BTreeSet<String>) -> AppResult<()> {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return Ok(());
    };
    for entry in rd.flatten() {
        let p = entry.path();
        let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if name == "MANIFEST.sha256" || name == ".DS_Store" {
            continue;
        }
        let meta = std::fs::symlink_metadata(&p)?;
        if meta.is_dir() {
            walk_installed_files(root, &p, out)?;
        } else if let Ok(rel) = p.strip_prefix(root) {
            out.insert(rel.to_string_lossy().replace('\\', "/"));
        }
    }
    Ok(())
}

/// Bidirectional `MANIFEST.sha256` verification:
/// checks every listed entry matches disk hash AND flags unexpected untracked files.
pub(super) fn verify_manifest(
    plugin_dir: &Path,
    manifest_path: &Path,
) -> AppResult<(bool, Vec<String>)> {
    let raw = std::fs::read_to_string(manifest_path)?;
    let mut mismatches = Vec::new();
    let mut listed: BTreeSet<String> = BTreeSet::new();
    let mut saw_binary = false;

    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let mut parts = t.splitn(2, "  ");
        let Some(expected_hash) = parts.next() else {
            continue;
        };
        let Some(rel_raw) = parts.next() else {
            mismatches.push(format!("malformed manifest line: {t}"));
            continue;
        };
        let rel = rel_raw.trim();
        if rel.is_empty()
            || rel.starts_with('/')
            || Path::new(rel)
                .components()
                .any(|c| matches!(c, Component::ParentDir | Component::RootDir))
        {
            mismatches.push(format!("{rel}: invalid manifest path"));
            continue;
        }
        listed.insert(rel.to_string());
        if rel == "bin/ag-memory" {
            saw_binary = true;
        }
        let full = plugin_dir.join(rel);
        match std::fs::read(&full) {
            Ok(bytes) => {
                let actual = sha256_hex(&bytes);
                if actual != expected_hash.trim() {
                    mismatches.push(format!("{rel}: hash mismatch"));
                }
            }
            Err(_) => mismatches.push(format!("{rel}: missing")),
        }
    }

    if listed.is_empty() {
        mismatches.push("MANIFEST.sha256 has no valid entries".to_string());
    } else if !saw_binary {
        mismatches.push("MANIFEST.sha256 missing bin/ag-memory entry".to_string());
    }

    // Reverse check: flag untracked files inside plugin_dir
    let mut on_disk: BTreeSet<String> = BTreeSet::new();
    walk_installed_files(plugin_dir, plugin_dir, &mut on_disk)?;
    for extra in on_disk.difference(&listed) {
        mismatches.push(format!("{extra}: untracked extra file"));
    }

    Ok((mismatches.is_empty(), mismatches))
}
