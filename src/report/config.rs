//! Report configuration structures and loader
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompanyConfig {
    pub name: Option<String>,
    pub cnpj: Option<String>,
    pub address: Option<String>,
    pub logo_path: Option<String>,
    pub logo_scale: Option<f32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AppConfig {
    pub company: Option<CompanyConfig>,
}

impl AppConfig {
    pub fn load() -> Self {
        find_config_file()
            .and_then(|path| std::fs::read_to_string(&path).ok())
            .and_then(|content| toml::from_str(&content).ok())
            .unwrap_or_default()
    }
}

/// Verify that `path` is a regular file (not a symlink/FIFO) owned by root or the effective UID
/// and not writable by group or others (`mode & 0o022 == 0`).
#[cfg(unix)]
pub(crate) fn is_trusted_config_file(path: &std::path::Path) -> bool {
    use std::os::unix::fs::MetadataExt;

    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if !meta.file_type().is_file() {
        return false;
    }
    // SAFETY: `libc::geteuid()` is always safe to call and has no memory safety preconditions.
    let euid = unsafe { libc::geteuid() };
    let owner_ok = meta.uid() == euid || meta.uid() == 0;
    let perms_ok = (meta.mode() & 0o022) == 0;
    owner_ok && perms_ok
}

#[cfg(not(unix))]
pub(crate) fn is_trusted_config_file(path: &std::path::Path) -> bool {
    std::fs::symlink_metadata(path)
        .map(|m| m.file_type().is_file())
        .unwrap_or(false)
}

/// Search for `config.toml` in priority order:
/// 1. Directory containing the running executable (typical install layout)
/// 2. Current working directory (development / explicit run-from-dir)
///
/// Only accepts trusted regular files (non-symlink, owned by root/euid, non-group/world-writable).
/// Returns `None` if neither location has a valid trusted config file.
fn find_config_file() -> Option<std::path::PathBuf> {
    // 1. Alongside the binary
    if let Ok(exe) = std::env::current_exe() {
        if let Some(exe_dir) = exe.parent() {
            let candidate = exe_dir.join("config.toml");
            if is_trusted_config_file(&candidate) {
                return Some(candidate);
            }
        }
    }
    // 2. Current working directory
    let cwd = std::path::PathBuf::from("config.toml");
    if is_trusted_config_file(&cwd) {
        return Some(cwd);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn test_is_trusted_config_file_rejects_symlink_and_world_writable() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let dir = std::env::temp_dir().join(format!("ampscan_cfg_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();

        let cfg = dir.join("config.toml");
        std::fs::write(&cfg, "[company]\nname = \"Test\"\n").unwrap();
        std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(is_trusted_config_file(&cfg));

        // World-writable config must be rejected
        std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(!is_trusted_config_file(&cfg));

        // Symlink config must be rejected even if target has 0o600
        std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o600)).unwrap();
        let link = dir.join("link.toml");
        symlink(&cfg, &link).unwrap();
        assert!(!is_trusted_config_file(&link));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
