use anyhow::{Context, Result};
use directories::ProjectDirs;
use fs2::FileExt;
use getrandom::fill as getrandom_fill;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt;
use std::fs;
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

const PROFILE_LOCK_TIMEOUT: Duration = Duration::from_secs(10);
const PROFILE_LOCK_RETRY_INTERVAL: Duration = Duration::from_millis(25);

fn ensure_private_directory(dir: &Path, description: &str) -> Result<()> {
    let metadata = match fs::symlink_metadata(dir) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            #[cfg(unix)]
            {
                let mut builder = fs::DirBuilder::new();
                builder.recursive(true).mode(0o700);
                builder
                    .create(dir)
                    .with_context(|| format!("Failed to create {} {:?}", description, dir))?;
            }

            #[cfg(not(unix))]
            {
                fs::create_dir_all(dir)
                    .with_context(|| format!("Failed to create {} {:?}", description, dir))?;
            }

            fs::symlink_metadata(dir).with_context(|| {
                format!("Failed to inspect {} {:?} after creation", description, dir)
            })?
        }
        Err(error) => {
            return Err(error)
                .with_context(|| format!("Failed to inspect {} {:?}", description, dir));
        }
    };

    if metadata.file_type().is_symlink() {
        anyhow::bail!("{} {:?} is a symlink", description, dir);
    }
    if !metadata.is_dir() {
        anyhow::bail!("{} {:?} is not a directory", description, dir);
    }

    #[cfg(unix)]
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
        .with_context(|| format!("Failed to set permissions on {} {:?}", description, dir))?;

    Ok(())
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        encoded.push(char::from(HEX[usize::from(byte >> 4)]));
        encoded.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    encoded
}

struct TempFileGuard {
    path: PathBuf,
    armed: bool,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        // A failed create_new open must not remove a pre-existing path.
        Self { path, armed: false }
    }

    fn arm(&mut self) {
        self.armed = true;
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

pub struct ProfileLock {
    file: File,
}

#[derive(Clone, Serialize, Deserialize, Default)]
pub struct Config {
    pub server: Option<String>,
    pub client_id: Option<String>,
    pub email: Option<String>,
    pub access_token: Option<String>,
    pub refresh_token: Option<String>,
    pub token_expiry: Option<i64>,
    pub encrypted_key: Option<String>,
    pub encrypted_private_key: Option<String>,
    pub kdf_iterations: Option<u32>,
    #[serde(default)]
    pub org_keys: HashMap<String, String>,
}

fn redacted(value: &Option<String>) -> Option<&'static str> {
    value.as_ref().map(|_| "[REDACTED]")
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let org_keys = format!("<{} redacted>", self.org_keys.len());
        f.debug_struct("Config")
            .field("server", &self.server)
            .field("client_id", &self.client_id)
            .field("email", &self.email)
            .field("access_token", &redacted(&self.access_token))
            .field("refresh_token", &redacted(&self.refresh_token))
            .field("token_expiry", &self.token_expiry)
            .field("encrypted_key", &redacted(&self.encrypted_key))
            .field(
                "encrypted_private_key",
                &redacted(&self.encrypted_private_key),
            )
            .field("kdf_iterations", &self.kdf_iterations)
            .field("org_keys", &org_keys)
            .finish()
    }
}

fn clear_secret(value: &mut Option<String>) {
    if let Some(secret) = value.as_mut() {
        secret.zeroize();
    }
    *value = None;
}

fn clear_org_keys(org_keys: &mut HashMap<String, String>) {
    for value in org_keys.values_mut() {
        value.zeroize();
    }
    org_keys.clear();
}

impl Config {
    pub fn acquire_profile_lock(profile: &str) -> Result<ProfileLock> {
        Self::acquire_profile_lock_with_timeout(profile, PROFILE_LOCK_TIMEOUT)
    }

    pub(crate) fn acquire_profile_lock_with_timeout(
        profile: &str,
        timeout: Duration,
    ) -> Result<ProfileLock> {
        let dir = Self::config_dir(profile)?;
        Self::acquire_lock_at_dir(&dir, timeout)
    }

    pub(crate) fn acquire_lock_at_dir(dir: &Path, timeout: Duration) -> Result<ProfileLock> {
        ensure_private_directory(dir, "Profile directory")?;

        let lock_path = dir.join(".lock");
        match fs::symlink_metadata(&lock_path) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() {
                    anyhow::bail!("Profile lock path {:?} is a symlink", lock_path);
                }
                if !metadata.is_file() {
                    anyhow::bail!("Profile lock path {:?} is not a regular file", lock_path);
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("Failed to inspect profile lock path {:?}", lock_path)
                });
            }
        }

        let mut options = fs::OpenOptions::new();
        options.create(true).read(true).write(true).truncate(false);
        #[cfg(unix)]
        options.mode(0o600);
        let file = options
            .open(&lock_path)
            .with_context(|| format!("Failed to open profile lock file {:?}", lock_path))?;

        #[cfg(unix)]
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .with_context(|| format!("Failed to set permissions on {:?}", lock_path))?;

        let metadata = file
            .metadata()
            .with_context(|| format!("Failed to inspect opened lock file {:?}", lock_path))?;
        if !metadata.is_file() {
            anyhow::bail!("Profile lock path {:?} is not a regular file", lock_path);
        }

        let path_metadata = fs::symlink_metadata(&lock_path)
            .with_context(|| format!("Failed to inspect profile lock path {:?}", lock_path))?;
        if path_metadata.file_type().is_symlink() {
            anyhow::bail!("Profile lock path {:?} is a symlink", lock_path);
        }
        if !path_metadata.is_file() {
            anyhow::bail!("Profile lock path {:?} is not a regular file", lock_path);
        }

        let started = Instant::now();
        loop {
            match file.try_lock_exclusive() {
                Ok(()) => break,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    let elapsed = started.elapsed();
                    if elapsed >= timeout {
                        anyhow::bail!(
                            "Profile lock acquisition timed out after {:?} waiting for {:?}",
                            timeout,
                            lock_path
                        );
                    }
                    let remaining = timeout.saturating_sub(elapsed);
                    std::thread::sleep(PROFILE_LOCK_RETRY_INTERVAL.min(remaining));
                }
                Err(error) => {
                    return Err(error)
                        .with_context(|| format!("Failed to acquire lock on {:?}", lock_path));
                }
            }
        }

        Ok(ProfileLock { file })
    }

    pub fn validate_profile(profile: &str) -> Result<()> {
        if profile.is_empty() {
            anyhow::bail!("Profile must not be empty")
        }

        if profile.len() > 64 {
            anyhow::bail!("Profile must be 64 characters or fewer")
        }

        let mut chars = profile.chars();
        let first = chars.next().context("Profile must not be empty")?;
        if !first.is_ascii_alphanumeric() {
            anyhow::bail!("Profile must start with an ASCII letter or number")
        }

        if !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')) {
            anyhow::bail!("Profile may only contain ASCII letters, numbers, '.', '_', and '-'")
        }

        Ok(())
    }

    pub fn config_dir(profile: &str) -> Result<PathBuf> {
        Self::validate_profile(profile)?;

        let root = ProjectDirs::from("com", "vaultwarden", "vaultwarden-cli")
            .map(|dirs| dirs.config_dir().to_path_buf())
            .context("Failed to determine config directory")?;

        Ok(root.join("profiles").join(profile))
    }

    pub fn config_path(profile: &str) -> Result<PathBuf> {
        Ok(Self::config_dir(profile)?.join("config.json"))
    }

    pub(crate) fn load_from_path(path: &Path) -> Result<Self> {
        let metadata = match fs::symlink_metadata(path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self::default());
            }
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("Failed to inspect config path {:?}", path));
            }
        };

        if metadata.file_type().is_symlink() {
            anyhow::bail!("Config path {:?} is a symlink", path);
        }
        if !metadata.is_file() {
            anyhow::bail!("Config path {:?} is not a regular file", path);
        }

        #[cfg(unix)]
        if metadata.permissions().mode() & 0o077 != 0 {
            anyhow::bail!(
                "Config file {:?} is accessible by group or others; run `chmod 600 {}`",
                path,
                path.display()
            );
        }

        let content = fs::read_to_string(path)
            .with_context(|| format!("Failed to read config from {:?}", path))?;
        serde_json::from_str(&content).context("Failed to parse config")
    }

    pub fn load(profile: &str) -> Result<Self> {
        Self::load_from_path(&Self::config_path(profile)?)
    }

    pub(crate) fn save_to_path(&self, path: &Path) -> Result<()> {
        let parent = path
            .parent()
            .context("Failed to determine config directory parent")?;
        ensure_private_directory(parent, "Config directory")?;

        match fs::symlink_metadata(path) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() {
                    anyhow::bail!("Config path {:?} is a symlink", path);
                }
                if !metadata.is_file() {
                    anyhow::bail!("Config path {:?} is not a regular file", path);
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("Failed to inspect config path {:?}", path));
            }
        }

        let content = Zeroizing::new(serde_json::to_vec_pretty(self)?);
        let mut random = [0u8; 16];
        getrandom_fill(&mut random).map_err(|error| {
            anyhow::anyhow!("Failed to generate temporary config filename: {}", error)
        })?;
        let tmp_path = path.with_extension(format!("json.tmp.{}", hex_encode(&random)));

        let mut options = fs::OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        options.mode(0o600);

        let mut temp_guard = TempFileGuard::new(tmp_path.clone());
        let mut file = options.open(&tmp_path).with_context(|| {
            format!("Failed to open temp config path {:?} for writing", tmp_path)
        })?;
        temp_guard.arm();

        #[cfg(unix)]
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .with_context(|| format!("Failed to set permissions on temp config {:?}", tmp_path))?;

        file.write_all(content.as_slice())
            .with_context(|| format!("Failed to write temp config to {:?}", tmp_path))?;
        file.sync_all()
            .with_context(|| format!("Failed to sync temp config {:?}", tmp_path))?;
        drop(file);

        fs::rename(&tmp_path, path).with_context(|| {
            format!(
                "Failed to atomically replace config {:?} -> {:?}",
                tmp_path, path
            )
        })?;
        temp_guard.disarm();

        if let Ok(parent_dir) = File::open(parent) {
            let _ = parent_dir.sync_all();
        }

        Ok(())
    }

    pub fn save(&self, profile: &str) -> Result<()> {
        self.save_to_path(&Self::config_path(profile)?)
    }

    pub fn clear_session(&mut self) {
        clear_secret(&mut self.access_token);
        clear_secret(&mut self.refresh_token);
        clear_secret(&mut self.encrypted_key);
        clear_secret(&mut self.encrypted_private_key);
        clear_secret(&mut self.email);
        self.token_expiry = None;
        self.kdf_iterations = None;
        clear_org_keys(&mut self.org_keys);
    }

    pub fn is_logged_in(&self) -> bool {
        self.access_token.is_some() && self.server.is_some()
    }

    pub fn get_server(&self) -> Option<&str> {
        self.server.as_deref()
    }
}

impl Drop for Config {
    fn drop(&mut self) {
        clear_secret(&mut self.access_token);
        clear_secret(&mut self.refresh_token);
        clear_secret(&mut self.encrypted_key);
        clear_secret(&mut self.encrypted_private_key);
        clear_secret(&mut self.email);
        clear_org_keys(&mut self.org_keys);
    }
}

impl Drop for ProfileLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};
    use tempfile::TempDir;

    #[cfg(unix)]
    fn permissions_mode(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn validate_profile_accepts_safe_values() {
        assert!(Config::validate_profile("agent-01").is_ok());
        assert!(Config::validate_profile("agent.one_two").is_ok());
    }

    #[test]
    fn validate_profile_rejects_unsafe_values() {
        assert!(Config::validate_profile("").is_err());
        assert!(Config::validate_profile("../agent").is_err());
        assert!(Config::validate_profile("agent with spaces").is_err());
    }

    #[test]
    fn config_path_is_profile_scoped() {
        let path = Config::config_path("agent-a").expect("path should resolve");
        let display = path.to_string_lossy();
        assert!(display.contains("profiles/agent-a/config.json"));
    }

    #[cfg(unix)]
    #[test]
    fn profile_lock_contention_times_out_quickly() {
        let temp = TempDir::new().unwrap();
        let first = Config::acquire_lock_at_dir(temp.path(), Duration::from_secs(1)).unwrap();
        let started = Instant::now();
        let error = match Config::acquire_lock_at_dir(temp.path(), Duration::from_millis(50)) {
            Ok(_) => panic!("second profile lock unexpectedly acquired"),
            Err(error) => error,
        };

        assert!(error.to_string().contains("timed out"));
        assert!(started.elapsed() < Duration::from_secs(2));
        drop(first);
        let second = Config::acquire_lock_at_dir(temp.path(), Duration::from_millis(100)).unwrap();
        drop(second);
    }

    #[cfg(unix)]
    #[test]
    fn atomic_save_uses_private_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let temp = TempDir::new().unwrap();
        let dir = temp.path().join("profile");
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        let path = dir.join("config.json");
        let mut config = Config::default();
        config.access_token = Some("token".to_owned());

        config.save_to_path(&path).unwrap();

        assert_eq!(permissions_mode(&dir), 0o700);
        assert_eq!(permissions_mode(&path), 0o600);
        let loaded = Config::load_from_path(&path).unwrap();
        assert_eq!(loaded.access_token.as_deref(), Some("token"));
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_are_rejected_for_load_and_save() {
        use std::os::unix::fs::symlink;

        let temp = TempDir::new().unwrap();
        let target = temp.path().join("target.json");
        fs::write(&target, "{}").unwrap();
        let link = temp.path().join("link.json");
        symlink(&target, &link).unwrap();
        let error = match Config::load_from_path(&link) {
            Ok(_) => panic!("symlink config was loaded"),
            Err(error) => error,
        };
        assert!(error.to_string().contains("symlink"));

        let real_dir = temp.path().join("real");
        fs::create_dir(&real_dir).unwrap();
        let dir_link = temp.path().join("dir-link");
        symlink(&real_dir, &dir_link).unwrap();
        let config = Config::default();
        let error = match config.save_to_path(&dir_link.join("config.json")) {
            Ok(()) => panic!("save through a symlinked directory succeeded"),
            Err(error) => error,
        };
        assert!(error.to_string().contains("symlink"));

        let destination_link = temp.path().join("destination.json");
        symlink(&target, &destination_link).unwrap();
        let error = match config.save_to_path(&destination_link) {
            Ok(()) => panic!("save over a symlink succeeded"),
            Err(error) => error,
        };
        assert!(error.to_string().contains("symlink"));
    }

    #[cfg(unix)]
    #[test]
    fn load_rejects_group_or_world_accessible_config() {
        use std::os::unix::fs::PermissionsExt;

        let temp = TempDir::new().unwrap();
        let path = temp.path().join("config.json");
        fs::write(&path, "{}").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();

        let error = match Config::load_from_path(&path) {
            Ok(_) => panic!("insecure config was loaded"),
            Err(error) => error,
        };
        assert!(error.to_string().contains("chmod 600"));
    }

    #[test]
    fn clear_session_clears_all_session_fields() {
        let mut config = Config {
            server: Some("https://vault.example.com".to_owned()),
            client_id: Some("client".to_owned()),
            email: Some("user@example.com".to_owned()),
            access_token: Some("access".to_owned()),
            refresh_token: Some("refresh".to_owned()),
            token_expiry: Some(123),
            encrypted_key: Some("key".to_owned()),
            encrypted_private_key: Some("private".to_owned()),
            kdf_iterations: Some(100000),
            org_keys: [("org".to_owned(), "org-secret".to_owned())]
                .into_iter()
                .collect(),
        };

        config.clear_session();

        assert!(config.email.is_none());
        assert!(config.access_token.is_none());
        assert!(config.refresh_token.is_none());
        assert!(config.token_expiry.is_none());
        assert!(config.encrypted_key.is_none());
        assert!(config.encrypted_private_key.is_none());
        assert!(config.kdf_iterations.is_none());
        assert!(config.org_keys.is_empty());
        assert_eq!(config.server.as_deref(), Some("https://vault.example.com"));
        assert_eq!(config.client_id.as_deref(), Some("client"));
    }

    #[test]
    fn debug_redacts_config_secrets() {
        let mut config = Config::default();
        config.access_token = Some("access-secret".to_owned());
        config.encrypted_key = Some("encrypted-key-secret".to_owned());
        config.org_keys = [("org-id".to_owned(), "org-secret".to_owned())]
            .into_iter()
            .collect();
        let debug = format!("{:?}", config);

        assert!(debug.contains("[REDACTED]"));
        assert!(debug.contains("<1 redacted>"));
        assert!(debug.contains("refresh_token: None"));
        assert!(debug.contains("encrypted_private_key: None"));
        assert!(!debug.contains("access-secret"));
        assert!(!debug.contains("encrypted-key-secret"));
        assert!(!debug.contains("org-secret"));
        assert!(!debug.contains("org-id"));
    }
}
