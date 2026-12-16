//! SHE BASH Sandbox wire API.
//!
//! One protobuf package, `sbx.v1`, carries both the host API (`Sandboxes`,
//! `System`), spoken by the CLI to `sbxd`, and the guest channel (`Guest`),
//! spoken by `sbxd` to `sbx-init` over vsock.

/// Generated protobuf and gRPC types for `sbx.v1`.
pub mod v1 {
    #![allow(missing_debug_implementations, clippy::all)]
    tonic::include_proto!("sbx.v1");
}

/// vsock port `sbx-init` listens on inside the guest.
pub const GUEST_PORT: u32 = 1024;

/// Where `sbx-init` lives in every guest root disk; booted with `init=`.
/// A directory of its own, so no image layout (merged `/usr`, symlinked
/// `/sbin`) can redirect it.
pub const GUEST_INIT: &str = "/.sbx/sbx-init";

/// Where the local daemon lives. Shared by `sbx` and `sbxd` so they always
/// agree on the socket path.
pub mod local {
    use std::path::{Path, PathBuf};

    /// `$SBX_HOME`, else the platform data dir + `sbx`
    /// (`~/Library/Application Support/sbx` on macOS, `$XDG_DATA_HOME/sbx`
    /// or `~/.local/share/sbx` on Linux).
    pub fn default_home() -> Option<PathBuf> {
        if let Some(h) = std::env::var_os("SBX_HOME") {
            return Some(PathBuf::from(h));
        }
        data_dir().map(|d| d.join("sbx"))
    }

    fn data_dir() -> Option<PathBuf> {
        let home = std::env::home_dir()?;
        if cfg!(target_os = "macos") {
            return Some(home.join("Library").join("Application Support"));
        }
        match std::env::var_os("XDG_DATA_HOME").map(PathBuf::from) {
            Some(x) if x.is_absolute() => Some(x),
            _ => Some(home.join(".local").join("share")),
        }
    }

    /// The daemon's API socket inside a home directory.
    pub fn socket_path(home: &Path) -> PathBuf {
        home.join("sbxd.sock")
    }
}
