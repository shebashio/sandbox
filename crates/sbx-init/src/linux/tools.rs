//! Small commands `sbx-init` runs when started as an ordinary process with
//! arguments, so guests (the builder VM in particular) need no extra packages:
//!
//! - `sbx-init mount <fstype> <device> <target>`
//! - `sbx-init umount <target>`

use nix::mount::{MntFlags, MsFlags, mount, umount2};

/// Runs a tool if `args` names one. Returns its exit code, or `None` when the
/// arguments are not a tool invocation.
pub fn run(args: &[String]) -> Option<i32> {
    let result = match args {
        [cmd, fstype, device, target] if cmd == "mount" => mount(
            Some(device.as_str()),
            target.as_str(),
            Some(fstype.as_str()),
            MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
            None::<&str>,
        )
        .map_err(|e| format!("mount {device} on {target}: {e}")),
        [cmd, target] if cmd == "umount" => {
            umount2(target.as_str(), MntFlags::empty()).map_err(|e| format!("umount {target}: {e}"))
        }
        [cmd, ..] if cmd == "mount" || cmd == "umount" => Err(
            "usage: sbx-init mount <fstype> <device> <target> | sbx-init umount <target>".into(),
        ),
        _ => return None,
    };
    Some(match result {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("sbx-init: {e}");
            1
        }
    })
}
