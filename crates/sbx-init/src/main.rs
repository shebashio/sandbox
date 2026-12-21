//! `sbx-init`: PID 1 inside a SHE BASH Sandbox guest.
//!
//! Sets up the minimal system (mounts, hostname), reaps every process, and
//! serves the `sbx.v1.Guest` API on vsock so the host daemon can run and
//! attach to processes. There is no network listener of any kind.

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod accounts;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod hosts;
#[cfg(target_os = "linux")]
mod linux;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod procfs;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod tree;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod trust;

#[cfg(target_os = "linux")]
fn main() {
    linux::main();
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("sbx-init runs only as PID 1 inside a Linux sandbox guest");
    std::process::exit(1);
}
