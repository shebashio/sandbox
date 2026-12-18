//! Embeds the built web app (`web/dist`, from `make web`) into the crate.
//! Without one, a single page says how to build it, so `cargo build` and
//! `cargo test` never need Node. Release builds set `SBX_WEB_REQUIRE_UI=1`,
//! which makes a missing UI an error rather than a stub.

use std::path::{Path, PathBuf};
use std::{env, fs, io};

const STUB: &str = r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>SHE BASH Sandbox</title></head>
<body style="background:#000;color:#fff;font-family:sans-serif;padding:3rem">
<h1>The web UI was not built into this binary.</h1>
<p>Build it with <code>make web</code>, then rebuild <code>sbx</code>.</p>
</body></html>
"#;

fn copy_dir(from: &Path, to: &Path) -> io::Result<()> {
    fs::create_dir_all(to)?;
    for entry in fs::read_dir(from)? {
        let entry = entry?;
        let target = to.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_dir(&entry.path(), &target)?;
        } else {
            fs::copy(entry.path(), &target)?;
        }
    }
    Ok(())
}

fn cargo_dir(var: &str) -> io::Result<PathBuf> {
    env::var_os(var)
        .map(PathBuf::from)
        .ok_or_else(|| io::Error::other(format!("{var} is not set; run this through cargo")))
}

fn main() -> io::Result<()> {
    let dist = cargo_dir("CARGO_MANIFEST_DIR")?.join("../../web/dist");
    let out = cargo_dir("OUT_DIR")?.join("dist");
    println!("cargo:rerun-if-changed={}", dist.display());
    println!("cargo:rerun-if-env-changed=SBX_WEB_REQUIRE_UI");
    if out.exists() {
        fs::remove_dir_all(&out)?;
    }
    if dist.join("index.html").is_file() {
        copy_dir(&dist, &out)?;
        println!("cargo:rustc-cfg=web_ui_built");
    } else if env::var_os("SBX_WEB_REQUIRE_UI").is_some_and(|v| v == "1") {
        return Err(io::Error::other(format!(
            "SBX_WEB_REQUIRE_UI=1 but {} has no index.html; run `make web` first",
            dist.display()
        )));
    } else {
        fs::create_dir_all(&out)?;
        fs::write(out.join("index.html"), STUB)?;
    }
    println!("cargo::rustc-check-cfg=cfg(web_ui_built)");
    Ok(())
}
