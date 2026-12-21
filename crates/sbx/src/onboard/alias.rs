//! Import a literal endpoint only. Running ssh -G here could execute a
//! Match exec clause on the controller with browser-provided input.
use std::{fs, io::Read, os::unix::fs::MetadataExt};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};

use super::{endpoint, token};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Lookup {
    pub alias: String,
}

#[derive(Debug, Serialize)]
pub struct Endpoint {
    pub address: String,
    pub port: u16,
    pub user: Option<String>,
}

const INVALID: &str = "Use a simple SSH alias with a literal HostName, or register an approved profile for advanced SSH settings.";
const UNAVAILABLE: &str =
    "Cannot read the controller’s SSH config. Enter a DNS name or IP address.";

pub fn lookup(alias: &str) -> Result<Endpoint> {
    ensure!(token(alias), "Enter a single SSH alias.");
    let path = std::env::home_dir()
        .context(UNAVAILABLE)?
        .join(".ssh/config");
    let meta = fs::symlink_metadata(&path).context(UNAVAILABLE)?;
    ensure!(
        meta.is_file() && meta.uid() == nix::unistd::geteuid().as_raw() && meta.mode() & 0o022 == 0,
        UNAVAILABLE
    );
    let mut config = String::new();
    fs::File::open(path)
        .context(UNAVAILABLE)?
        .take(1_048_577)
        .read_to_string(&mut config)
        .context(UNAVAILABLE)?;
    ensure!(config.len() <= 1_048_576, UNAVAILABLE);
    parse(&config, alias)
}

fn parse(config: &str, alias: &str) -> Result<Endpoint> {
    let mut active = false;
    let mut found = false;
    let mut address = None;
    let mut user = None;
    let mut port = None;
    for line in config.lines() {
        let line = line.split('#').next().unwrap_or_default().trim();
        let Some((key, value)) = line.split_once([' ', '\t', '=']) else {
            continue;
        };
        let value = value.trim().trim_start_matches('=').trim();
        match key.to_ascii_lowercase().as_str() {
            "host" => {
                active = value.eq_ignore_ascii_case(alias);
                ensure!(!active || !found, INVALID);
                found |= active;
            }
            "match" => active = false,
            _ if !active => (),
            "hostname" if address.is_none() => address = Some(value),
            "port" if port.is_none() => port = Some(value.parse::<u16>().context(INVALID)?),
            "user" if user.is_none() && token(value) => user = Some(value.to_owned()),
            "serveraliveinterval" | "serveralivecountmax" | "identityfile" | "identitiesonly" => (),
            _ => bail!(INVALID),
        }
    }
    let address = address.context(INVALID)?;
    let port = port.unwrap_or(22);
    endpoint(address, port).context(INVALID)?;
    Ok(Endpoint {
        address: address.into(),
        user,
        port,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn imports_only_a_single_literal_endpoint() -> Result<()> {
        let entry = parse(
            "Host *\n User global\nHost lab\n HostName = server.example\n User dev\n Port 2222 # ssh\n IdentityFile ~/.ssh/key\nHost other\n HostName replacement",
            "LAB",
        )?;
        assert_eq!(entry.address, "server.example");
        assert_eq!(entry.user.as_deref(), Some("dev"));
        assert_eq!(entry.port, 2222);
        assert_eq!(parse("Host lab\n HostName ::1", "lab")?.port, 22);
        Ok(())
    }

    #[test]
    fn rejects_dynamic_or_ambiguous_settings() {
        for extra in [
            "ProxyCommand example",
            "ProxyJump gateway",
            "Include path",
            "Host lab",
            "User %r",
            "Port 0",
            "LocalCommand example",
            "HostName other",
        ] {
            assert!(parse(&format!("Host lab\nHostName server\n{extra}"), "lab").is_err());
        }
        for text in [
            "Host *\nHostName server",
            "Host lab\nHostName %h.example",
            "Host lab\nMatch exec ignored\nHostName server",
        ] {
            assert!(parse(text, "lab").is_err());
        }
    }
}
