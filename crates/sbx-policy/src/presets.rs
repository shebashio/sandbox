//! The three starting points, as in Docker Sandboxes. Unlike Docker's, the
//! `balanced` list is written out here and in the docs, so a reviewer can
//! see exactly what an agent can reach.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::PolicyError;
use crate::resource::Resource;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Preset {
    /// Every host (`**`). Hard denies still hold.
    AllowAll,
    /// What a coding agent usually needs: [`BALANCED`].
    Balanced,
    /// Nothing until a rule allows it.
    DenyAll,
}

/// Hosts the `balanced` preset allows, on any port.
pub const BALANCED: &[&str] = &[
    // AI model APIs
    "api.anthropic.com",
    "api.openai.com",
    "generativelanguage.googleapis.com",
    "api.mistral.ai",
    "openrouter.ai",
    // Agent sign-in and account services, for the agents' own accounts
    // (not an API key). Claude Code: the hosts its network docs list for the
    // CLI (platform.claude.com does every OAuth token exchange and refresh).
    "claude.ai",
    "claude.com",
    "platform.claude.com",
    "mcp-proxy.anthropic.com",
    "code.claude.com",
    // Codex with a ChatGPT sign-in.
    "auth.openai.com",
    "chatgpt.com",
    // Gemini CLI with a Google sign-in (token exchange, Code Assist API).
    "oauth2.googleapis.com",
    "cloudcode-pa.googleapis.com",
    // Code hosts
    "github.com",
    "api.github.com",
    "codeload.github.com",
    "**.githubusercontent.com",
    "gitlab.com",
    "bitbucket.org",
    // Language package registries
    "registry.npmjs.org",
    "registry.yarnpkg.com",
    "pypi.org",
    "files.pythonhosted.org",
    "crates.io",
    "index.crates.io",
    "static.crates.io",
    "proxy.golang.org",
    "sum.golang.org",
    "rubygems.org",
    "repo.maven.apache.org",
    "repo1.maven.org",
    "api.nuget.org",
    // OS package repositories
    "packages.wolfi.dev",
    "dl-cdn.alpinelinux.org",
    "cdn.alpinelinux.org",
    "deb.debian.org",
    "security.debian.org",
    "archive.ubuntu.com",
    "security.ubuntu.com",
    "ports.ubuntu.com",
    // Container registries
    "registry-1.docker.io",
    "auth.docker.io",
    "production.cloudflare.docker.com",
    "production.cloudfront.docker.com",
    "ghcr.io",
    "cgr.dev",
    "quay.io",
    "public.ecr.aws",
    // Certificate status (OCSP and CRLs)
    "**.lencr.org",
    "ocsp.digicert.com",
    "crl3.digicert.com",
    "crl4.digicert.com",
    "ocsp.pki.goog",
];

impl Preset {
    pub const ALL: [Self; 3] = [Self::AllowAll, Self::Balanced, Self::DenyAll];

    /// The allow rules this preset starts with.
    pub fn rules(self) -> Vec<Resource> {
        let list: &[&str] = match self {
            Self::AllowAll => &["**"],
            Self::Balanced => BALANCED,
            Self::DenyAll => &[],
        };
        list.iter().filter_map(|s| s.parse().ok()).collect()
    }

    /// One line for a person choosing.
    pub fn describe(self) -> &'static str {
        match self {
            Self::AllowAll => {
                "every host (private networks, the host and cloud metadata stay blocked)"
            }
            Self::Balanced => "AI APIs, code hosts, package and container registries (recommended)",
            Self::DenyAll => "nothing until you allow it",
        }
    }
}

impl fmt::Display for Preset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::AllowAll => "allow-all",
            Self::Balanced => "balanced",
            Self::DenyAll => "deny-all",
        })
    }
}

impl FromStr for Preset {
    type Err = PolicyError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|p| p.to_string() == s)
            .ok_or_else(|| {
                PolicyError::Invalid(format!(
                    "unknown preset {s:?}; choose allow-all, balanced or deny-all"
                ))
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_balanced_entry_parses() {
        assert_eq!(Preset::Balanced.rules().len(), BALANCED.len());
        assert_eq!(Preset::AllowAll.rules().len(), 1);
        assert!(Preset::DenyAll.rules().is_empty());
    }

    /// Each agent template must start and sign in under `balanced`: Claude
    /// Code refuses to start when its setup check cannot reach
    /// platform.claude.com.
    #[test]
    fn balanced_lets_every_agent_sign_in() {
        let p = crate::Policy::init(Preset::Balanced);
        for host in [
            "api.anthropic.com",
            "platform.claude.com",
            "claude.ai",
            "api.openai.com",
            "auth.openai.com",
            "chatgpt.com",
            "generativelanguage.googleapis.com",
            "oauth2.googleapis.com",
            "cloudcode-pa.googleapis.com",
        ] {
            assert!(p.resolves(host, None), "{host} is not allowed by balanced");
        }
    }

    #[test]
    fn names_round_trip() {
        for p in Preset::ALL {
            assert_eq!(p.to_string().parse::<Preset>(), Ok(p));
        }
        assert!("open".parse::<Preset>().is_err());
    }
}
