//! Keeping secrets out of recorded command lines.
//!
//! Applied in the guest, before an event leaves it, so a secret typed into a
//! command never reaches the host's logs. It is a best effort over common
//! shapes, not a guarantee:
//!
//! - `--password=VALUE`, `--token VALUE`, `API_KEY=VALUE`: the value of a
//!   flag or `key=value` pair whose name says it is a secret;
//! - `Bearer VALUE`, `Basic VALUE`, `Authorization: token VALUE`;
//! - `https://user:PASSWORD@host`;
//! - tokens with a well-known prefix (`sk-…`, `ghp_…`, `AKIA…`), anywhere.
//!
//! Each of these is looked for in whole arguments and in the words of
//! arguments that hold several (a `sh -c` script, a header).

pub const REDACTED: &str = "[redacted]";

/// Names, with `-` and `_` removed and lowercased, that hold a secret, as
/// the whole name or its end (`DB_PASSWORD`, `github-token`).
const SECRET_NAMES: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "token",
    "secret",
    "apikey",
    "accesskey",
    "privatekey",
    "credential",
    "credentials",
    "clientsecret",
    "secretkey",
];

/// Prefixes of well-known token formats, with the least number of token
/// characters that must follow.
const TOKEN_PREFIXES: &[(&str, usize)] = &[
    ("sk-", 16),
    ("ghp_", 20),
    ("gho_", 20),
    ("ghs_", 20),
    ("ghu_", 20),
    ("ghr_", 20),
    ("github_pat_", 20),
    ("glpat-", 16),
    ("xoxb-", 10),
    ("xoxp-", 10),
    ("xoxa-", 10),
    ("xoxs-", 10),
    ("xoxr-", 10),
];

/// Header names whose value is a credential.
const SECRET_HEADERS: &[&str] = &[
    "authorization:",
    "proxy-authorization:",
    "x-api-key:",
    "private-token:",
    "x-auth-token:",
];

/// Authorization schemes: the word after one is the credential.
const SCHEMES: &[&str] = &["bearer", "basic", "token", "digest"];

fn normalized(name: &str) -> String {
    name.trim_start_matches('-')
        .chars()
        .filter(|c| *c != '-' && *c != '_')
        .flat_map(char::to_lowercase)
        .collect()
}

/// Whether a flag or key name says its value is a secret.
pub fn secret_name(name: &str) -> bool {
    let n = normalized(name);
    !n.is_empty() && SECRET_NAMES.iter().any(|s| n.ends_with(s))
}

fn token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')
}

/// Whether `word` (without surrounding quotes) is a token of a well-known
/// format.
fn known_token(word: &str) -> bool {
    let w = word.trim_matches(|c: char| !token_char(c));
    if w.len() == 20
        && w.starts_with("AKIA")
        && w[4..]
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
    {
        return true;
    }
    TOKEN_PREFIXES.iter().any(|(p, min)| {
        w.strip_prefix(p)
            .is_some_and(|rest| rest.len() >= *min && rest.chars().all(token_char))
    })
}

/// `scheme://user:password@host...` with the password replaced.
fn url_password(word: &str) -> Option<String> {
    let scheme_end = word.find("://")? + 3;
    let rest = &word[scheme_end..];
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let at = rest[..authority_end].rfind('@')?;
    let colon = rest[..at].find(':')?;
    if colon + 1 == at {
        return None;
    }
    Some(format!(
        "{}{}{REDACTED}{}",
        &word[..scheme_end],
        &rest[..=colon],
        &rest[at..]
    ))
}

/// What became of one word.
enum Word {
    Kept,
    Replaced(String),
    /// A secret value opened a quote this word does not close: the words up
    /// to the closing quote are part of it.
    OpensQuote(String, char),
}

/// `NAME=value` with a secret name: the value replaced, its quotes kept.
fn key_value(word: &str) -> Option<Word> {
    let (name, value) = word.split_once('=')?;
    if value.is_empty() || name.contains(['/', ' ']) {
        return None;
    }
    if !secret_name(name.trim_start_matches(['"', '\''])) {
        return None;
    }
    if let Some(q) = value.chars().next().filter(|c| matches!(c, '"' | '\'')) {
        let inner = &value[1..];
        return Some(match inner.find(q) {
            Some(end) => Word::Replaced(format!("{name}={q}{REDACTED}{q}{}", &inner[end + 1..])),
            None => Word::OpensQuote(format!("{name}={q}{REDACTED}{q}"), q),
        });
    }
    let quote = &value[value.trim_end_matches(['"', '\'']).len()..];
    Some(Word::Replaced(format!("{name}={REDACTED}{quote}")))
}

/// One word, on its own: `key=value`, a URL, a known token.
fn redact_word(word: &str) -> Word {
    if let Some(w) = key_value(word) {
        return w;
    }
    if let Some(u) = url_password(word) {
        return Word::Replaced(u);
    }
    if known_token(word) {
        return Word::Replaced(keep_quotes(word));
    }
    Word::Kept
}

fn lower_bare(word: &str) -> String {
    word.trim_matches(['"', '\'']).to_ascii_lowercase()
}

/// An argument that may hold several words: each word on its own, and a
/// credential after a secret header or an authorization scheme.
fn redact_text(arg: &str) -> String {
    // Split keeping the whitespace, so the text comes back as it was.
    let mut parts: Vec<String> = Vec::new();
    let mut start = 0;
    let mut in_space = None;
    for (i, c) in arg.char_indices() {
        let space = c.is_whitespace();
        if in_space != Some(space) {
            if i > start {
                parts.push(arg[start..i].to_owned());
            }
            start = i;
            in_space = Some(space);
        }
    }
    if start < arg.len() {
        parts.push(arg[start..].to_owned());
    }

    let mut after_header = false;
    let mut after_scheme = false;
    let mut in_quote: Option<char> = None;
    for part in &mut parts {
        if let Some(q) = in_quote {
            // Still inside a secret's quotes: drop up to the closing one.
            match part.find(q) {
                Some(end) => {
                    *part = part[end + q.len_utf8()..].to_owned();
                    in_quote = None;
                }
                None => part.clear(),
            }
            continue;
        }
        if part.trim().is_empty() {
            continue;
        }
        let lower = lower_bare(part);
        if after_scheme {
            after_scheme = false;
            after_header = false;
            *part = keep_quotes(part);
            continue;
        }
        if after_header {
            if SCHEMES.contains(&lower.as_str()) {
                after_scheme = true;
                continue;
            }
            after_header = false;
            *part = keep_quotes(part);
            continue;
        }
        if SECRET_HEADERS.contains(&lower.as_str()) {
            after_header = true;
            continue;
        }
        if lower == "bearer" || lower == "basic" {
            after_scheme = true;
            continue;
        }
        match redact_word(part) {
            Word::Kept => {}
            Word::Replaced(r) => *part = r,
            Word::OpensQuote(r, q) => {
                *part = r;
                in_quote = Some(q);
            }
        }
    }
    parts.concat()
}

/// `[redacted]`, keeping quote characters around the original value.
fn keep_quotes(word: &str) -> String {
    let lead = word.len() - word.trim_start_matches(['"', '\'']).len();
    let trail = word.len() - word.trim_end_matches(['"', '\'']).len();
    if lead + trail >= word.len() {
        return REDACTED.to_owned();
    }
    format!("{}{REDACTED}{}", &word[..lead], &word[word.len() - trail..])
}

/// Redacts a command line. The number of arguments never changes.
pub fn redact(argv: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(argv.len());
    let mut value_next = false;
    for (i, arg) in argv.iter().enumerate() {
        if value_next {
            value_next = false;
            if !arg.starts_with("--") {
                out.push(REDACTED.to_owned());
                continue;
            }
        }
        // `--password VALUE`: a secret-named flag with nothing attached.
        if i > 0 && arg.starts_with('-') && !arg.contains('=') && secret_name(arg) {
            value_next = true;
            out.push(arg.clone());
            continue;
        }
        // `--password=VALUE`
        if i > 0
            && arg.starts_with('-')
            && let Some((flag, value)) = arg.split_once('=')
            && !value.is_empty()
            && secret_name(flag)
        {
            out.push(format!("{flag}={REDACTED}"));
            continue;
        }
        out.push(redact_text(arg));
    }
    out
}

/// Keeps a command line within `max_bytes` (UTF-8): the arguments that fit
/// whole, the next one cut short and ending in `…`, and the count of those
/// left out entirely.
pub fn cap(argv: Vec<String>, max_bytes: usize) -> (Vec<String>, u32) {
    let mut used = 0;
    let mut out = Vec::new();
    let total = argv.len();
    for arg in argv {
        if used + arg.len() <= max_bytes {
            used += arg.len();
            out.push(arg);
            continue;
        }
        let room = max_bytes.saturating_sub(used);
        if room > 0 {
            let mut end = room.min(arg.len());
            while !arg.is_char_boundary(end) {
                end -= 1;
            }
            out.push(format!("{}…", &arg[..end]));
        }
        break;
    }
    let omitted = u32::try_from(total - out.len()).unwrap_or(u32::MAX);
    (out, omitted)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(args: &[&str]) -> Vec<String> {
        redact(&args.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>())
    }

    #[test]
    fn redacts_secret_flag_values() {
        assert_eq!(
            r(&["mysql", "--password=hunter2", "db"]),
            ["mysql", "--password=[redacted]", "db"]
        );
        assert_eq!(
            r(&["gh", "auth", "--with-token", "ghx"]),
            ["gh", "auth", "--with-token", "[redacted]"]
        );
        assert_eq!(
            r(&["tool", "--api-key", "abc", "--db-password=x"]),
            [
                "tool",
                "--api-key",
                "[redacted]",
                "--db-password=[redacted]"
            ]
        );
        assert_eq!(
            r(&["aws", "--secret-access-key", "AbC"]),
            ["aws", "--secret-access-key", "[redacted]"]
        );
    }

    #[test]
    fn leaves_ordinary_arguments_alone() {
        for args in [
            &["cmd", "--token-file=/run/t", "--password-stdin"][..],
            &["docker", "login", "--password-stdin", "ghcr.io"],
            &["git", "commit", "-m", "rotate the token"],
            &["ls", "-la", "/tmp"],
            &["cat", "secrets.txt"],
            &["grep", "-r", "password", "."],
            &["sort", "-u", "file"],
            &["echo", "sk-short"],
            &["curl", "https://example.com/a?x=1"],
            &["env", "PATH=/usr/bin"],
        ] {
            assert_eq!(r(args), args, "{args:?}");
        }
    }

    #[test]
    fn a_secret_flag_followed_by_another_flag_keeps_it() {
        assert_eq!(
            r(&["tool", "--token", "--verbose"]),
            ["tool", "--token", "--verbose"]
        );
    }

    #[test]
    fn redacts_key_value_pairs_and_env_assignments() {
        assert_eq!(
            r(&["env", "GITHUB_TOKEN=abc", "x"]),
            ["env", "GITHUB_TOKEN=[redacted]", "x"]
        );
        assert_eq!(
            r(&["sh", "-c", "export DB_PASSWORD='p w' && run"]),
            ["sh", "-c", "export DB_PASSWORD='[redacted]' && run"]
        );
        assert_eq!(
            r(&["sh", "-c", "TOKEN=\"a\";echo"]),
            ["sh", "-c", "TOKEN=\"[redacted]\";echo"]
        );
        assert_eq!(
            r(&["sh", "-c", "API_KEY=abc ./deploy.sh"]),
            ["sh", "-c", "API_KEY=[redacted] ./deploy.sh"]
        );
    }

    #[test]
    fn redacts_authorization_headers_and_schemes() {
        assert_eq!(
            r(&["curl", "-H", "Authorization: Bearer abc.def", "https://x"]),
            [
                "curl",
                "-H",
                "Authorization: Bearer [redacted]",
                "https://x"
            ]
        );
        assert_eq!(
            r(&["curl", "-H", "Authorization: token ghx123", "u"]),
            ["curl", "-H", "Authorization: token [redacted]", "u"]
        );
        assert_eq!(
            r(&["curl", "-H", "X-Api-Key: k123", "u"]),
            ["curl", "-H", "X-Api-Key: [redacted]", "u"]
        );
        assert_eq!(
            r(&["sh", "-c", "curl -H 'Authorization: Basic dXNlcjpwdw==' x"]),
            ["sh", "-c", "curl -H 'Authorization: Basic [redacted]' x"]
        );
    }

    #[test]
    fn redacts_url_passwords() {
        assert_eq!(
            r(&["git", "clone", "https://me:s3cret@github.com/a/b"]),
            ["git", "clone", "https://me:[redacted]@github.com/a/b"]
        );
        // A user with no password, and an @ in the path, are kept.
        assert_eq!(
            r(&["git", "clone", "https://me@github.com/a/b"]),
            ["git", "clone", "https://me@github.com/a/b"]
        );
        assert_eq!(
            r(&["open", "https://x.com/@me:x"]),
            ["open", "https://x.com/@me:x"]
        );
    }

    #[test]
    fn redacts_well_known_tokens_anywhere() {
        let gh = format!("ghp_{}", "a".repeat(36));
        let sk = format!("sk-ant-{}", "b1".repeat(20));
        assert_eq!(r(&["echo", &gh]), ["echo", "[redacted]"]);
        assert_eq!(
            r(&["sh", "-c", &format!("echo \"{sk}\" | x")]),
            ["sh", "-c", "echo \"[redacted]\" | x"]
        );
        assert_eq!(r(&["x", "AKIAABCDEFGHIJKLMNOP"]), ["x", "[redacted]"]);
        assert_eq!(r(&["x", "AKIAabc"]), ["x", "AKIAabc"]);
    }

    #[test]
    fn the_program_itself_is_never_taken_for_a_flag() {
        assert_eq!(r(&["--password"]), ["--password"]);
    }

    #[test]
    fn caps_by_bytes_and_counts_what_is_left_out() {
        let argv: Vec<String> = ["aaaa", "bbbb", "cccc", "dddd"]
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        assert_eq!(cap(argv.clone(), 100), (argv.clone(), 0));
        assert_eq!(
            cap(argv.clone(), 10),
            (vec!["aaaa".into(), "bbbb".into(), "cc…".into()], 1)
        );
        assert_eq!(
            cap(argv.clone(), 8),
            (vec!["aaaa".into(), "bbbb".into()], 2)
        );
        // Never splits a character.
        let (got, _) = cap(vec!["é".repeat(10)], 5);
        assert_eq!(got, ["éé…"]);
    }
}
