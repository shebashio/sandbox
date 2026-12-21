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
    // If punctuation is literal data, mask the entire word even when only
    // the first run of token characters matches a known format.
    let w = word
        .split(|c| !token_char(c))
        .find(|s| !s.is_empty())
        .unwrap_or_default();
    if w.len() == 20
        && w.starts_with("AKIA")
        && w[4..]
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
    {
        return true;
    }
    TOKEN_PREFIXES
        .iter()
        .any(|(p, min)| w.strip_prefix(p).is_some_and(|rest| rest.len() >= *min))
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

/// Only the shell's command string has operators. In ordinary exec arguments
/// (including positional parameters after the script), a semicolon can be data.
fn shell_script(argv: &[String]) -> Option<usize> {
    let program = argv.first()?.rsplit('/').next()?.trim_start_matches('-');
    if !matches!(program, "sh" | "bash" | "dash" | "ash" | "zsh" | "ksh") {
        return None;
    }
    for (i, arg) in argv.iter().enumerate().skip(1) {
        let flags = arg.strip_prefix('-')?;
        if flags == "-" {
            break;
        }
        if !flags.starts_with('-') && flags.contains('c') {
            return Some(i + 1);
        }
    }
    None
}

fn operator(c: char) -> bool {
    matches!(c, ';' | '&' | '|' | '(' | ')' | '<' | '>' | '\n')
}

/// Keep quoted, escaped and concatenated pieces of a value together. An
/// unterminated quote consumes the rest rather than exposing a possible tail.
fn shell_word_end(text: &str) -> usize {
    let mut closers = Vec::new();
    let mut chars = text.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        let close = closers.last().copied();
        match c {
            '\\' => {
                chars.next();
            }
            _ if close == Some(c) => {
                closers.pop();
            }
            // Inside $'...' only escapes and the closing quote matter.
            _ if close == Some('\'') => {}
            '$' if chars.next_if(|&(_, ch)| ch == '(').is_some() => closers.push(')'),
            '$' if chars.next_if(|&(_, ch)| ch == '{').is_some() => closers.push('}'),
            '`' => closers.push(c),
            _ if close == Some('"') => {}
            '$' if chars.next_if(|&(_, ch)| ch == '\'').is_some() => closers.push('\''),
            // Ordinary single quotes have no escapes.
            '\'' => {
                chars.find(|&(_, ch)| ch == '\'');
            }
            '"' => closers.push(c),
            '(' if close == Some(')') => closers.push(')'),
            _ if close.is_none() && (matches!(c, ' ' | '\t') || operator(c)) => return i,
            _ => {}
        }
    }
    text.len()
}

#[derive(Default)]
enum Next {
    #[default]
    Word,
    Header,
    Credential,
    FlagValue,
}

impl Next {
    /// Return the part to keep before a secret, including any assignment
    /// sign. A standalone credential has an empty prefix.
    fn secret_prefix<'a>(&mut self, word: &'a str, shell: bool) -> Option<&'a str> {
        let lower = word.trim_matches(['"', '\'']).to_ascii_lowercase();
        match std::mem::take(self) {
            Self::Header if SCHEMES.contains(&lower.as_str()) => {
                *self = Self::Credential;
                return None;
            }
            Self::FlagValue if word.starts_with("--") => {}
            Self::Header | Self::Credential | Self::FlagValue => return Some(""),
            Self::Word => {}
        }
        if SECRET_HEADERS.contains(&lower.as_str()) {
            *self = Self::Header;
        } else if matches!(lower.as_str(), "bearer" | "basic") {
            *self = Self::Credential;
        } else if let Some((name, _)) = word.split_once('=') {
            if !name.contains(['/', ' ']) && secret_name(name) {
                return Some(&word[..=name.len()]);
            }
        } else if shell && word.starts_with('-') && secret_name(word) {
            *self = Self::FlagValue;
        }
        None
    }
}

/// Scan a script as shell words. Within a word (e.g. a quoted HTTP header),
/// scan plain text for credentials without treating punctuation as syntax.
fn redact_text(mut text: &str, shell: bool) -> String {
    let mut out = String::with_capacity(text.len());
    let mut next = Next::Word;
    while let Some(c) = text.chars().next() {
        let separator = shell && operator(c);
        if separator || c.is_whitespace() {
            if separator {
                next = Next::Word;
            }
            out.push(c);
            text = &text[c.len_utf8()..];
            continue;
        }
        let end = if shell {
            shell_word_end(text)
        } else {
            text.find(char::is_whitespace).unwrap_or(text.len())
        };
        let (word, rest) = text.split_at(end);
        if let Some(prefix) = next.secret_prefix(word, shell) {
            // In a plain argument the shell has already removed any quoting.
            // A credential can contain spaces right up to the argv boundary.
            let value = if shell { word } else { text };
            out.push_str(prefix);
            if value.len() > prefix.len() {
                out.push_str(&keep_quotes(&value[prefix.len()..]));
            }
            if !shell {
                break;
            }
        } else if known_token(word) {
            out.push_str(&keep_quotes(word));
        } else if shell && word.contains(char::is_whitespace) {
            out.push_str(&redact_text(word, false));
        } else if let Some(masked) = url_password(word) {
            out.push_str(&masked);
        } else {
            out.push_str(word);
        }
        text = rest;
    }
    out
}

/// `[redacted]`, keeping quote characters around the original value.
fn keep_quotes(word: &str) -> String {
    let quoted = word
        .strip_prefix('$')
        .filter(|s| s.starts_with(['\'', '"']))
        .unwrap_or(word);
    let lead = word.len() - quoted.trim_start_matches(['"', '\'']).len();
    let trail = word.len() - word.trim_end_matches(['"', '\'']).len();
    // A quoted prefix followed by more value (e.g. 'a b'tail) is not a
    // wrapper around the whole secret.
    if lead + trail >= word.len()
        || ((lead == 0 || trail == 0) && word[lead..word.len() - trail].contains(['\'', '"']))
    {
        return REDACTED.to_owned();
    }
    format!("{}{REDACTED}{}", &word[..lead], &word[word.len() - trail..])
}

/// Redacts a command line. The number of arguments never changes.
pub fn redact(argv: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(argv.len());
    let script = shell_script(argv);
    let mut value_next = false;
    for (i, arg) in argv.iter().enumerate() {
        if value_next {
            value_next = false;
            if !arg.starts_with("--") {
                out.push(REDACTED.to_owned());
                continue;
            }
        }
        if Some(i) == script {
            out.push(redact_text(arg, true));
            continue;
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
        out.push(redact_text(arg, false));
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
            &["sh", "-c", "echo 'a;b' && printf \"x|y\";wait\nls"],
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
    fn shell_separators_end_values_and_start_new_commands() {
        let token = format!("ghp_{}", "a".repeat(36));
        let script = format!("export TOKEN=abc; echo {token};API_KEY=xyz&&run||echo '{token}';");
        assert_eq!(
            r(&["/bin/bash", "-lc", &script])[2],
            "export TOKEN=[redacted]; echo [redacted];API_KEY=[redacted]&&run||echo '[redacted]';"
        );
        assert_eq!(
            r(&["sh", "-c", "tool --token=abc|tool --password 'a b'&wait;"])[2],
            "tool --token=[redacted]|tool --password '[redacted]'&wait;"
        );
    }

    #[test]
    fn quoted_and_escaped_separators_stay_secret() {
        for (script, expected) in [
            (
                r#"TOKEN="a\"; b|c";echo ok"#,
                r#"TOKEN="[redacted]";echo ok"#,
            ),
            ("TOKEN='a ; b && c'; echo ok", "TOKEN='[redacted]'; echo ok"),
            (r"TOKEN=a\;b\ c\|d;echo ok", "TOKEN=[redacted];echo ok"),
            (r"TOKEN=$'a\';b';echo ok", "TOKEN=$'[redacted]';echo ok"),
            (
                "TOKEN=$(printf 'a;b')tail;echo ok",
                "TOKEN=[redacted];echo ok",
            ),
            ("TOKEN=${x:-a;b};echo ok", "TOKEN=[redacted];echo ok"),
            ("TOKEN='a b'tail;echo ok", "TOKEN=[redacted];echo ok"),
            ("TOKEN=head'a b';echo ok", "TOKEN=[redacted];echo ok"),
            ("TOKEN='a; b; echo hidden", "TOKEN='[redacted]"),
            (
                "curl -H 'Authorization: Bearer a;b';echo ok",
                "curl -H 'Authorization: Bearer [redacted]';echo ok",
            ),
            (
                "echo 'ghp_abcdefghijklmnopqrst;tail';echo ok",
                "echo '[redacted]';echo ok",
            ),
        ] {
            assert_eq!(r(&["sh", "-c", script])[2], expected, "{script}");
        }
    }

    #[test]
    fn literal_argv_separators_are_not_shell_syntax() {
        assert_eq!(
            r(&[
                "env",
                "TOKEN=a;b&&c",
                "tool",
                "--token=x;y",
                "--password",
                "a|b"
            ]),
            [
                "env",
                "TOKEN=[redacted]",
                "tool",
                "--token=[redacted]",
                "--password",
                REDACTED
            ]
        );
        assert_eq!(
            r(&["sh", "-c", "echo ok", "TOKEN=a;b"])[3],
            "TOKEN=[redacted]"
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
