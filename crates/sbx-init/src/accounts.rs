//! Editing `/etc/passwd`, `/etc/group` and `/etc/shadow` text to give the
//! agent user the host user's ids. Pure functions over file contents, so the
//! rules are tested on any host; `linux::workspace` does the file I/O.

/// One parsed `/etc/passwd` line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct User {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub home: String,
}

/// Finds `name` in passwd text.
pub fn find_user(passwd: &str, name: &str) -> Option<User> {
    passwd.lines().find_map(|line| {
        let f: Vec<&str> = line.split(':').collect();
        if f.len() < 7 || f[0] != name {
            return None;
        }
        Some(User {
            name: f[0].to_owned(),
            uid: f[2].parse().ok()?,
            gid: f[3].parse().ok()?,
            home: f[5].to_owned(),
        })
    })
}

fn name_of(line: &str) -> &str {
    line.split(':').next().unwrap_or("")
}

fn id_field(line: &str) -> Option<u32> {
    line.split(':').nth(2)?.parse().ok()
}

/// Returns passwd text with `name` set to exactly `uid:gid`, `home` and
/// `shell`, replacing any earlier line for `name`. Refuses when another user
/// already has `uid`: two names for one uid would make file ownership
/// ambiguous.
pub fn set_user(
    passwd: &str,
    name: &str,
    uid: u32,
    gid: u32,
    home: &str,
    shell: &str,
) -> Result<String, String> {
    if let Some(other) = passwd
        .lines()
        .find(|l| name_of(l) != name && id_field(l) == Some(uid))
    {
        return Err(format!(
            "uid {uid} already belongs to user {:?} in this template",
            name_of(other)
        ));
    }
    let mut out: String = passwd
        .lines()
        .filter(|l| name_of(l) != name)
        .map(|l| format!("{l}\n"))
        .collect();
    out.push_str(&format!("{name}:x:{uid}:{gid}:{name}:{home}:{shell}\n"));
    Ok(out)
}

/// Returns group text in which some group has `gid`: unchanged if one
/// already does (its name is kept), else with a `name` group added (an
/// earlier `name` line with another gid is replaced).
pub fn ensure_group(group: &str, name: &str, gid: u32) -> String {
    if group.lines().any(|l| id_field(l) == Some(gid)) {
        return terminated(group);
    }
    let mut out: String = group
        .lines()
        .filter(|l| name_of(l) != name)
        .map(|l| format!("{l}\n"))
        .collect();
    out.push_str(&format!("{name}:x:{gid}:\n"));
    out
}

/// Returns shadow text with a `name` entry that cannot log in with a
/// password (`*`); sudo is passwordless, so no password is ever needed.
pub fn set_shadow(shadow: &str, name: &str) -> String {
    let mut out: String = shadow
        .lines()
        .filter(|l| name_of(l) != name)
        .map(|l| format!("{l}\n"))
        .collect();
    out.push_str(&format!("{name}:*::0:99999:7:::\n"));
    out
}

fn terminated(s: &str) -> String {
    if s.is_empty() || s.ends_with('\n') {
        s.to_owned()
    } else {
        format!("{s}\n")
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    const PASSWD: &str =
        "root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:nobody:/:/sbin/nologin\n";
    const GROUP: &str = "root:x:0:\ndialout:x:20:\nnobody:x:65534:\n";

    #[test]
    fn adds_and_replaces_the_agent_user() {
        let p = set_user(PASSWD, "agent", 501, 20, "/home/agent", "/bin/bash").unwrap();
        let u = find_user(&p, "agent").unwrap();
        assert_eq!((u.uid, u.gid, u.home.as_str()), (501, 20, "/home/agent"));
        assert!(p.starts_with(PASSWD));

        // Re-running with other ids leaves exactly one agent line.
        let p2 = set_user(&p, "agent", 1000, 1000, "/home/agent", "/bin/sh").unwrap();
        assert_eq!(p2.matches("\nagent:").count(), 1);
        assert_eq!(find_user(&p2, "agent").unwrap().uid, 1000);
        // Same ids again: idempotent.
        assert_eq!(
            set_user(&p2, "agent", 1000, 1000, "/home/agent", "/bin/sh").unwrap(),
            p2
        );
    }

    #[test]
    fn refuses_a_uid_another_user_has() {
        let e = set_user(PASSWD, "agent", 65534, 20, "/home/agent", "/bin/sh").unwrap_err();
        assert!(e.contains("nobody"), "{e}");
        assert!(set_user(PASSWD, "agent", 0, 0, "/home/agent", "/bin/sh").is_err());
    }

    #[test]
    fn group_is_reused_or_added() {
        // macOS staff is gid 20; Wolfi already has a gid 20 group, keep it.
        assert_eq!(ensure_group(GROUP, "agent", 20), GROUP);
        let g = ensure_group(GROUP, "agent", 1000);
        assert!(g.ends_with("agent:x:1000:\n"));
        let g2 = ensure_group(&g, "agent", 1001);
        assert_eq!(g2.matches("agent:").count(), 1);
        assert!(g2.ends_with("agent:x:1001:\n"));
        assert_eq!(ensure_group("x:x:5:", "agent", 5), "x:x:5:\n");
    }

    #[test]
    fn shadow_entry_has_no_password() {
        let s = set_shadow("root:*::0:::::\nagent:$6$old::0:::::\n", "agent");
        assert_eq!(s, "root:*::0:::::\nagent:*::0:99999:7:::\n");
    }

    #[test]
    fn find_user_ignores_malformed_lines() {
        assert!(find_user("agent:x:notanumber:1:a:/h:/bin/sh\n", "agent").is_none());
        assert!(find_user("agent:x:1\n", "agent").is_none());
        assert!(find_user(PASSWD, "agent").is_none());
    }
}
