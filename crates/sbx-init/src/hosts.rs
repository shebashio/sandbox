//! Local hostname resolution for guest programs such as sudo.

/// Match sbxd's single DNS label rule before using the name in /etc/hosts.
pub fn valid_hostname(name: &str) -> bool {
    (1..=63).contains(&name.len())
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && !name.starts_with('-')
        && !name.ends_with('-')
}

/// Keep localhost canonical on 127.0.0.1 and give the guest its own
/// loopback address. Only replace the entry we wrote on a previous boot.
pub fn with_hostname(hosts: &str, name: &str) -> String {
    const PREFIX: &str = "127.0.1.1 ";
    const MARKER: &str = " # sbx-init hostname";
    let mut out = String::new();
    let mut localhost = false;
    let mut mapped = false;
    for line in hosts.lines() {
        if line
            .strip_prefix(PREFIX)
            .and_then(|rest| rest.strip_suffix(MARKER))
            .is_some_and(valid_hostname)
        {
            continue;
        }
        let names = line.split_once('#').map_or(line, |(names, _)| names);
        let mut fields = names.split_ascii_whitespace();
        if let Some(Ok(ip)) = fields.next().map(str::parse::<std::net::Ipv4Addr>)
            && ip.is_loopback()
        {
            for alias in fields {
                localhost |= alias.eq_ignore_ascii_case("localhost");
                mapped |= alias.eq_ignore_ascii_case(name);
            }
        }
        out.push_str(line);
        out.push('\n');
    }
    if !localhost {
        out.push_str("127.0.0.1 localhost\n");
    }
    if !mapped && !name.eq_ignore_ascii_case("localhost") {
        // Give the local mapping priority without deleting template aliases.
        out.insert_str(0, &format!("{PREFIX}{name}{MARKER}\n"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_image_resolves_only_localhost_and_the_guest() {
        let hosts = with_hostname("", "proj-base");
        assert_eq!(
            hosts,
            "127.0.1.1 proj-base # sbx-init hostname\n127.0.0.1 localhost\n"
        );
        assert_eq!(with_hostname("", "LOCALHOST"), "127.0.0.1 localhost\n");
    }

    #[test]
    fn reboot_and_rename_preserve_template_entries() {
        let template =
            "127.0.0.1 localhost\n::1 localhost ip6-localhost\n192.0.2.1 mirror # old-name";
        let first = with_hostname(template, "old-name");
        assert!(first.contains("127.0.1.1 old-name "));
        assert_eq!(with_hostname(&first, "old-name"), first);
        let renamed = with_hostname(&first, "new-name");
        assert_eq!(
            renamed,
            format!("127.0.1.1 new-name # sbx-init hostname\n{template}\n")
        );
    }

    #[test]
    fn respects_existing_loopback_aliases() {
        let template = "127.0.0.1\tlocalhost MyBox\n";
        assert_eq!(with_hostname(template, "mybox"), template);
    }

    #[test]
    fn local_name_precedes_a_conflicting_template_alias() {
        let template = "192.0.2.1 mirror mybox\n127.0.1.1 old extra # sbx-init hostname\n";
        let hosts = with_hostname(template, "mybox");
        assert!(hosts.starts_with("127.0.1.1 mybox "));
        assert!(hosts.contains(template));
        assert_eq!(with_hostname(&hosts, "mybox"), hosts);
    }

    #[test]
    fn accepts_only_sandbox_labels() {
        assert!(valid_hostname("A-1"));
        assert!(valid_hostname(&"a".repeat(63)));
        for bad in [
            "",
            "-a",
            "a-",
            "a.b",
            "a#b",
            "a b",
            "a\nother",
            &"a".repeat(64),
        ] {
            assert!(!valid_hostname(bad));
        }
    }
}
