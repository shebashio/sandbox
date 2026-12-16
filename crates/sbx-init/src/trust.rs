//! Adding the sandbox's CA to the guest's certificate bundle. Pure text
//! editing, tested on any host; `linux::workspace` does the file I/O.

const BEGIN: &str = "# BEGIN sbx sandbox CA";
const END: &str = "# END sbx sandbox CA";

/// `bundle` with `ca` (PEM) in a marked block at its end, replacing any
/// block an earlier boot added. Running it again changes nothing.
pub fn with_ca(bundle: &str, ca: &str) -> String {
    let mut out = String::with_capacity(bundle.len() + ca.len() + 64);
    let mut skipping = false;
    for line in bundle.lines() {
        if line == BEGIN {
            skipping = true;
            continue;
        }
        if skipping {
            if line == END {
                skipping = false;
            }
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out.push_str(BEGIN);
    out.push('\n');
    out.push_str(ca.trim_end());
    out.push('\n');
    out.push_str(END);
    out.push('\n');
    out
}

/// Whether `pem` looks like one PEM certificate and nothing else.
pub fn is_certificate(pem: &str) -> bool {
    let t = pem.trim();
    t.starts_with("-----BEGIN CERTIFICATE-----")
        && t.ends_with("-----END CERTIFICATE-----")
        && t.matches("-----BEGIN").count() == 1
}

#[cfg(test)]
mod tests {
    use super::*;

    const CA1: &str = "-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----\n";
    const CA2: &str = "-----BEGIN CERTIFICATE-----\nBBB\n-----END CERTIFICATE-----";

    #[test]
    fn appends_once_and_replaces() {
        let base = "-----BEGIN CERTIFICATE-----\nROOT\n-----END CERTIFICATE-----\n";
        let once = with_ca(base, CA1);
        assert!(once.starts_with(base));
        assert!(once.contains("AAA"));
        assert_eq!(with_ca(&once, CA1), once, "idempotent");
        let rotated = with_ca(&once, CA2);
        assert!(!rotated.contains("AAA") && rotated.contains("BBB"));
        assert!(rotated.starts_with(base));
        assert_eq!(rotated.matches(BEGIN).count(), 1);
    }

    #[test]
    fn empty_bundle() {
        assert!(with_ca("", CA1).contains("AAA"));
    }

    #[test]
    fn certificate_shape() {
        assert!(is_certificate(CA1));
        assert!(!is_certificate(
            "-----BEGIN PRIVATE KEY-----\nX\n-----END PRIVATE KEY-----"
        ));
        assert!(!is_certificate(&format!("{CA1}{CA2}")));
        assert!(!is_certificate("junk"));
    }
}
