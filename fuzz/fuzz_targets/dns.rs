//! DNS queries from the guest, answered under a policy with allow, deny and
//! sandbox-scoped rules.
#![no_main]

use std::sync::LazyLock;

use sbx_policy::{Decision, Policy, Preset};

static POLICY: LazyLock<Policy> = LazyLock::new(|| {
    let mut p = Policy::init(Preset::Balanced);
    for (d, r, sandbox) in [
        (Decision::Deny, "evil.github.com", None),
        (Decision::Allow, "*.example.com", Some("fuzz")),
        (Decision::Allow, "**.internal.test:8443", None),
    ] {
        p.add(d, r.parse().expect("resource"), sandbox.map(String::from))
            .expect("rule");
    }
    p
});

libfuzzer_sys::fuzz_target!(|data: &[u8]| sbx_gateway::fuzzing::dns(data, &POLICY));
