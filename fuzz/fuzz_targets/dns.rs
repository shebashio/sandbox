//! DNS queries from the guest, answered under a policy with allow, deny and
//! sandbox-scoped rules.
#![no_main]

use std::sync::LazyLock;

use sbx_policy::{Decision, Policy, Preset, Scope};

/// A custom copy of balanced as the default (built-ins are read-only),
/// with rules of its own and one sandbox's.
static POLICY: LazyLock<Policy> = LazyLock::new(|| {
    let mut p = Policy::init(Preset::Balanced);
    p.create("fuzz", "balanced").expect("copy");
    p.set_default("fuzz").expect("default");
    for (d, r, scope) in [
        (Decision::Deny, "evil.github.com", Scope::Default),
        (
            Decision::Allow,
            "*.example.com",
            Scope::Sandbox("fuzz".into()),
        ),
        (Decision::Allow, "**.internal.test:8443", Scope::Default),
    ] {
        p.add(d, r.parse().expect("resource"), &scope)
            .expect("rule");
    }
    p
});

libfuzzer_sys::fuzz_target!(|data: &[u8]| sbx_gateway::fuzzing::dns(data, &POLICY));
