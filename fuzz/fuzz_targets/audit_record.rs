//! Audit records as the kernel sends them to sbx-init's command monitor:
//! one record per line, its type chosen by the line's first byte, assembled
//! into execs that go through session bookkeeping, redaction and the ring.
#![no_main]

use sbx_monitor::Core;
use sbx_monitor::audit::{
    AUDIT_CWD, AUDIT_EOE, AUDIT_EXECVE, AUDIT_PATH, AUDIT_PROCTITLE, AUDIT_SYSCALL, Assembler,
};

const KINDS: [u16; 7] = [
    AUDIT_SYSCALL,
    AUDIT_EXECVE,
    AUDIT_CWD,
    AUDIT_PATH,
    AUDIT_PROCTITLE,
    AUDIT_EOE,
    1305,
];

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let mut asm = Assembler::new();
    let mut core = Core::with_capacity(1, 64);
    core.register_root(100, "agent");
    let mut now = 0u64;
    for line in data.split(|b| *b == b'\n') {
        let Some((first, text)) = line.split_first() else {
            continue;
        };
        let kind = KINDS[usize::from(*first) % KINDS.len()];
        now += u64::from(*first);
        let text = String::from_utf8_lossy(text);
        for exec in asm.push(kind, &text, now) {
            core.on_exec(exec, now);
        }
    }
    for exec in asm.flush(u64::MAX) {
        core.on_exec(exec, now);
    }
    core.tick(u64::MAX);
    let _ = core.since(0);
});
