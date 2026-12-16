//! The first bytes of a guest connection, read for a TLS ClientHello.
#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| sbx_gateway::fuzzing::sni(data));
