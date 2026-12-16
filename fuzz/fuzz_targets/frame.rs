//! Ethernet frames from the guest, through the gateway's frame filter.
#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| sbx_gateway::fuzzing::frame(data));
