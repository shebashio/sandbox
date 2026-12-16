//! Rule resources as typed on the command line: anything that parses must
//! print back to text that parses to the same resource.
#![no_main]

use sbx_policy::Resource;

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(resource) = text.parse::<Resource>() else {
        return;
    };
    let shown = resource.to_string();
    let again: Resource = shown
        .parse()
        .unwrap_or_else(|e| panic!("{text:?} printed as {shown:?}, which does not parse: {e}"));
    assert_eq!(again, resource, "{text:?} -> {shown:?}");
    assert_eq!(again.to_string(), shown, "printing is not stable");
});
