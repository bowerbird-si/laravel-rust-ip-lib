#![no_main]
use laravel_rust_ip_lib_core::Range;
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| {
    if let Some((&flags, rest)) = data.split_first()
        && let Ok(s) = std::str::from_utf8(rest)
        && let Ok(a) = Range::parse(s, flags)
    {
        let parsed = Range::parse(&a.as_subnet().to_string(), 0);
        assert!(parsed.is_ok_and(|r| r.contains_range(a) && r.end() == a.end()));
    }
});
