#![no_main]
use laravel_rust_ip_lib_core::Address;
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| {
    if let Some((&flags, rest)) = data.split_first()
        && let Ok(s) = std::str::from_utf8(rest)
        && let Ok(a) = Address::parse(s, flags)
    {
        assert_eq!(Address::parse(&a.to_string(), 0), Ok(a));
    }
});
