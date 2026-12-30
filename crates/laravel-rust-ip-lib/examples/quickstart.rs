//! Check canonical peers against an allowed network.
use laravel_rust_ip_lib::{AllowList, Error};

fn main() -> Result<(), Error> {
    let allowed = AllowList(vec!["192.0.2.0/24".parse()?]);
    assert!(allowed.accepts("192.0.2.9"));
    assert!(!allowed.accepts("::ffff:192.0.2.9"));
    Ok(())
}
