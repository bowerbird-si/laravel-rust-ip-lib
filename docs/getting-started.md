# Check a peer address

Install the package and validate an IP address with Laravel 0.7.

```sh
cargo add laravel-rust-ip-lib@0.1
```

Parse the allowed network once. Reject configuration errors before accepting traffic.
This example uses a fixed documentation network.

```rust
//! Check canonical peers against an allowed network.
use laravel_rust_ip_lib::{AllowList, Error};

fn main() -> Result<(), Error> {
    let allowed = AllowList(vec!["192.0.2.0/24".parse()?]);
    assert!(allowed.accepts("192.0.2.9"));
    assert!(!allowed.accepts("::ffff:192.0.2.9"));
    Ok(())
}
```

Use `AllowList(vec![network]).into()` alongside `Rule::required()` in Laravel. The core crate is `laravel-rust-ip-lib-core`.
The rule compares each literal to its canonical spelling. An empty list denies every address.
Read [Allowlist policy](security.md) before enabling optional syntax.
