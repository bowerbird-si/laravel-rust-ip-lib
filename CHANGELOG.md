# Changelog

All notable changes to this package. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow the package standards'
versioning rules: while the version is `0.x`, a minor release may break, a patch never does.

## [Unreleased]

## [0.2.0] - 2027-01-01

### Changed

- **Breaking:** IPv6 wildcards now apply only to the address, as in mlocati/ip-lib 1.22.4.
  With zone IDs enabled, `::1%en0:*` now gives the single address `::1`.
  With ports enabled, `[::1]:*` is now invalid. Both previously produced a pattern
  from `::1` through `::ffff`. Matches [mlocati/ip-lib#130](https://github.com/mlocati/ip-lib/issues/130).

### Migration from 0.1

To match the whole `::/112` network, put the wildcard in the address.
This also includes `::`, which the old lower bound excluded.

Before:

    let range = Range::parse("::1%en0:*", flags::ZONE_ID)?;

After:

    let range = Range::parse("::*", 0)?;

## [0.1.0] - 2026-12-30

### Added

- Parse, classify and convert addresses and networks. Validate canonical peers against an allowlist.
