# Migrating from PHP

Pass zero flags for the factory defaults. Combine flags with bitwise OR.
For the older address factory defaults, enable both port and zone parsing.

| PHP | Rust |
| --- | --- |
| Factory::parseAddressString | Address::parse |
| Factory::parseRangeString | Range::parse |
| Factory::addressFromBytes | Address::from_bytes |
| getRangeFromBoundaries, getRangeFromAddresses | Range::cover |
| getRangesFromBoundaries | Range::blocks |
| getComparableString | comparable |
| getRangeType | range_type |
| toIPv6, toIPv6IPv4Mapped, toIPv4 | six_to_four, mapped, ipv4 |
| getReverseDNSLookupName | reverse_dns |

The six flags in bit order are `flags::PORT`, `flags::ZONE_ID`, `flags::NON_DECIMAL`, `flags::COMPACT`, `flags::SHORT`, `flags::REVERSE`.
Compact pads subnet fields on the right, so `10.2/16` starts at `10.2.0.0`.
Short syntax puts the remaining bits in the last field, so `10.2` means `10.0.0.2`.
Reverse parsing requires a complete address name.

## Differences from PHP

Literals and signed decimal offsets have a 4096-byte limit. A split can return at most 65,536 networks. These limits bound work and memory. Invalid inputs return errors. Exact sizes are decimal strings, including for a single address.

Use a one-element cover for a missing boundary and convert it to a subnet for
the corresponding one-block list. Compare endpoints through the address methods.
Reserved assignments list exceptions after their parent. A network crossing a
classification boundary has no classification (None).
