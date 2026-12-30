# Allowlist policy

Use the socket peer or a value from a trusted proxy that overwrites incoming forwarding headers.
Reject the request on any validation error. Do not silently drop a malformed configured network.

The default PHP parser reads `010.0.0.1` as `10.0.0.1`. The non-decimal flag reads it
as `8.0.0.1`. Short syntax also allows `127.1` and `2130706433`. Leave these flags off
for authorization. Require the exact canonical spelling, as the Laravel rule does.
This also rejects padded octets, uppercase or expanded IPv6 spellings and extra whitespace.
A port flag accepts arbitrary decimal digits. A zone flag discards the suffix after
`%`. Neither validates an endpoint. Parse allowed networks with zero flags.
A wildcard after a zone suffix can preserve host bits in the lower bound,
while formatting and splitting use the wider network prefix.

`::ffff:127.0.0.1` and `2002:7f00:1::` classify as loopback through IPv4 conversion.
Both remain IPv6 for containment. A broad IPv6 allowlist such as `::/0` includes them.
Use narrow, explicit networks. If a socket reports mapped peers, normalize only
the mapped prefix `::ffff:0:0/96` before applying an IPv4 policy. The general IPv4
conversion also recognizes 6to4. It does not decode `::127.0.0.1` or `64:ff9b::7f00:1`.
Account for any translation your network performs.

For outbound requests, validate every resolved address against the intended networks.
Connect to a checked address without a second lookup, preserve the original TLS host
and repeat the checks for each redirect. Classification alone cannot establish
reachability. This package makes no DNS queries.

Report problems through the [security policy](../SECURITY.md).
