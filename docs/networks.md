# Network operations

A bare address is a single range. `10.*` expands to `10.*.*.*`. CIDR input clears host
bits, so `10.0.0.7/23` starts at `10.0.0.0` and ends at `10.0.1.255`.
Use `offset` with decimal text. Zero selects the start and `-1` selects the end.

Use `Range::cover` for one enclosing network. It may include extra hosts.
For an exact inclusive interval use `Range::blocks`. Both accept reversed endpoints
and reject mixed families. Use `exact_size` for the decimal count, even for `::/0`.

Split with a longer prefix and set the second argument to true to force CIDR output.
The result count doubles for each extra bit. More than 16 extra bits exceeds the limit.
Reverse DNS uses octet boundaries for IPv4 and nibble boundaries for IPv6.
A /23 yields two IPv4 zones. No lookup is performed.
