# Trust boundaries

A peer can supply arbitrary text. Accept at most 4096 bytes per literal or decimal
offset. Keep family identity through parsing and comparison. Parse configuration
before serving traffic and reject an empty allowlist. Trust only a verified peer
address. A range classification does not establish who controls a host.
Only hexadecimal digits and colons may precede trailing IPv6 wildcards.
A zone ID or port cannot extend an address into a network.

Work on network bits, never enumerate hosts. Refuse splits beyond 65536 results
before allocating. Reverse DNS returns labels without making queries. Callers
control which address they connect to and must recheck redirects.
