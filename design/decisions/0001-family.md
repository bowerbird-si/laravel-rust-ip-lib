# Preserve address families

Store the family alongside the address bits. Mapped literals retain their IPv6
identity for comparisons. Apply IPv4 conversion only for classification and
explicit conversion. Derive networks from the prefix and reject inconsistent
inputs. The adapter adds canonical spelling checks for peer validation.
