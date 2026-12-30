"""Generate 22,000 additional factory calls for php/generate.php --stream."""

import ipaddress
import json
import random

random.seed(5933)
pick = random.choice
draw = random.randrange

for i in range(22000):
    address = ipaddress.ip_address(random.getrandbits(pick([32, 128])))
    v4 = ipaddress.ip_address(random.getrandbits(32))
    octets = str(v4).split(".")
    literal = pick([
        str(address),
        address.exploded,
        address.reverse_pointer,
        f"{address}/{draw(address.max_prefixlen + 4)}",
        str(address) + "%" + pick(["", "en0", "%x", "a/b"]),
        f"[{address}%lo]:{draw(99999)}",
        f"{v4}:80",
        str(int(v4)),
        hex(int(v4)),
        ".".join(octets[:draw(1, 4)]) + "/" + str(draw(34)),
        ".".join(octets[:draw(1, 4)]) + ".*",
        f"2001:{draw(65536):x}::*",
        pick(["::", "::ffff:", "64:ff9b::", "2002::"]) + str(v4),
        ".".join(pick([x, "0"+x, hex(int(x)), "0"+format(int(x), "o")]) for x in octets),
        f"{v4}/0{draw(33)}",
        f"{address}/128",
        f"::ffff:{v4}/{draw(96, 129)}",
        v4.reverse_pointer.upper() + ".",
    ])
    if draw(4) == 0:
        for _ in range(draw(1, 4)):
            k = draw(len(literal) + 1)
            char = pick(["", "\n", "\x00", " ", "é", "９", "٣", "*", "%", "+", ":", ".", "]", "/", "0"])
            literal = literal[:k] + char + literal[k + draw(2):]
    peer = ipaddress.ip_address(int(address) ^ draw(4096))
    print(json.dumps(dict(id=str(i), input=literal, flags=i % 64, peer=str(peer), blocks=i % 11 == 0)))
