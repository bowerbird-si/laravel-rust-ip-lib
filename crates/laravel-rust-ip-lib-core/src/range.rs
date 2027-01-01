use super::{Address, Error, Invalid, Limit, Result, digits, flags::COMPACT, magnitude};
use std::{fmt, str::FromStr};

/// PHP range class, e.g. Kind::Pattern.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Kind {
    /// A bare address.
    Single,
    /// CIDR notation.
    Subnet,
    /// Trailing wildcards.
    Pattern,
}
/// Inclusive network interval, e.g. `"10.*".parse::<Range>()`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Range {
    start: Address,
    end: Address,
    prefix: u8,
    kind: Kind,
}
impl FromStr for Range {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s, 0)
    }
}
impl fmt::Display for Range {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.format(false))
    }
}
impl From<Address> for Range {
    fn from(a: Address) -> Self {
        Self {
            start: a,
            end: a,
            prefix: a.bit_len(),
            kind: Kind::Single,
        }
    }
}
impl Range {
    /// Subnet constructor, e.g. network(peer,24). Host bits are cleared.
    pub fn network(a: Address, p: u8) -> Result<Self> {
        let bits = a.bit_len().checked_sub(p).ok_or(Invalid)?;
        let mask = 1u128.checked_shl(bits.into()).unwrap_or(0).wrapping_sub(1);
        Ok(Self {
            start: a.with(a.number() & !mask),
            end: a.with(a.number() | mask),
            prefix: p,
            kind: Kind::Subnet,
        })
    }
    /// Factory::parseRangeString, e.g. Range::parse("10/8", flags::COMPACT).
    pub fn parse(s: &str, f: u8) -> Result<Self> {
        if s.len() > 4096 {
            return Err(Limit);
        }
        if let Some((head, t)) = s.split_once('/')
            && t.len() <= 9
            && digits(t)
        {
            let mut h = head.to_owned();
            if f & COMPACT != 0 && !h.contains(':') {
                h.push_str(&".0".repeat(3usize.saturating_sub(h.matches('.').count())))
            }
            if let Ok(a) = Address::parse(&h, f)
                && let Ok(p) = t.parse()
                && let Ok(r) = Self::network(a, p)
            {
                return Ok(r);
            }
        }
        if s.ends_with('*') {
            let (sep, unit, count) = if s.ends_with(":*") {
                (":", 16, 8)
            } else {
                (".", 8, 4)
            };
            let mut parts: Vec<_> = s.split(sep).collect();
            let mut j = parts.len();
            while j > 0 && parts[j - 1] == "*" {
                j -= 1;
                parts[j] = "0"
            }
            if j == 0 && parts.len() != count {
                return Err(Invalid);
            }
            if unit == 8 && parts.len() < 4 {
                parts.resize(4, "0")
            }
            let stars = parts.len() - j;
            let fixed = &parts[..j];
            let valid = if unit == 16 {
                fixed
                    .iter()
                    .all(|word| word.bytes().all(|b| b.is_ascii_hexdigit()))
            } else {
                !fixed.iter().any(|v| v.contains('*'))
            };
            if stars > 0
                && stars <= count
                && valid
                && let Ok(a) = Address::parse(&parts.join(sep), f)
                && a.bit_len() as usize == count * unit
            {
                let mut r = Self::network(a, ((count - stars) * unit) as u8)?;
                r.kind = Kind::Pattern;
                return Ok(r);
            }
        }
        Address::parse(s, f).map(Self::from)
    }
    /// Subnet::get6to4, the 2002::/16 network.
    pub fn six_to_four() -> Self {
        let start = 0x2002u128 << 112;
        Self {
            start: Address::V6(start.into()),
            end: Address::V6((start | ((1 << 112) - 1)).into()),
            prefix: 16,
            kind: Kind::Subnet,
        }
    }
    /// PHP range class, e.g. Kind::Single.
    pub fn kind(self) -> Kind {
        self.kind
    }
    /// getStartAddress including the network address.
    pub fn start(self) -> Address {
        self.start
    }
    /// getEndAddress including broadcast.
    pub fn end(self) -> Address {
        self.end
    }
    /// getNetworkPrefix, e.g. 8 for 10.*.
    pub fn prefix(self) -> u8 {
        self.prefix
    }
    /// contains, e.g. network.contains(peer).
    pub fn contains(self, a: Address) -> bool {
        self.start <= a && a <= self.end
    }
    /// containsRange, e.g. network.contains_range(subnet).
    pub fn contains_range(self, r: Self) -> bool {
        self.contains(r.start) && self.contains(r.end)
    }
    /// asSubnet, e.g. 10.0.0.0/8.
    pub fn as_subnet(self) -> Self {
        Self {
            kind: Kind::Subnet,
            ..self
        }
    }
    /// asPattern for whole octets or IPv6 words.
    pub fn as_pattern(self) -> Option<Self> {
        self.prefix
            .is_multiple_of(if self.start.family() == 4 { 8 } else { 16 })
            .then_some(Self {
                kind: Kind::Pattern,
                ..self
            })
    }
    /// getSubnetMask, None for IPv6.
    pub fn mask(self) -> Option<Address> {
        (self.start.family() == 4).then(|| Address::V4(u32::MAX.into()).shift(self.prefix as i32 - 32))
    }
    /// toString(long), e.g. format(true) pads IPv6 words.
    pub fn format(self, long: bool) -> String {
        let a = self.start;
        let s = if long { a.comparable() } else { a.to_string() };
        if self.kind == Kind::Subnet {
            return format!("{s}/{}", self.prefix);
        }
        if self.kind != Kind::Pattern || self.prefix == a.bit_len() {
            return s;
        }
        let Some(words) = a.words() else {
            let mut p: Vec<_> = a.to_string().split('.').map(str::to_owned).collect();
            p[self.prefix as usize / 8..].fill("*".into());
            return p.join(".");
        };
        let k = self.prefix as usize / 16;
        let mut p = words.map(|w| {
            if long {
                format!("{w:04x}")
            } else {
                format!("{w:x}")
            }
        });
        p[k..].fill("*".into());
        let (mut start, mut len, mut run) = (0, 1, 0);
        for (i, v) in p.iter().enumerate() {
            if v == "0" {
                run += 1;
                if run > len {
                    start = i + 1 - run;
                    len = run
                }
            } else {
                run = 0
            }
        }
        if len > 1 {
            format!("{}::{}", p[..start].join(":"), p[start + len..].join(":"))
        } else {
            p.join(":")
        }
    }
    fn host(self) -> u8 {
        self.start.bit_len() - self.prefix
    }
    /// getExactSize as decimal text including 2^128.
    pub fn exact_size(self) -> String {
        if self.host() == 128 {
            "340282366920938463463374607431768211456".into()
        } else {
            (1u128 << self.host()).to_string()
        }
    }
    /// getSize as a power of two, e.g. 256 for IPv4 /24.
    pub fn size(self) -> f64 {
        2f64.powi(self.host().into())
    }
    /// getAddressAtOffset, e.g. "-1" selects the last address.
    pub fn offset(self, s: &str) -> Result<Address> {
        let (neg, x) = magnitude(s)?;
        if neg && self.host() == 128 && x == self.exact_size() && self.start.number() == 0 {
            return Ok(self.start);
        }
        let n = x.parse::<u128>().map_err(|_| Invalid)?;
        let v = if neg {
            self.end.number().checked_sub(n - 1)
        } else {
            self.start.number().checked_add(n)
        };
        v.and_then(|n| self.start.checked(n))
            .filter(|&a| self.contains(a))
            .ok_or(Invalid)
    }
    /// split, e.g. split(24,true) forces CIDR output.
    pub fn split(self, p: u8, force: bool) -> Result<Vec<Self>> {
        if p < self.prefix || p > self.start.bit_len() {
            return Err(Invalid);
        }
        if p - self.prefix > 16 {
            return Err(Limit);
        }
        if p == self.prefix {
            return Ok(vec![if force { self.as_subnet() } else { self }]);
        }
        let count = 1usize << (p - self.prefix);
        let mut out = Vec::with_capacity(count);
        let mut a = self.start;
        for _ in 0..count {
            let r = Self::network(a, p)?;
            out.push(if !force && self.kind == Kind::Pattern {
                r.as_pattern().unwrap_or(r)
            } else {
                r
            });
            if r.end == self.end {
                break;
            }
            a = r.end.next().ok_or(Invalid)?;
        }
        Ok(out)
    }
    /// getReverseDNSLookupName for octet and nibble zones.
    pub fn reverse_dns(self) -> Vec<String> {
        let (unit, radix) = if self.start.family() == 4 {
            (8, 10)
        } else {
            (4, 16)
        };
        let dns = self.start.reverse_dns();
        let labels: Vec<_> = dns.split('.').skip((self.host() / unit) as usize).collect();
        let mut out = vec![labels.join(".")];
        let base = u32::from_str_radix(labels[0], radix).unwrap_or(0);
        for i in 1..1 << (self.host() % unit) {
            let n = base + i;
            let word = if radix == 10 {
                n.to_string()
            } else {
                format!("{n:x}")
            };
            out.push(format!("{word}.{}", labels[1..].join(".")))
        }
        out
    }
    /// getRangeFromBoundaries and getRangeFromAddresses. Pass one item for a missing boundary.
    pub fn cover(items: &[Address]) -> Result<Self> {
        let a = *items.first().ok_or(Invalid)?;
        let mut bits = 0;
        for b in items {
            if a.family() != b.family() {
                return Err(Invalid);
            }
            bits |= a.number() ^ b.number()
        }
        if bits == 0 {
            return Ok(Self::from(a));
        }
        Self::network(a, a.bit_len() - (128 - bits.leading_zeros()) as u8)
    }
    /// getRangesFromBoundaries, e.g. blocks(last,first) also works.
    pub fn blocks(mut a: Address, mut b: Address) -> Result<Vec<Self>> {
        if a.family() != b.family() {
            return Err(Invalid);
        }
        if a > b {
            std::mem::swap(&mut a, &mut b)
        }
        let mut out = Vec::new();
        loop {
            let mut p = a.bit_len().saturating_sub(a.number().trailing_zeros() as u8);
            let mut sub = Self::network(a, p)?;
            while sub.end > b {
                p += 1;
                sub = Self::network(a, p)?
            }
            out.push(sub);
            if sub.end == b {
                break;
            }
            a = sub.end.next().ok_or(Invalid)?;
        }
        Ok(out)
    }
}
