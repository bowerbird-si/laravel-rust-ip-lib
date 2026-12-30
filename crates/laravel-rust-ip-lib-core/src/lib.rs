//! IP addresses and networks following mlocati/ip-lib.
//!
//! ```
//! use laravel_rust_ip_lib_core::{Address, Range};
//! let net: Range = "10.*".parse()?;
//! assert!(net.contains("10.0.0.1".parse::<Address>()?));
//! # Ok::<(), laravel_rust_ip_lib_core::Error>(())
//! ```
#![forbid(unsafe_code)]
mod range;
mod types;
pub use range::{Kind, Range};
use std::{
    fmt,
    net::{Ipv4Addr, Ipv6Addr},
    str::FromStr,
};
pub use types::{Type, classify, reserved_ranges};

/// PHP ParseStringFlag constants, e.g. PORT | ZONE_ID.
pub mod flags {
    /// MAY_INCLUDE_PORT, e.g. `[::1]:80`.
    pub const PORT: u8 = 1;
    /// MAY_INCLUDE_ZONEID, e.g. fe80::1%lo.
    pub const ZONE_ID: u8 = 2;
    /// IPV4_MAYBE_NON_DECIMAL, e.g. 0177.0.0.1.
    pub const NON_DECIMAL: u8 = 4;
    /// IPV4SUBNET_MAYBE_COMPACT, e.g. 10/8.
    pub const COMPACT: u8 = 8;
    /// IPV4ADDRESS_MAYBE_NON_QUAD_DOTTED, e.g. 127.1.
    pub const SHORT: u8 = 16;
    /// ADDRESS_MAYBE_RDNS, e.g. 1.0.0.127.in-addr.arpa.
    pub const REVERSE: u8 = 32;
}
use flags::*;

/// Failure of a PHP factory or split operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// Malformed text, incompatible families or out-of-range prefix.
    Invalid,
    /// More than 4096 bytes of text or 65536 split results.
    Limit,
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Invalid => "invalid IP input or out of bounds",
            Self::Limit => "input or split exceeds limit",
        })
    }
}
impl std::error::Error for Error {}
use Error::{Invalid, Limit};
type Result<T> = std::result::Result<T, Error>;

/// PHP IPv4 or IPv6. Mapped literals retain their IPv6 family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Address {
    /// Four octets, e.g. 127.0.0.1.
    V4(Ipv4Addr),
    /// Eight words, e.g. ::1.
    V6(Ipv6Addr),
}
impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V4(a) => a.fmt(f),
            Self::V6(a) => a.fmt(f),
        }
    }
}
impl FromStr for Address {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s, 0)
    }
}
fn digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit())
}
fn parse4(s: &str, f: u8) -> Result<Address> {
    let parts: Vec<_> = s.split('.').collect();
    if parts.len() > 4 || parts.len() != 4 && f & SHORT == 0 {
        return Err(Invalid);
    }
    let mut v = 0u32;
    for (i, &part) in parts.iter().enumerate() {
        let (x, base) = if f & NON_DECIMAL != 0 && part.starts_with('0') {
            match part.trim_start_matches('0').strip_prefix(['x', 'X']) {
                Some(x) => (x, 16),
                None => (part, 8),
            }
        } else {
            (part, 10)
        };
        if x.starts_with('+') {
            return Err(Invalid);
        }
        let n = u32::from_str_radix(x, base).map_err(|_| Invalid)?;
        let shift = if i + 1 == parts.len() { 0 } else { 24 - i * 8 };
        if (n.leading_zeros() as usize) < i * 8 + shift {
            return Err(Invalid);
        }
        v |= n << shift;
    }
    Ok(Address::V4(v.into()))
}
fn reverse(s: &str) -> Result<Address> {
    let lower = s.strip_suffix('.').unwrap_or(s).to_ascii_lowercase();
    if let Some(x) = lower.strip_suffix(".in-addr.arpa") {
        let p: Vec<_> = x.split('.').rev().collect();
        if p.iter()
            .any(|v| v.len() > 3 || v.len() == 3 && v.starts_with('0'))
        {
            return Err(Invalid);
        }
        return parse4(&p.join("."), 0);
    }
    let x = lower.strip_suffix(".ip6.arpa").ok_or(Invalid)?;
    let mut s = String::new();
    for p in x.split('.').rev() {
        if p.len() != 1 || !p.as_bytes()[0].is_ascii_hexdigit() {
            return Err(Invalid);
        }
        s.push_str(p)
    }
    if s.len() != 32 {
        return Err(Invalid);
    }
    Ok(Address::V6(
        u128::from_str_radix(&s, 16).map_err(|_| Invalid)?.into(),
    ))
}
pub(crate) fn magnitude(s: &str) -> Result<(bool, &str)> {
    if s.len() > 4096 {
        return Err(Limit);
    }
    let x = s.strip_prefix(['-', '+']).unwrap_or(s);
    if !digits(x) {
        return Err(Invalid);
    }
    let x = x.trim_start_matches('0');
    if x.is_empty() {
        return Ok((false, "0"));
    }
    Ok((s.starts_with('-'), x))
}
impl Address {
    /// Factory::parseAddressString, e.g. Address::parse("127.1", flags::SHORT).
    pub fn parse(s: &str, f: u8) -> Result<Self> {
        let mut s = s;
        if s.len() > 4096 {
            return Err(Limit);
        }
        if f & REVERSE != 0
            && let Ok(a) = reverse(s)
        {
            return Ok(a);
        }
        if !s.contains(':') {
            return parse4(s, f);
        }
        if s.contains(":::") {
            return Err(Invalid);
        }
        if f & PORT != 0 {
            if let Some((head, tail)) = s.split_once(':')
                && digits(tail)
            {
                return parse4(head, f);
            }
            if let Some((ip, port)) = s.strip_prefix('[').and_then(|v| v.rsplit_once("]:"))
                && digits(port)
                && !ip.contains('\n')
            {
                s = ip
            }
        }
        if f & ZONE_ID != 0
            && let Some((head, _)) = s.split_once('%')
        {
            s = head
        }
        let mixed;
        if s.contains('.') {
            let (head, tail) = s.rsplit_once(':').ok_or(Invalid)?;
            if tail.split('.').any(|p| p.len() > 3) {
                return Err(Invalid);
            }
            mixed = format!("{head}:{}", parse4(tail, 0)?);
            s = &mixed;
        }
        s.parse().map(Self::V6).map_err(|_| Invalid)
    }
    /// Factory::addressFromBytes, e.g. `&[127,0,0,1]`.
    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        match b.len() {
            4 => Ok(Self::V4(Ipv4Addr::from(
                <[u8; 4]>::try_from(b).map_err(|_| Invalid)?,
            ))),
            16 => Ok(Self::V6(Ipv6Addr::from(
                <[u8; 16]>::try_from(b).map_err(|_| Invalid)?,
            ))),
            _ => Err(Invalid),
        }
    }
    /// IPv6::fromWords, e.g. `[0;8]`.
    pub fn from_words(w: [u16; 8]) -> Self {
        Self::V6(w.into())
    }
    /// getWords, e.g. eight zero words for ::.
    pub fn words(self) -> Option<[u16; 8]> {
        match self {
            Self::V6(v) => Some(v.segments()),
            _ => None,
        }
    }
    /// getBytes, e.g. four octets for IPv4.
    pub fn bytes(self) -> Vec<u8> {
        match self {
            Self::V4(v) => v.octets().to_vec(),
            Self::V6(v) => v.octets().to_vec(),
        }
    }
    /// getAddressType, 4 or 6.
    pub fn family(self) -> u8 {
        match self {
            Self::V4(_) => 4,
            Self::V6(_) => 6,
        }
    }
    /// getNumberOfBits, 32 or 128.
    pub fn bit_len(self) -> u8 {
        match self {
            Self::V4(_) => 32,
            Self::V6(_) => 128,
        }
    }
    fn number(self) -> u128 {
        match self {
            Self::V4(v) => u32::from(v).into(),
            Self::V6(v) => v.into(),
        }
    }
    fn with(self, n: u128) -> Self {
        match self {
            Self::V4(_) => Self::V4((n as u32).into()),
            Self::V6(_) => Self::V6(n.into()),
        }
    }
    fn checked(self, n: u128) -> Option<Self> {
        let a = self.with(n);
        (a.number() == n).then_some(a)
    }
    /// getBits, e.g. 32 binary digits for IPv4.
    pub fn bits(self) -> String {
        format!("{:0width$b}", self.number(), width = self.bit_len() as usize)
    }
    /// getComparableString and toString(true), e.g. 001.002.003.004.
    pub fn comparable(self) -> String {
        match self {
            Self::V4(v) => v.octets().map(|b| format!("{b:03}")).join("."),
            Self::V6(v) => v.segments().map(|w| format!("{w:04x}")).join(":"),
        }
    }
    /// IPv4::toOctal, e.g. 0177.00.00.01.
    pub fn octal(self, long: bool) -> Option<String> {
        let Self::V4(v) = self else { return None };
        Some(
            v.octets()
                .map(|b| {
                    if long {
                        format!("{b:04o}")
                    } else {
                        format!("0{b:o}")
                    }
                })
                .join("."),
        )
    }
    /// IPv4::toHexadecimal, e.g. 0x7f.0x0.0x0.0x1.
    pub fn hexadecimal(self, long: bool) -> Option<String> {
        let Self::V4(v) = self else { return None };
        Some(
            v.octets()
                .map(|b| {
                    if long {
                        format!("0x{b:02x}")
                    } else {
                        format!("0x{b:x}")
                    }
                })
                .join("."),
        )
    }
    /// toIPv4 for mapped and 6to4 IPv6 addresses.
    pub fn ipv4(self) -> Option<Self> {
        let Self::V6(v) = self else { return None };
        if v.segments()[0] == 0x2002 {
            Some(Self::V4(((self.number() >> 80) as u32).into()))
        } else {
            v.to_ipv4_mapped().map(Self::V4)
        }
    }
    /// toIPv6IPv4Mapped, e.g. ::ffff:127.0.0.1.
    pub fn mapped(self) -> Self {
        match self {
            Self::V4(v) => Self::V6(v.to_ipv6_mapped()),
            _ => self,
        }
    }
    /// IPv4::toIPv6, e.g. 2002:7f00:1::.
    pub fn six_to_four(self) -> Self {
        match self {
            Self::V4(_) => Self::V6(((0x2002u128 << 112) | (self.number() << 80)).into()),
            _ => self,
        }
    }
    /// toMixedIPv6IPv4String, e.g. ::0.0.0.1.
    pub fn mixed(self, long6: bool, long4: bool) -> Option<String> {
        let Self::V6(_) = self else { return None };
        let a = self.with(self.number() | u32::MAX as u128);
        let b = Self::V4((self.number() as u32).into());
        let head = if long6 { a.comparable() } else { a.to_string() };
        let tail = if long4 { b.comparable() } else { b.to_string() };
        Some(format!(
            "{}{tail}",
            head.strip_suffix("ffff:ffff")
                .or_else(|| head.strip_suffix("255.255.255.255"))?
        ))
    }
    /// getReverseDNSLookupName, e.g. 1.0.0.127.in-addr.arpa.
    pub fn reverse_dns(self) -> String {
        match self {
            Self::V4(v) => {
                let mut b = v.octets();
                b.reverse();
                format!("{}.in-addr.arpa", Ipv4Addr::from(b))
            }
            Self::V6(_) => format!(
                "{}.ip6.arpa",
                format!("{:032x}", self.number())
                    .chars()
                    .rev()
                    .map(|c| c.to_string())
                    .collect::<Vec<_>>()
                    .join(".")
            ),
        }
    }
    /// getAddressAtOffset with decimal text, e.g. "-1".
    pub fn offset(self, s: &str) -> Result<Self> {
        let (neg, x) = magnitude(s)?;
        let n = x.parse().map_err(|_| Invalid)?;
        let v = if neg {
            self.number().checked_sub(n)
        } else {
            self.number().checked_add(n)
        };
        v.and_then(|n| self.checked(n)).ok_or(Invalid)
    }
    /// getNextAddress, None at the last address.
    pub fn next(self) -> Option<Self> {
        self.offset("1").ok()
    }
    /// getPreviousAddress, None at zero.
    pub fn previous(self) -> Option<Self> {
        self.offset("-1").ok()
    }
    /// add, None on overflow or a different family.
    pub fn checked_add(self, other: Self) -> Option<Self> {
        if self.family() != other.family() {
            return None;
        }
        self.checked(self.number().checked_add(other.number())?)
    }
    /// shift, e.g. shift(-1) shifts left one bit.
    pub fn shift(self, n: i32) -> Self {
        let x = self.number();
        self.with(
            if n < 0 {
                x.checked_shl(n.unsigned_abs())
            } else {
                x.checked_shr(n as u32)
            }
            .unwrap_or(0),
        )
    }
    /// matches, e.g. peer.matches(network).
    pub fn matches(self, r: Range) -> bool {
        r.contains(self)
    }
}
