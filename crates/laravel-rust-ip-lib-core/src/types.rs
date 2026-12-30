use crate::{Address, Range};
use std::sync::LazyLock;
/// PHP Range\Type, with None for a mixed network.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
#[repr(u8)]
pub enum Type {
    /// Unspecified/unknown address.
    Unspecified = 1,
    /// Reserved/internal use only.
    Reserved = 2,
    /// Refer to source hosts on "this" network.
    ThisNetwork = 3,
    /// Internet host loopback address.
    Loopback = 4,
    /// Relay anycast address.
    AnycastRelay = 5,
    /// "Limited broadcast" destination address.
    LimitedBroadcast = 6,
    /// Multicast address assignments - Identify a group of interfaces.
    Multicast = 7,
    /// "Link local" address, allocated for communication between hosts on a single link.
    LinkLocal = 8,
    /// Link local unicast / Link-scoped unicast.
    LinkLocalUnicast = 9,
    /// Discard only.
    DiscardOnly = 10,
    /// Discard.
    Discard = 11,
    /// For use in private networks.
    PrivateNetwork = 12,
    /// Public address.
    Public = 13,
    /// Carrier-grade NAT.
    CGNAT = 14,
}
impl Type {
    /// Type::getName, e.g. "Public address".
    pub fn name(self) -> &'static str {
        match self {
            Self::Unspecified => "Unspecified/unknown address",
            Self::Reserved => "Reserved/internal use only",
            Self::ThisNetwork => "Refer to source hosts on \"this\" network",
            Self::Loopback => "Internet host loopback address",
            Self::AnycastRelay => "Relay anycast address",
            Self::LimitedBroadcast => "\"Limited broadcast\" destination address",
            Self::Multicast => "Multicast address assignments - Identify a group of interfaces",
            Self::LinkLocal => {
                "\"Link local\" address, allocated for communication between hosts on a single link"
            }
            Self::LinkLocalUnicast => "Link local unicast / Link-scoped unicast",
            Self::DiscardOnly => "Discard only",
            Self::Discard => "Discard",
            Self::PrivateNetwork => "For use in private networks",
            Self::Public => "Public address",
            Self::CGNAT => "Carrier-grade NAT",
        }
    }
}
static ASSIGNED: LazyLock<Vec<(Range, Type)>> = LazyLock::new(|| {
    [
        ("0.0.0.0/8", Type::ThisNetwork),
        ("0.0.0.0/32", Type::Unspecified),
        ("10.0.0.0/8", Type::PrivateNetwork),
        ("100.64.0.0/10", Type::CGNAT),
        ("127.0.0.0/8", Type::Loopback),
        ("169.254.0.0/16", Type::LinkLocal),
        ("172.16.0.0/12", Type::PrivateNetwork),
        ("192.0.0.0/24", Type::Reserved),
        ("192.0.2.0/24", Type::Reserved),
        ("192.88.99.0/24", Type::AnycastRelay),
        ("192.168.0.0/16", Type::PrivateNetwork),
        ("198.18.0.0/15", Type::Reserved),
        ("198.51.100.0/24", Type::Reserved),
        ("203.0.113.0/24", Type::Reserved),
        ("224.0.0.0/4", Type::Multicast),
        ("240.0.0.0/4", Type::Reserved),
        ("255.255.255.255/32", Type::LimitedBroadcast),
        ("::/128", Type::Unspecified),
        ("::1/128", Type::Loopback),
        ("100::/8", Type::Discard),
        ("100::/64", Type::DiscardOnly),
        ("2000::/3", Type::Public),
        ("2001::/23", Type::Reserved),
        ("2001::/32", Type::Public),
        ("2001:1::1/128", Type::Public),
        ("2001:1::2/128", Type::Public),
        ("2001:1::3/128", Type::Public),
        ("2001:3::/32", Type::Public),
        ("2001:4:112::/48", Type::Public),
        ("2001:20::/28", Type::Public),
        ("2001:30::/28", Type::Public),
        ("2001:db8::/32", Type::Reserved),
        ("3fff::/20", Type::Reserved),
        ("fc00::/7", Type::PrivateNetwork),
        ("fe80::/10", Type::LinkLocalUnicast),
        ("ff00::/8", Type::Multicast),
    ]
    .into_iter()
    .filter_map(|(s, t)| s.parse().ok().map(|r| (r, t)))
    .collect()
});
/// getReservedRanges with exceptions listed after parents, e.g. reserved_ranges(4).
pub fn reserved_ranges(family: u8) -> impl Iterator<Item = (Range, Type)> {
    ASSIGNED
        .iter()
        .copied()
        .filter(move |(r, _)| r.start().family() == family)
}
impl Address {
    /// getRangeType, e.g. Some(Type::Loopback) for ::1.
    pub fn range_type(self) -> Option<Type> {
        Range::from(self).range_type()
    }
    /// getDefaultReservedRangeType, e.g. Type::Public for IPv4.
    pub fn default_type(self) -> Type {
        if self.family() == 4 {
            Type::Public
        } else {
            Type::Reserved
        }
    }
}
impl Range {
    /// getRangeType, e.g. None for 0.0.0.0/0.
    pub fn range_type(self) -> Option<Type> {
        let r = match (self.start().ipv4(), self.end().ipv4()) {
            (Some(a), Some(b)) => Range::cover(&[a, b]).ok()?,
            _ => self,
        };
        classify(r, reserved_ranges(r.start().family())).unwrap_or_else(|| Some(r.start().default_type()))
    }
}
/// PHP AssignedRange lookup on a flat list of (network, type) pairs.
/// Put exceptions after parents. None means disjoint, Some(None) means
/// partial overlap. Use Range::from(peer) to classify a single address.
pub fn classify(r: Range, assignments: impl IntoIterator<Item = (Range, Type)>) -> Option<Option<Type>> {
    let mut result = None;
    for (network, class) in assignments {
        if network.contains_range(r) {
            result = Some(Some(class))
        } else if r.contains_range(network) {
            return Some(None);
        }
    }
    result
}
impl Address {
    /// Address Type::getName, e.g. "IP v6".
    pub fn family_name(self) -> &'static str {
        match self {
            Self::V4(_) => "IP v4",
            Self::V6(_) => "IP v6",
        }
    }
}
