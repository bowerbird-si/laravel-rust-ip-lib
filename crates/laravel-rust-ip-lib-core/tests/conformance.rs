//! Compare address and network operations with PHP.
use laravel_rust_ip_lib_core::*;
use serde_json::{Value, json};
use std::io::{BufRead, BufReader};
fn text(a: Option<Address>) -> String {
    a.map(|v| v.to_string()).unwrap_or_default()
}
fn spell(rs: Vec<Range>) -> Vec<String> {
    rs.iter().map(ToString::to_string).collect()
}
#[test]
fn php() -> Result<(), Box<dyn std::error::Error>> {
    let path =
        std::env::var("IPLIB_CASES").unwrap_or_else(|_| "../../conformance/fixtures/addresses.jsonl".into());
    let mut count = 0;
    for line in BufReader::new(std::fs::File::open(path)?).lines() {
        let c: Value = serde_json::from_str(&line?)?;
        let s = c["input"].as_str().ok_or(Error::Invalid)?;
        let f = c["flags"].as_u64().ok_or(Error::Invalid)? as u8;
        let b = Address::parse(c["peer"].as_str().ok_or(Error::Invalid)?, f).ok();
        let mut out = json!({});
        if let Ok(a) = Address::parse(s, f) {
            let mut vals = vec![
                a.to_string(),
                a.comparable(),
                a.bits(),
                a.reverse_dns(),
                text(a.next()),
                text(a.previous()),
                a.shift(-7).to_string(),
                a.shift(9).to_string(),
                text(b.and_then(|b| a.checked_add(b))),
                text(a.offset("-1001").ok()),
            ];
            if let Some(w) = a.words() {
                assert_eq!(a, Address::from_words(w));
                vals.extend([
                    text(a.ipv4()),
                    a.mixed(false, false).ok_or(Error::Invalid)?,
                    a.mixed(true, true).ok_or(Error::Invalid)?,
                ]);
            } else {
                vals.extend(
                    [
                        a.octal(false),
                        a.octal(true),
                        a.hexadecimal(false),
                        a.hexadecimal(true),
                    ]
                    .into_iter()
                    .flatten(),
                );
                vals.extend([a.six_to_four().to_string(), a.mapped().to_string()])
            }
            assert_eq!(a, Address::from_bytes(&a.bytes())?);
            out["address"] = json!(vals);
            if let Some(b) = b
                && let Ok(r) = Range::cover(&[a, b])
            {
                out["cover"] = json!(r.to_string());
                if c["blocks"] == true {
                    out["blocks"] = json!(spell(Range::blocks(a, b)?))
                }
            }
        }
        if let Ok(r) = Range::parse(s, f) {
            let class = r.range_type().map(|t| (t as u8).to_string()).unwrap_or_default();
            let matches = if b.is_some_and(|b| b.matches(r)) {
                "yes"
            } else {
                "no"
            };
            out["range"] = json!([
                r.to_string(),
                r.format(true),
                r.start().comparable(),
                r.end().comparable(),
                text(r.mask()),
                r.as_subnet().to_string(),
                r.as_pattern().map(|v| v.to_string()).unwrap_or_default(),
                r.exact_size(),
                class,
                text(r.offset("-2").ok()),
                text(r.offset("2").ok()),
                matches
            ]);
            out["dns"] = json!(r.reverse_dns());
            let parts = r.split((r.prefix() + 1).min(r.start().bit_len()), false)?;
            assert!(
                parts
                    .iter()
                    .all(|&sub| r.contains_range(sub) || sub.contains(r.start()))
            );
            out["split"] = json!(spell(parts));
        }
        assert_eq!(out, c["expected"], "{} {s:?} {f}", c["id"]);
        count += 1;
    }
    assert!(count > 0);
    Ok(())
}
#[test]
fn bounds() -> Result<(), Error> {
    let zoned = Range::parse("fe80::1%en0:*", flags::ZONE_ID)?;
    assert_eq!(zoned.kind(), Kind::Single);
    assert_eq!(zoned.start(), zoned.end());
    assert_eq!(Range::parse("[::1]:*", flags::PORT), Err(Error::Invalid));
    assert_eq!(zoned.start().to_string(), "fe80::1");
    let r: Range = "::/0".parse()?;
    assert_eq!(r.split(128, false), Err(Error::Limit));
    assert_eq!(r.split(255, true), Err(Error::Invalid));
    assert_eq!(r.offset(&format!("-{}", r.exact_size()))?, r.start());
    assert_eq!(r.offset(&r.exact_size()), Err(Error::Invalid));
    assert_eq!(Range::blocks(r.end(), r.start())?, vec![r]);
    for n in [1024, 2048, 4096, 4097] {
        assert_eq!(Address::parse(&"0".repeat(n), flags::SHORT).is_ok(), n <= 4096)
    }
    assert_eq!(r.end().shift(i32::MIN), r.start());
    assert_eq!(reserved_ranges(4).count() + reserved_ranges(6).count(), 36);
    Ok(())
}
#[test]
fn assignments() -> Result<(), Error> {
    use Type::*;
    for (s, want) in [
        ("0.0.0.0", Unspecified),
        ("0.0.0.1", ThisNetwork),
        ("255.255.255.255", LimitedBroadcast),
        ("100.64.0.0", CGNAT),
        ("192.88.99.1", AnycastRelay),
        ("100::1", DiscardOnly),
        ("100:1::", Discard),
        ("2001:2::", Reserved),
        ("2001:3::", Public),
        ("2001:1::3", Public),
        ("3fff::1", Reserved),
        ("ff00::", Multicast),
        ("fc00::", PrivateNetwork),
        ("fe80::", LinkLocalUnicast),
        ("169.254.0.1", LinkLocal),
        ("::ffff:127.0.0.1", Loopback),
        ("::127.0.0.1", Reserved),
        ("2002:7f00:1::", Loopback),
    ] {
        let a: Address = s.parse()?;
        assert_eq!(a.range_type(), Some(want));
        assert!(!a.family_name().is_empty());
        assert!(!want.name().is_empty());
    }
    let r = Range::six_to_four();
    assert_eq!(r.size(), 2f64.powi(112));
    assert_eq!(r.range_type(), None);
    assert_eq!(classify(r, reserved_ranges(4)), None);
    let net: Range = "10.*".parse()?;
    assert_eq!(net.split(16, false)?[255].to_string(), "10.255.*.*");
    assert_eq!(net.split(16, true)?[255].to_string(), "10.255.0.0/16");
    Ok(())
}
