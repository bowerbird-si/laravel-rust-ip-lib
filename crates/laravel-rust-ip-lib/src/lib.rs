//! Laravel validation for mlocati/ip-lib style networks.
//!
//! ```
//! use laravel::validation::{Rule, Rules};
//! use laravel_rust_ip_lib::{AllowList, Error};
//! let allowed = AllowList(vec!["192.0.2.0/24".parse()?]);
//! let _rules = Rules::new().field("peer", [Rule::required(), allowed.into()]);
//! # Ok::<(), Error>(())
//! ```
#![forbid(unsafe_code)]
use laravel::validation::{Field, Rule, RuleError, ValidationRule};
pub use laravel_rust_ip_lib_core::*;

/// Apply PHP matches to canonical input. `AllowList(vec![])` rejects every literal.
#[derive(Clone, Debug)]
pub struct AllowList(pub Vec<Range>);
impl AllowList {
    /// Check a single literal, e.g. list.accepts("192.0.2.9").
    pub fn accepts(&self, s: &str) -> bool {
        s.parse::<Address>()
            .is_ok_and(|a| a.to_string() == s && self.0.iter().any(|r| r.contains(a)))
    }
}
impl ValidationRule for AllowList {
    async fn validate(&self, field: &Field<'_>) -> Result<(), RuleError> {
        if field
            .value
            .and_then(|v| v.as_str())
            .is_some_and(|s| self.accepts(s))
        {
            return Ok(());
        }
        Err(field.reject("The :attribute must be an allowed IP address."))
    }
}
impl From<AllowList> for Rule {
    fn from(list: AllowList) -> Self {
        Self::custom(list)
    }
}
#[test]
fn canonical_peers() -> Result<(), Error> {
    let list = AllowList(vec!["127.*".parse()?]);
    assert!(list.accepts("127.0.0.1"));
    for s in ["127.1", "0127.0.0.1", "::ffff:127.0.0.1", "10.0.0.1", ""] {
        assert!(!list.accepts(s))
    }
    Ok(())
}
#[cfg(test)]
#[tokio::test]
async fn validation() -> Result<(), Error> {
    use laravel::validation::Rules;
    use serde_json::{Map, json};
    let allowed = AllowList(vec!["192.0.2.0/24".parse()?]);
    let rules = Rules::new().field("peer", [Rule::required(), allowed.into()]);
    for (s, ok) in [
        (json!("192.0.2.9"), true),
        (json!("::ffff:192.0.2.9"), false),
        (json!("192.0.2.09"), false),
        (json!(5), false),
    ] {
        let data = Map::from_iter([("peer".into(), s)]);
        assert_eq!(rules.validate(&data).await.is_ok(), ok);
    }
    Ok(())
}
