//! YAML reading and writing, and the untyped [`Value`] the lockfile and CI
//! parsers walk. `serde-saphyr` only deserialises into concrete types, so the
//! tree lives here.
//!
//! The options keep what the project relied on in `serde_yaml` (unmaintained,
//! RUSTSEC-2024-0320): YAML 1.2 booleans only, so `on:` stays a key and `yes` a
//! string; `<<` not expanded; `0755` and `1_000` left as strings.

use serde::de::{self, DeserializeOwned, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::ser::{SerializeMap, Serializer};
use serde::{Deserialize, Serialize};

pub use serde_saphyr::{Error, SerializeError};

fn options() -> serde_saphyr::Options {
    serde_saphyr::options! {
        strict_booleans: true,
        leading_zero_numbers_as_strings: true,
        allow_numeric_underscores: false,
        lowercase_radix_prefixes_only: true,
        null_as_string: true,
        non_finite_float_policy: serde_saphyr::NonFiniteFloatPolicy::PassThrough,
        merge_keys: serde_saphyr::MergeKeyPolicy::AsOrdinary,
        // `Mapping` and `YamlMap` reject duplicates themselves.
        duplicate_keys: serde_saphyr::DuplicateKeyPolicy::PassThrough,
        // A snippet would quote the file, and `config.yml` holds tokens.
        with_snippet: false,
        // The defaults refuse a monorepo's lockfile. Alias replay stays capped,
        // which is what stops a "billion laughs".
        budget: serde_saphyr::budget! {
            max_nodes: 20_000_000,
            max_events: 40_000_000,
            max_total_scalar_bytes: 1 << 30,
            max_depth: 128,
            enforce_alias_anchor_ratio: false,
        },
    }
}

/// Parse a single-document file.
pub fn from_str<T: DeserializeOwned>(text: &str) -> Result<T, Error> {
    serde_saphyr::from_str_with_options(text, options())
}

/// Every non-empty document of a multi-document file, in order.
pub fn documents<T: DeserializeOwned>(text: &str) -> Vec<Result<T, Error>> {
    serde_saphyr::read_with_options(&mut text.as_bytes(), options()).collect()
}

pub fn to_string<T: Serialize>(value: &T) -> Result<String, SerializeError> {
    // Folding would split the long lines `harden` searches in a dumped node.
    let plain = serde_saphyr::ser_options! { prefer_block_scalars: false };
    serde_saphyr::to_string_with_options(value, plain)
}

/// Any YAML node. Tags are dropped: the tagged value is what gets read.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub enum Value {
    #[default]
    Null,
    Bool(bool),
    /// As text: numbers are only ever displayed or re-parsed with a unit.
    Number(String),
    String(String),
    Sequence(Vec<Value>),
    Mapping(Mapping),
}

/// A mapping in document order.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct Mapping(Vec<(Value, Value)>);

impl Mapping {
    // ponytail: linear lookup; index it if a parser ever looks up keys in a loop
    // over a large mapping (lockfiles go through `YamlMap`, which iterates).
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.iter().find(|(k, _)| k.as_str() == Some(key)).map(|(_, v)| v)
    }
    pub fn iter(&self) -> impl Iterator<Item = (&Value, &Value)> {
        self.0.iter().map(|(k, v)| (k, v))
    }
    pub fn keys(&self) -> impl Iterator<Item = &Value> {
        self.0.iter().map(|(k, _)| k)
    }
    pub fn values(&self) -> impl Iterator<Item = &Value> {
        self.0.iter().map(|(_, v)| v)
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl<'a> IntoIterator for &'a Mapping {
    type Item = (&'a Value, &'a Value);
    type IntoIter = std::iter::Map<
        std::slice::Iter<'a, (Value, Value)>,
        fn(&'a (Value, Value)) -> (&'a Value, &'a Value),
    >;
    fn into_iter(self) -> Self::IntoIter {
        self.0.iter().map(|(k, v)| (k, v))
    }
}

impl Value {
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.as_mapping()?.get(key)
    }
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::String(s) => Some(s),
            _ => None,
        }
    }
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            _ => None,
        }
    }
    pub fn as_sequence(&self) -> Option<&Vec<Value>> {
        match self {
            Value::Sequence(s) => Some(s),
            _ => None,
        }
    }
    pub fn as_mapping(&self) -> Option<&Mapping> {
        match self {
            Value::Mapping(m) => Some(m),
            _ => None,
        }
    }
}

/// Fails on the first key stated twice: such a file is malformed, and which
/// value a tool would pick is anyone's guess.
pub fn reject_duplicates<V, E: de::Error>(entries: &[(Value, V)]) -> Result<(), E> {
    let mut seen = std::collections::HashSet::with_capacity(entries.len());
    let Some((k, _)) = entries.iter().find(|(k, _)| !seen.insert(k)) else {
        return Ok(());
    };
    let with = match k {
        Value::Null => "with null key".to_string(),
        Value::Bool(b) => format!("with key `{b}`"),
        Value::Number(n) => format!("with key {n}"),
        Value::String(s) => format!("with key {s:?}"),
        _ => "in YAML map".to_string(),
    };
    Err(E::custom(format!("duplicate entry {with}")))
}

impl<'de> Deserialize<'de> for Value {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Visit;
        impl<'de> Visitor<'de> for Visit {
            type Value = Value;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("any YAML value")
            }
            fn visit_unit<E>(self) -> Result<Value, E> {
                Ok(Value::Null)
            }
            fn visit_none<E>(self) -> Result<Value, E> {
                Ok(Value::Null)
            }
            fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
                Value::deserialize(d)
            }
            fn visit_bool<E>(self, b: bool) -> Result<Value, E> {
                Ok(Value::Bool(b))
            }
            fn visit_i64<E>(self, n: i64) -> Result<Value, E> {
                Ok(Value::Number(n.to_string()))
            }
            fn visit_u64<E>(self, n: u64) -> Result<Value, E> {
                Ok(Value::Number(n.to_string()))
            }
            fn visit_i128<E>(self, n: i128) -> Result<Value, E> {
                Ok(Value::Number(n.to_string()))
            }
            fn visit_u128<E>(self, n: u128) -> Result<Value, E> {
                Ok(Value::Number(n.to_string()))
            }
            fn visit_f64<E>(self, n: f64) -> Result<Value, E> {
                // `{:?}` keeps the `.0` of `1.0`.
                Ok(Value::Number(format!("{n:?}")))
            }
            fn visit_str<E>(self, s: &str) -> Result<Value, E> {
                Ok(Value::String(s.to_string()))
            }
            fn visit_string<E>(self, s: String) -> Result<Value, E> {
                Ok(Value::String(s))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Value, A::Error> {
                let mut out = Vec::new();
                while let Some(v) = a.next_element()? {
                    out.push(v);
                }
                Ok(Value::Sequence(out))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Value, A::Error> {
                let mut out = Vec::new();
                while let Some(kv) = a.next_entry()? {
                    out.push(kv);
                }
                reject_duplicates(&out)?;
                Ok(Value::Mapping(Mapping(out)))
            }
        }
        d.deserialize_any(Visit)
    }
}

impl Serialize for Value {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Value::Null => s.serialize_unit(),
            Value::Bool(b) => s.serialize_bool(*b),
            Value::Number(n) | Value::String(n) => s.serialize_str(n),
            Value::Sequence(v) => s.collect_seq(v),
            Value::Mapping(m) => {
                let mut map = s.serialize_map(Some(m.0.len()))?;
                for (k, v) in m {
                    map.serialize_entry(k, v)?;
                }
                map.end()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn get(text: &str) -> Value {
        from_str::<Value>(text).unwrap().get("a").cloned().unwrap()
    }

    #[test]
    fn scalars_read_as_yaml_1_2() {
        for s in ["on", "yes", "no", "0755", "1_000", "2026-08-04", "1:30", "0.1.2"] {
            assert_eq!(get(&format!("a: {s}")), Value::String(s.into()), "{s}");
        }
        assert_eq!(get("a: 1.10"), Value::Number("1.1".into()));
        assert_eq!(get("a: 1440"), Value::Number("1440".into()));
        assert_eq!(get("a: true").as_bool(), Some(true));
        assert_eq!(get("a: ~"), Value::Null);
        // A workflow's `on:` key must not become `true`.
        assert!(from_str::<Value>("on: push").unwrap().get("on").is_some());
        assert_eq!(get("a: !reference [x]").as_sequence().unwrap().len(), 1);
    }

    #[test]
    fn a_duplicate_key_is_an_error_and_merge_keys_are_not_expanded() {
        let err = from_str::<Value>("a: 1\na: 2").unwrap_err().to_string();
        assert!(err.contains("duplicate entry with key \"a\""), "{err}");
        let v: Value = from_str("x: &x {b: 1}\na:\n  <<: *x").unwrap();
        assert!(v.get("a").unwrap().get("<<").is_some());
    }

    #[test]
    fn errors_never_quote_the_file() {
        for text in ["github_token: [s3cret\n", "a: s3cret\n b: - x: [\n"] {
            let e = from_str::<Value>(text).unwrap_err();
            assert!(!format!("{e:#} {e:?}").contains("s3cret"));
        }
    }

    #[test]
    fn a_huge_lockfile_loads_but_an_alias_bomb_does_not() {
        let mut big = String::from("a:\n");
        for i in 0..130_000 {
            big.push_str(&format!("  p{i}: {{v: 1}}\n"));
        }
        assert!(from_str::<Value>(&big).is_ok());

        let mut bomb = String::from("a0: &a0 [x, x, x, x, x, x, x, x, x, x]\n");
        for i in 1..10 {
            let refs = vec![format!("*a{}", i - 1); 10].join(", ");
            bomb.push_str(&format!("a{i}: &a{i} [{refs}]\n"));
        }
        assert!(from_str::<Value>(&bomb).is_err());
    }

    #[test]
    fn a_string_survives_a_round_trip() {
        let long = "x y ".repeat(60);
        for s in ["", "null", "yes", "true", "1e3", "0755", "~", "a: b", "# c", " x ", "l1\nl2\n", long.as_str()] {
            let m = std::collections::BTreeMap::from([("a", s)]);
            assert_eq!(get(&to_string(&m).unwrap()).as_str(), Some(s), "{s:?}");
        }
    }
}
