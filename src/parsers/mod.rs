pub mod bun;
pub mod conda;
pub mod cpp;
pub mod dart;
pub mod deno;
pub mod dotnet;
pub mod elixir;
pub mod go;
pub mod haskell;
pub mod java;
pub mod julia;
pub mod lein;
pub mod node;
pub mod perl;
pub mod php;
pub mod pnpm;
pub mod python;
pub mod r;
pub mod ruby;
pub mod rust;
pub mod sbt;
pub mod swift;
pub mod yarn;

use crate::yaml::Value;

/// A YAML mapping deserialised as `(key, value)` pairs in document order.
///
/// The YAML lockfile parsers (pnpm, Berry yarn) deserialise into typed structs
/// so the fields they never read — `engines`, `cpu`, `peerDependencies`,
/// tarball URLs, … — are skipped instead of built into a `crate::yaml::Value`
/// tree. Their maps must keep document order, though: it decides the order
/// parent edges are recorded in, and `crate::yaml::Mapping` (an index map) kept
/// it. A `BTreeMap`/`HashMap` would not, so this is a `Vec`.
///
/// A duplicate key is an error, as in [`crate::yaml::Mapping`].
pub(crate) struct YamlMap<V>(pub Vec<(Value, V)>);

impl<'de, V: serde::Deserialize<'de>> serde::Deserialize<'de> for YamlMap<V> {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Visit<V>(std::marker::PhantomData<V>);
        impl<'de, V: serde::Deserialize<'de>> serde::de::Visitor<'de> for Visit<V> {
            type Value = YamlMap<V>;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a mapping")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut m: A,
            ) -> Result<Self::Value, A::Error> {
                let mut out: Vec<(Value, V)> = Vec::with_capacity(m.size_hint().unwrap_or(0));
                while let Some(kv) = m.next_entry()? {
                    out.push(kv);
                }
                crate::yaml::reject_duplicates(&out)?;
                Ok(YamlMap(out))
            }
        }
        d.deserialize_map(Visit(std::marker::PhantomData))
    }
}
