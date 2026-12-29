pub mod config;
pub mod error;
pub mod model;
pub mod protocol;

pub use config::{
    expand_tilde, is_valid_gc_model, path_matches_prefix, sanitize_slug, Config, DataLayout,
    DedupConfig, DriftConfig, GcConfig, IndexMapConfig, LoadedConfig, RecallConfig,
    RetentionConfig, SecurityConfig, TelemetryConfig, CONFIG_VERSION, DEFAULT_GC_MODEL,
    GLOBAL_PROJECT_ID, GLOBAL_SLUG, SCHEMA_VERSION,
};
pub use error::{AppError, AppResult, ErrorCode};
pub use model::*;
pub use protocol::*;

/// Shared serde deserializer accepting either a string or an array of strings
/// (joining non-empty array elements with `", "`) for alias parameters across MCP & GC payloads.
pub fn deserialize_aliases_string<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::de::{SeqAccess, Visitor};
    use std::fmt;

    struct AliasesVisitor;
    impl<'de> Visitor<'de> for AliasesVisitor {
        type Value = String;

        fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
            formatter.write_str("a string or array of strings for search_aliases")
        }

        fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<String, E> {
            Ok(v.to_string())
        }

        fn visit_string<E: serde::de::Error>(self, v: String) -> Result<String, E> {
            Ok(v)
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<String, A::Error> {
            let mut parts: Vec<String> = Vec::new();
            while let Some(item) = seq.next_element::<String>()? {
                let t = item.trim();
                if !t.is_empty() {
                    parts.push(t.to_string());
                }
            }
            Ok(parts.join(", "))
        }

        fn visit_none<E: serde::de::Error>(self) -> Result<String, E> {
            Ok(String::new())
        }

        fn visit_unit<E: serde::de::Error>(self) -> Result<String, E> {
            Ok(String::new())
        }
    }

    deserializer.deserialize_any(AliasesVisitor)
}

/// Optional variant of `deserialize_aliases_string` for patch/resolution structs.
pub fn deserialize_opt_aliases_string<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::de::{SeqAccess, Visitor};
    use std::fmt;

    struct OptAliasesVisitor;
    impl<'de> Visitor<'de> for OptAliasesVisitor {
        type Value = Option<String>;

        fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
            formatter.write_str("null, a string, or an array of strings for aliases")
        }

        fn visit_none<E: serde::de::Error>(self) -> Result<Option<String>, E> {
            Ok(None)
        }

        fn visit_unit<E: serde::de::Error>(self) -> Result<Option<String>, E> {
            Ok(None)
        }

        fn visit_some<D2: serde::Deserializer<'de>>(
            self,
            deserializer: D2,
        ) -> Result<Option<String>, D2::Error> {
            deserialize_aliases_string(deserializer).map(Some)
        }

        fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Option<String>, E> {
            Ok(Some(v.to_string()))
        }

        fn visit_string<E: serde::de::Error>(self, v: String) -> Result<Option<String>, E> {
            Ok(Some(v))
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Option<String>, A::Error> {
            let mut parts: Vec<String> = Vec::new();
            while let Some(item) = seq.next_element::<String>()? {
                let t = item.trim();
                if !t.is_empty() {
                    parts.push(t.to_string());
                }
            }
            Ok(Some(parts.join(", ")))
        }
    }

    deserializer.deserialize_any(OptAliasesVisitor)
}
