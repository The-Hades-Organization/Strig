//! Finding the fields of a JSON document that nothing reads.

use serde_json::Value;

/// The path of the first field of `given` that did not make it into `kept`, the same value read and
/// written again. Names are compared without case or underscores, because some fields are read in
/// two spellings; a field left out for being empty is not reported.
pub fn ignored_field(given: &Value, kept: &Value, path: String) -> Option<String> {
    fn plain(name: &str) -> String {
        name.replace('_', "").to_lowercase()
    }
    match (given, kept) {
        (Value::Object(given), Value::Object(kept)) => given.iter().find_map(|(name, value)| {
            let here = if path.is_empty() {
                name.clone()
            } else {
                format!("{path}.{name}")
            };
            let twin = kept
                .get(name)
                .or_else(|| kept.iter().find(|(k, _)| plain(k) == plain(name)).map(|(_, v)| v));
            match twin {
                Some(twin) => ignored_field(value, twin, here),
                None => (!is_empty(value)).then_some(here),
            }
        }),
        (Value::Array(given), Value::Array(kept)) => given
            .iter()
            .zip(kept)
            .enumerate()
            .find_map(|(i, (value, twin))| ignored_field(value, twin, format!("{path}[{i}]"))),
        _ => None,
    }
}

fn is_empty(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::Array(items) => items.is_empty(),
        Value::Object(fields) => fields.is_empty(),
        _ => false,
    }
}
