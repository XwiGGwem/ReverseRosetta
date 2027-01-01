// Python json.dumps(..., sort_keys=True) compatible serializer for signature/hook hashing.
// Default separators in Python are ", " and ": "; ensure_ascii=True is the default.

use serde_json::Value;

pub fn escape_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c if (c as u32) < 0x80 => out.push(c),
            c => {
                let cp = c as u32;
                if cp <= 0xFFFF {
                    out.push_str(&format!("\\u{:04x}", cp));
                } else {
                    let v = cp - 0x10000;
                    let hi = 0xD800 + (v >> 10);
                    let lo = 0xDC00 + (v & 0x3FF);
                    out.push_str(&format!("\\u{:04x}\\u{:04x}", hi, lo));
                }
            }
        }
    }
    out.push('"');
    out
}

pub fn dumps_sorted(v: &Value) -> String {
    match v {
        Value::Null => "null".to_string(),
        Value::Bool(b) => if *b { "true" } else { "false" }.to_string(),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                i.to_string()
            } else if let Some(u) = n.as_u64() {
                u.to_string()
            } else {
                n.to_string()
            }
        }
        Value::String(s) => escape_string(s),
        Value::Array(a) => {
            let parts: Vec<String> = a.iter().map(dumps_sorted).collect();
            format!("[{}]", parts.join(", "))
        }
        Value::Object(o) => {
            // serde_json::Map is a BTreeMap by default (sorted keys)
            let parts: Vec<String> = o
                .iter()
                .map(|(k, val)| format!("{}: {}", escape_string(k), dumps_sorted(val)))
                .collect();
            format!("{{{}}}", parts.join(", "))
        }
    }
}

/// Python dict dumps with integer keys converted to strings; Python sorts by the original
/// comparable key (ints numerically) before converting to strings.
pub fn dumps_with_ordered_pairs(pairs: &[(String, Value)]) -> String {
    let parts: Vec<String> = pairs
        .iter()
        .map(|(k, v)| format!("{}: {}", escape_string(k), dumps_sorted(v)))
        .collect();
    format!("{{{}}}", parts.join(", "))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn matches_python() {
        let v = json!({"cc": "c", "params": [], "ret": [], "rx": ""});
        assert_eq!(dumps_sorted(&v), r#"{"cc": "c", "params": [], "ret": [], "rx": ""}"#);
        assert_eq!(escape_string("가"), "\"\\uac00\"");
    }
}
