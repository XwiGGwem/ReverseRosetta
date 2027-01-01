// Pure Swift LLVM-IR signature parser and shorthand spec helpers — Rust port of sbt/gswift_ir.py.

use regex::Regex;
use std::collections::{BTreeMap, HashMap};
use std::sync::OnceLock;

include!("gswift_ir_tables.rs");

pub fn scalars() -> &'static HashMap<&'static str, (&'static str, u32)> {
    static SC: OnceLock<HashMap<&'static str, (&'static str, u32)>> = OnceLock::new();
    SC.get_or_init(|| {
        let mut m = HashMap::new();
        m.insert("i1", ("bool", 1));
        m.insert("i8", ("uint8_t", 1));
        m.insert("i16", ("uint16_t", 2));
        m.insert("i32", ("uint32_t", 4));
        m.insert("i64", ("uint64_t", 8));
        m.insert("i128", ("unsigned __int128", 16));
        m.insert("ptr", ("void*", 8));
        m.insert("float", ("float", 4));
        m.insert("double", ("double", 8));
        m
    })
}

pub const PRE_WORDS: &[&str] = &[
    "declare",
    "define",
    "internal",
    "hidden",
    "private",
    "linkonce_odr",
    "weak_odr",
    "extern_weak",
    "dso_local",
    "protected",
    "local_unnamed_addr",
    "unnamed_addr",
    "noundef",
    "noalias",
    "nonnull",
    "zeroext",
    "signext",
    "swiftcc",
    "swifttailcc",
    "available_externally",
    "external",
    "weak",
    "linkonce",
    "inreg",
];

pub fn ret_ext(w: &str) -> Option<&'static str> {
    match w {
        "zeroext" => Some("z"),
        "signext" => Some("s"),
        _ => None,
    }
}

pub fn abi_sigs() -> &'static HashMap<&'static str, &'static str> {
    static M: OnceLock<HashMap<&'static str, &'static str>> = OnceLock::new();
    M.get_or_init(|| ABI_SIGS.iter().copied().collect())
}

fn coro_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"[vi][rM](?:TW|Tj)?$").unwrap())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Param {
    pub t: String,
    pub a: String,
    pub x: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FuncSig {
    pub cc: String,
    pub ret: Vec<String>,
    pub rx: String,
    pub params: Vec<Param>,
    pub coro: bool,
}

impl FuncSig {
    /// Python dict form {"cc","ret","rx","params"} (+ "coro": True if set).
    pub fn to_json(&self) -> serde_json::Value {
        let mut obj = serde_json::Map::new();
        obj.insert("cc".into(), serde_json::Value::String(self.cc.clone()));
        obj.insert(
            "ret".into(),
            serde_json::Value::Array(
                self.ret
                    .iter()
                    .map(|s| serde_json::Value::String(s.clone()))
                    .collect(),
            ),
        );
        obj.insert("rx".into(), serde_json::Value::String(self.rx.clone()));
        obj.insert(
            "params".into(),
            serde_json::Value::Array(
                self.params
                    .iter()
                    .map(|p| {
                        let mut m = serde_json::Map::new();
                        m.insert("t".into(), serde_json::Value::String(p.t.clone()));
                        m.insert("a".into(), serde_json::Value::String(p.a.clone()));
                        m.insert("x".into(), serde_json::Value::String(p.x.clone()));
                        serde_json::Value::Object(m)
                    })
                    .collect(),
            ),
        );
        if self.coro {
            obj.insert("coro".into(), serde_json::Value::Bool(true));
        }
        serde_json::Value::Object(obj)
    }

    pub fn from_json(v: &serde_json::Value) -> Option<FuncSig> {
        let o = v.as_object()?;
        let cc = o.get("cc")?.as_str()?.to_string();
        let ret = o
            .get("ret")?
            .as_array()?
            .iter()
            .map(|x| x.as_str().map(|s| s.to_string()))
            .collect::<Option<Vec<_>>>()?;
        let rx = o.get("rx").and_then(|x| x.as_str()).unwrap_or("").to_string();
        let mut params = Vec::new();
        if let Some(arr) = o.get("params").and_then(|x| x.as_array()) {
            for p in arr {
                let po = p.as_object()?;
                params.push(Param {
                    t: po.get("t")?.as_str()?.to_string(),
                    a: po.get("a").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                    x: po.get("x").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                });
            }
        }
        Some(FuncSig {
            cc,
            ret,
            rx,
            params,
            coro: o.get("coro").and_then(|x| x.as_bool()).unwrap_or(false),
        })
    }
}

/// Comma-separated items at bracket depth 0 (quotes toggle on every '"', like Python).
pub fn split_top(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut depth: i32 = 0;
    let mut cur = String::new();
    let mut quoted = false;
    for ch in s.chars() {
        if ch == '"' {
            quoted = !quoted;
        }
        if !quoted {
            if "({[<".contains(ch) {
                depth += 1;
            }
            if ")}]>".contains(ch) {
                depth -= 1;
            }
        }
        if ch == ',' && depth == 0 && !quoted {
            out.push(cur.trim().to_string());
            cur.clear();
        } else {
            cur.push(ch);
        }
    }
    let t = cur.trim();
    if !t.is_empty() {
        out.push(t.to_string());
    }
    out
}

/// Index of the parenthesis closing the one at s[i] (parens in quoted LLVM names do not count).
pub fn matching(s: &str, i: usize) -> Result<usize, String> {
    let mut depth = 0i32;
    let mut quoted = false;
    let chars: Vec<(usize, char)> = s.char_indices().collect();
    // find index in chars corresponding to byte index i
    let start = chars
        .iter()
        .position(|(bi, _)| *bi >= i)
        .unwrap_or(chars.len());
    for &(j, ch) in chars[start..].iter() {
        if ch == '"' {
            quoted = !quoted;
        }
        if quoted {
            continue;
        }
        if ch == '(' {
            depth += 1;
        }
        if ch == ')' {
            depth -= 1;
        }
        if depth == 0 {
            return Ok(j);
        }
    }
    Err(format!("unbalanced: {}", &s[..s.len().min(120)]))
}

pub fn named_types(ll: &str) -> HashMap<String, String> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r#"(?m)^(%[\w.$"<>]+) = type (\{.*\})$"#).unwrap());
    let mut out = HashMap::new();
    for c in re.captures_iter(ll) {
        out.insert(c[1].to_string(), c[2].to_string());
    }
    out
}

pub fn ret_types(t: &str, named: &HashMap<String, String>) -> Option<Vec<String>> {
    let raw = named.get(t).map(|s| s.as_str()).unwrap_or(t).trim();
    if raw == "void" {
        return Some(vec![]);
    }
    if raw.starts_with('{') {
        let inner = raw.trim_matches(|c| c == '{' || c == '}');
        let parts = split_top(inner);
        let sc = scalars();
        if parts.iter().all(|p| sc.contains_key(p.as_str())) {
            return Some(parts);
        }
        return None;
    }
    if scalars().contains_key(raw) {
        return Some(vec![raw.to_string()]);
    }
    None
}

pub fn param_of(p: &str) -> Option<Param> {
    let t = p.split_whitespace().next()?;
    if !scalars().contains_key(t) {
        return None;
    }
    let a = if p.contains("sret(") {
        "sret"
    } else if p.contains("swiftself") {
        "self"
    } else if p.contains("swifterror") {
        "error"
    } else if p.contains("swiftasync") {
        "async"
    } else {
        ""
    };
    let padded = format!(" {} ", p);
    let x = if padded.contains(" signext") {
        "s"
    } else if padded.contains(" zeroext") {
        "z"
    } else {
        ""
    };
    Some(Param {
        t: t.to_string(),
        a: a.to_string(),
        x: x.to_string(),
    })
}

pub fn ir_functions(ll: &str) -> HashMap<String, FuncSig> {
    static AT_RE: OnceLock<Regex> = OnceLock::new();
    let at_re = AT_RE.get_or_init(|| Regex::new(r#"^@"([^"]+)"\(|@([\w$.]+)\("#).unwrap());
    let named = named_types(ll);
    let mut out = HashMap::new();
    for ln in ll.lines() {
        if !ln.starts_with("declare ") && !ln.starts_with("define ") {
            continue;
        }
        let at = match ln.find(" @") {
            Some(x) => x,
            None => continue,
        };
        let tail = &ln[at + 1..];
        let m = match at_re.captures(tail) {
            Some(m) => m,
            None => continue,
        };
        let name = m
            .get(1)
            .or_else(|| m.get(2))
            .map(|x| x.as_str())
            .unwrap_or("");
        if name.is_empty() || name.starts_with("llvm.") {
            continue;
        }
        let m_end = m.get(0).unwrap().end();
        let lp = at + 1 + m_end - 1;
        let rp = match matching(ln, lp) {
            Ok(x) => x,
            Err(_) => continue,
        };
        let args_text = &ln[lp + 1..rp];
        let raw_params: Vec<Option<Param>> = split_top(args_text).iter().map(|p| param_of(p)).collect();
        let pre = &ln[..at];
        let rt: String = if let Some(brace) = pre.find('{') {
            pre[brace..pre.rfind('}').unwrap_or(brace) + 1].to_string()
        } else {
            pre.split_whitespace()
                .rev()
                .find(|w| {
                    !PRE_WORDS.contains(w)
                        && !w.starts_with("dereferenceable")
                        && !w.starts_with("range(")
                        && !w.starts_with("align")
                })
                .unwrap_or("")
                .to_string()
        };
        let ret = match ret_types(&rt, &named) {
            Some(r) => r,
            None => continue,
        };
        if raw_params.iter().any(|p| p.is_none()) || ln[lp..rp].contains("...") {
            continue;
        }
        let params: Vec<Param> = raw_params.into_iter().flatten().collect();
        let rx = pre
            .split_whitespace()
            .find_map(|w| ret_ext(w))
            .unwrap_or("")
            .to_string();
        let padded = format!(" {} ", pre);
        let cc = if padded.contains(" swiftcc ") {
            "swift"
        } else if padded.contains(" swifttailcc ") {
            "swiftasync"
        } else {
            "c"
        };
        let coro = coro_re().is_match(name)
            && ret.first().map(|s| s == "ptr").unwrap_or(false)
            && params
                .first()
                .map(|p| p.t == "ptr")
                .unwrap_or(false);
        out.insert(
            "_".to_string() + name,
            FuncSig {
                cc: cc.to_string(),
                ret,
                rx,
                params,
                coro,
            },
        );
    }
    out
}

pub fn witness_pairs(ll: &str) -> BTreeMap<String, String> {
    static DEF_RE: OnceLock<Regex> = OnceLock::new();
    static REF_RE: OnceLock<Regex> = OnceLock::new();
    let def_re = DEF_RE.get_or_init(|| Regex::new(r#"^@"\$s[^"]*Mc" = "#).unwrap());
    let ref_re = REF_RE
        .get_or_init(|| Regex::new(r#"ptrtoint \(ptr @"(?:got\.)?(\$s[^"]+)"#).unwrap());
    let mut out = BTreeMap::new();
    for ln in ll.lines() {
        if !def_re.is_match(ln) {
            continue;
        }
        let refs: Vec<String> = ref_re
            .captures_iter(ln)
            .map(|c| c[1].to_string())
            .collect();
        for (i, r) in refs.iter().enumerate() {
            if r.ends_with("Tq") {
                if let Some(x) = refs.get(i + 1) {
                    if x.ends_with("TW") {
                        out.insert("_".to_string() + r, "_".to_string() + x);
                    }
                }
            }
        }
    }
    out
}

pub fn swiftc_flags(src: &str) -> Vec<String> {
    let content = std::fs::read_to_string(src).unwrap_or_default();
    let first = content.lines().next().unwrap_or("");
    if let Some(pos) = first.find("swiftc:") {
        first[pos + "swiftc:".len()..]
            .split_whitespace()
            .map(|s| s.to_string())
            .collect()
    } else {
        Vec::new()
    }
}

/// Import -> {IR parameter index: signature of the function passed there}.
pub fn closure_args(
    ll: &str,
    funcs: &HashMap<String, FuncSig>,
) -> BTreeMap<String, BTreeMap<usize, FuncSig>> {
    static DEF_RE: OnceLock<Regex> = OnceLock::new();
    static CALL_RE: OnceLock<Regex> = OnceLock::new();
    static ARG_RE: OnceLock<Regex> = OnceLock::new();
    let def_re = DEF_RE
        .get_or_init(|| Regex::new(r#"(?m)^define [^@]*@"?([\w$.]+)"?\("#).unwrap());
    let call_re = CALL_RE
        .get_or_init(|| Regex::new(r#"\bcall [^@]*@"?([\w$.]+)"?\("#).unwrap());
    let arg_re = ARG_RE
        .get_or_init(|| Regex::new(r#"ptr(?: [\w()]+)* @"?([\w$.]+)"?(?: to i64\))?$"#).unwrap());
    let defined: std::collections::HashSet<String> = def_re
        .captures_iter(ll)
        .map(|c| c[1].to_string())
        .collect();
    let mut out: BTreeMap<String, BTreeMap<usize, FuncSig>> = BTreeMap::new();
    for ln in ll.lines() {
        let m = match call_re.captures(ln) {
            Some(m) => m,
            None => continue,
        };
        let callname = m[1].to_string();
        if defined.contains(&callname) || !funcs.contains_key(&format!("_{}", callname)) {
            continue;
        }
        let lp = m.get(0).unwrap().end() - 1;
        let rp = match matching(ln, lp) {
            Ok(x) => x,
            Err(_) => continue,
        };
        let args = split_top(&ln[lp + 1..rp]);
        for (i, a) in args.iter().enumerate() {
            let r = match arg_re.captures(a) {
                Some(r) => r,
                None => continue,
            };
            let g = r[1].to_string();
            if !defined.contains(&g) {
                continue;
            }
            let s = match funcs.get(&format!("_{}", g)) {
                Some(s) => s,
                None => continue,
            };
            let mut s2 = s.clone();
            if s2.cc == "swift" && !s2.params.iter().any(|p| p.a == "self") {
                s2.params.push(Param {
                    t: "ptr".into(),
                    a: "self".into(),
                    x: "".into(),
                });
            }
            out.entry(format!("_{}", callname))
                .or_default()
                .insert(i, s2);
        }
    }
    out
}

/// 'cc|ret,ret|t:attr,t' -> signature dict.
pub fn parse_spec(spec: &str) -> FuncSig {
    let mut it = spec.split('|');
    let cc = it.next().unwrap_or("").to_string();
    let ret_s = it.next().unwrap_or("");
    let ps = it.next().unwrap_or("");
    let ret: Vec<String> = ret_s
        .split(',')
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .collect();
    let params: Vec<Param> = ps
        .split(',')
        .filter(|s| !s.is_empty())
        .map(|p| {
            let mut parts = p.split(':');
            let t = parts.next().unwrap_or("").to_string();
            let a = parts.next().unwrap_or("").to_string();
            Param {
                t,
                a,
                x: String::new(),
            }
        })
        .collect();
    FuncSig {
        cc,
        ret,
        rx: String::new(),
        params,
        coro: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_spec() {
        let s = parse_spec("swift|ptr,i64|ptr:sret,i64");
        assert_eq!(s.cc, "swift");
        assert_eq!(s.ret, vec!["ptr", "i64"]);
        assert_eq!(s.params.len(), 2);
        assert_eq!(s.params[0].a, "sret");
        assert_eq!(s.params[1].t, "i64");
    }

    #[test]
    fn test_split_top() {
        assert_eq!(split_top("a, {b, c}, d"), vec!["a", "{b, c}", "d"]);
        assert_eq!(split_top("i32 %x, ptr @\"a,b\""), vec!["i32 %x", "ptr @\"a,b\""]);
    }

    #[test]
    fn test_ir_functions_simple() {
        let ll = "define swiftcc ptr @foo(i64 noundef %x, ptr swiftself %s) {\nret ptr %s\n}\n";
        let f = ir_functions(ll);
        let s = f.get("_foo").unwrap();
        assert_eq!(s.cc, "swift");
        assert_eq!(s.ret, vec!["ptr"]);
        assert_eq!(s.params.len(), 2);
        assert_eq!(s.params[1].a, "self");
    }

    #[test]
    fn test_abi_sigs_count() {
        assert_eq!(abi_sigs().len(), 172);
    }
}
