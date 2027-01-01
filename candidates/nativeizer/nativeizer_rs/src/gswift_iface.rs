// swiftcc signatures of Swift symbols that no corpus program calls, derived from the SDK's
// own interfaces — Rust port of sbt/gswift_iface.py.

use crate::err::{catch_lift, notimpl};
use crate::gswift_ir::{self as gir, FuncSig};
use crate::paths;
use crate::proc;
use regex::Regex;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

include!("gswift_iface_tables.rs");

fn nominal_set() -> &'static HashSet<&'static str> {
    static S: OnceLock<HashSet<&'static str>> = OnceLock::new();
    S.get_or_init(|| {
        [
            "Structure",
            "Class",
            "Enum",
            "Protocol",
            "TypeAlias",
            "OtherNominalType",
        ]
        .into_iter()
        .collect()
    })
}
fn bound_set() -> &'static HashSet<&'static str> {
    static S: OnceLock<HashSet<&'static str>> = OnceLock::new();
    S.get_or_init(|| {
        [
            "BoundGenericStructure",
            "BoundGenericClass",
            "BoundGenericEnum",
            "BoundGenericOtherNominalType",
            "BoundGenericTypeAlias",
        ]
        .into_iter()
        .collect()
    })
}
fn fntypes_set() -> &'static HashSet<&'static str> {
    static S: OnceLock<HashSet<&'static str>> = OnceLock::new();
    S.get_or_init(|| {
        [
            "FunctionType",
            "NoEscapeFunctionType",
            "AutoClosureType",
            "EscapingAutoClosureType",
            "ObjCBlock",
            "EscapingObjCBlock",
            "CFunctionPointer",
            "ThinFunctionType",
        ]
        .into_iter()
        .collect()
    })
}
fn pass_set() -> &'static HashSet<&'static str> {
    static S: OnceLock<HashSet<&'static str>> = OnceLock::new();
    S.get_or_init(|| {
        [
            "Type",
            "Shared",
            "Owned",
            "Isolated",
            "NoDerivative",
            "Sending",
            "ReturnType",
        ]
        .into_iter()
        .collect()
    })
}
fn autoclsure_set() -> &'static HashSet<&'static str> {
    static S: OnceLock<HashSet<&'static str>> = OnceLock::new();
    S.get_or_init(|| ["AutoClosureType", "EscapingAutoClosureType"].into_iter().collect())
}
fn accessors_map() -> &'static HashMap<&'static str, &'static str> {
    static M: OnceLock<HashMap<&'static str, &'static str>> = OnceLock::new();
    M.get_or_init(|| {
        let mut m = HashMap::new();
        for (k, v) in [
            ("Getter", "get"),
            ("Setter", "set"),
            ("ModifyAccessor", "modify"),
            ("ReadAccessor", "read"),
            ("Modify2Accessor", "modify"),
            ("Read2Accessor", "read"),
            ("UnsafeMutableAddressor", "modify"),
            ("UnsafeAddressor", "read"),
        ] {
            m.insert(k, v);
        }
        m
    })
}
fn keywords() -> &'static HashSet<&'static str> {
    static S: OnceLock<HashSet<&'static str>> = OnceLock::new();
    S.get_or_init(|| {
        [
            "default", "self", "Self", "Type", "in", "is", "as", "func", "var", "let", "init",
            "deinit", "subscript", "protocol", "extension", "where", "return", "repeat",
            "operator", "Any", "class", "struct", "enum", "throws", "rethrows", "true", "false",
            "nil", "super", "if", "else", "for", "while", "switch", "case", "do", "catch", "try",
            "import", "static",
        ]
        .into_iter()
        .collect()
    })
}
fn no_import() -> &'static HashSet<&'static str> {
    static S: OnceLock<HashSet<&'static str>> = OnceLock::new();
    S.get_or_init(|| ["Swift", "__C", "Foundation"].into_iter().collect())
}
fn reexported(k: &str) -> Option<&'static str> {
    if k == "SwiftUI._FormatSpecifiable" {
        Some("SwiftUICore._FormatSpecifiable")
    } else {
        None
    }
}
fn objc_modules(k: &str) -> Option<&'static str> {
    if k == "CSSearchableItemAttributeSet" {
        Some("CoreSpotlight")
    } else {
        None
    }
}
fn operators() -> &'static [&'static str] {
    &["InfixOperator", "PrefixOperator", "PostfixOperator"]
}
fn conformers(key: &str) -> &'static [&'static str] {
    CONFORMERS
        .iter()
        .find(|(k, _)| *k == key)
        .map(|(_, v)| *v)
        .unwrap_or(&[])
}
fn runtime_src(key: &str) -> Option<&'static str> {
    RUNTIME.iter().find(|(k, _)| *k == key).map(|(_, v)| *v)
}
fn fljags() -> Vec<String> {
    vec![
        "-Onone".into(),
        "-parse-as-library".into(),
        "-Xfrontend".into(),
        "-disable-access-control".into(),
    ]
}

const CACHE: &str = ""; // resolved through paths::sbt_dir()/build/swift_iface
fn cache_dir() -> String {
    std::env::var("GDYLD_SWIFT_IFACE_CACHE").unwrap_or_else(|_| {
        std::path::Path::new(paths::sbt_dir())
            .join("build")
            .join("swift_iface")
            .to_string_lossy()
            .into_owned()
    })
}
fn sg_dir() -> String {
    std::path::Path::new(&cache_dir()).join("symbolgraph").to_string_lossy().into_owned()
}
const JOBS: usize = 8;
const TRIES: usize = 9;

#[derive(Clone, Debug)]
pub struct Node {
    pub k: String,
    pub t: Option<String>,
    pub i: Option<i64>,
    pub c: Vec<Node>,
}
impl Node {
    fn text(&self) -> &str {
        self.t.as_deref().unwrap_or("")
    }
}
fn kid<'a>(n: &'a Node, kind: &str) -> Option<&'a Node> {
    n.c.iter().find(|c| c.k == kind)
}
fn walk<'a>(n: &'a Node, out: &mut Vec<&'a Node>) {
    out.push(n);
    for c in &n.c {
        walk(c, out);
    }
}
fn walk_vec<'a>(n: &'a Node) -> Vec<&'a Node> {
    let mut v = Vec::new();
    walk(n, &mut v);
    v
}

fn node_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r#"^(\s*)kind=(\w+)(?:, text="(.*)")?(?:, index=(\d+))?$"#).unwrap())
}

pub fn parse_tree(lines: &[String]) -> Option<Node> {
    let mut root: Option<Node> = None;
    let mut path: Vec<usize> = Vec::new();
    for ln in lines {
        let m = match node_re().captures(ln) {
            Some(m) => m,
            None => continue,
        };
        let node = Node {
            k: m[2].to_string(),
            t: m.get(3).map(|x| x.as_str().to_string()),
            i: m.get(4).and_then(|x| x.as_str().parse().ok()),
            c: Vec::new(),
        };
        let depth = m[1].len() / 2;
        if depth == 0 {
            root = Some(node);
            path.clear();
        } else {
            if path.len() >= depth {
                path.truncate(depth - 1);
            } else {
                path.truncate(path.len());
            }
            let cur = root.as_mut().expect("root");
            let mut cur = cur;
            for &idx in &path {
                cur = &mut cur.c[idx];
            }
            cur.c.push(node);
            let idx = cur.c.len() - 1;
            path.push(idx);
        }
    }
    root
}

pub fn trees(names: &[String]) -> HashMap<String, Node> {
    let input = names
        .iter()
        .map(|n| n.strip_prefix('_').unwrap_or(n).to_string())
        .collect::<Vec<_>>()
        .join("\n");
    let r = proc::run(
        &[
            "xcrun".into(),
            "swift-demangle".into(),
            "-tree-only".into(),
        ],
        Some(input.as_bytes()),
        Some(Duration::from_secs(300)),
        None,
    );
    let mut out: HashMap<String, Node> = HashMap::new();
    let mut cur: Option<String> = None;
    let mut buf: Vec<String> = Vec::new();
    let mut all: Vec<String> = r.stdout.lines().map(|s| s.to_string()).collect();
    all.push("Demangling for <end>".into());
    for ln in all {
        if let Some(rest) = ln.strip_prefix("Demangling for ") {
            if let Some(c) = &cur {
                if let Some(tree) = parse_tree(&buf) {
                    out.insert(format!("_{}", c), tree);
                }
            }
            cur = Some(rest.to_string());
            buf.clear();
        } else {
            buf.push(ln);
        }
    }
    out
}

fn ident(n: &Node) -> String {
    if n.k != "Identifier" {
        notimpl(format!("name kind {}", n.k));
    }
    let t = n.text();
    if keywords().contains(t) {
        format!("`{}`", t)
    } else {
        t.to_string()
    }
}

#[derive(Clone, Debug, Default)]
pub struct State {
    ctx: HashMap<String, i64>,
    ren: HashMap<String, String>,
    flat: Vec<String>,
    reqs: Vec<String>,
    self_name: String,
    conf: String,
    mainactor: bool,
    own: HashMap<String, String>,
    packs: HashSet<String>,
    in_exp: bool,
    oret: String,
    extra_gen: Vec<String>,
    extra_import: Vec<String>,
    async_: bool,
    throws: bool,
    alias: String,
}

fn nominal(n: &Node, st: &State, mut ctx: Option<&mut Vec<usize>>) -> String {
    let parent = &n.c[0];
    let name = &n.c[1];
    if parent.k == "Module" && parent.text().starts_with("__C_") {
        notimpl("synthesized clang type");
    }
    let base: String = if parent.k == "Module" {
        if parent.text() == "__C" {
            String::new()
        } else {
            parent.text().to_string() + "."
        }
    } else if parent.k == "Extension" {
        let ext = &parent.c[1];
        let inner = if nominal_set().contains(ext.k.as_str()) {
            nominal(ext, st, ctx.as_deref_mut())
        } else {
            ty(ext, st, false)
        };
        inner + "."
    } else if nominal_set().contains(parent.k.as_str()) {
        nominal(parent, st, ctx.as_deref_mut()) + "."
    } else if bound_set().contains(parent.k.as_str()) {
        ty(parent, st, false) + "."
    } else {
        notimpl(format!("context {}", parent.k));
    };
    let own = if parent.k == "Module" && parent.text() == "__C" {
        st.ren.get(name.text()).cloned()
    } else {
        None
    };
    let mut text = own.unwrap_or_else(|| base + &ident(name));
    if let Some(r) = reexported(&text) {
        text = r.to_string();
    }
    let nargs = if ctx.is_some() {
        *st.ctx.get(name.text()).unwrap_or(&0)
    } else {
        0
    };
    if nargs != 0 && ctx.is_some() {
        let depth = ctx.as_ref().unwrap().len() - 1;
        let mut parts = Vec::new();
        for i in 0..nargs {
            let nm = format!("T{}_{}", depth, i);
            parts.push(
                (if st.packs.contains(&nm) {
                    "repeat each "
                } else {
                    ""
                })
                .to_string()
                    + &nm,
            );
        }
        text += &format!("<{}>", parts.join(", "));
        if let Some(c) = ctx.as_mut() {
            c.push(nargs as usize);
        }
    }
    text
}

fn bound(n: &Node, st: &State) -> String {
    let base = &n.c[0].c[0];
    let args = n.c[1]
        .c
        .iter()
        .map(|x| ty(x, st, false))
        .collect::<Vec<_>>()
        .join(", ");
    let parent = &base.c[0];
    if st.flat.contains(&base.c[1].text().to_string()) && nominal_set().contains(parent.k.as_str()) {
        return format!(
            "{}<{}>.{}",
            nominal(parent, st, None),
            args,
            ident(&base.c[1])
        );
    }
    format!("{}<{}>", nominal(base, st, None), args)
}

fn paren(s: &str) -> String {
    if (s.contains(' ') && !s.starts_with('[')) || s.contains("->") {
        format!("({})", s)
    } else {
        s.to_string()
    }
}

fn ty(n: &Node, st: &State, top: bool) -> String {
    let k = n.k.as_str();
    if k == "Owned" {
        let inner = ty(n.c.last().unwrap(), st, top);
        return if top {
            "consuming ".to_string() + &inner
        } else {
            inner
        };
    }
    if pass_set().contains(k) {
        return ty(n.c.last().unwrap(), st, top);
    }
    if nominal_set().contains(k) {
        return (if k == "Protocol" { "any " } else { "" }).to_string()
            + &nominal(n, st, None);
    }
    if bound_set().contains(k) {
        return bound(n, st);
    }
    if k == "DependentGenericParamType" {
        let p = format!(
            "T{}_{}",
            n.c[0].i.unwrap_or(0),
            n.c[1].i.unwrap_or(0)
        );
        if st.packs.contains(&p) {
            return if st.in_exp {
                format!("each {}", p)
            } else {
                format!("repeat each {}", p)
            };
        }
        return p;
    }
    if k == "DependentMemberType" {
        return format!("{}.{}", ty(&n.c[0], st, false), ident(&n.c[1].c[0]));
    }
    if k == "Tuple" {
        return format!(
            "({})",
            n.c.iter()
                .map(|e| tuple_elem(e, st))
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    if fntypes_set().contains(k) {
        return fn_type(n, st, top);
    }
    if k == "Metatype" {
        return format!("{}.Type", paren(&ty(n.c.last().unwrap(), st, false)));
    }
    if k == "ExistentialMetatype" {
        let inner = ty(n.c.last().unwrap(), st, false);
        let inner = inner.strip_prefix("any ").unwrap_or(&inner);
        return format!("any {}.Type", paren(inner));
    }
    if k == "ProtocolList" {
        return protos(n, st);
    }
    if k == "ProtocolListWithAnyObject" {
        let p = protos(&n.c[0], st);
        return if p == "Any" {
            "AnyObject".into()
        } else {
            p + " & AnyObject"
        };
    }
    if k == "ProtocolListWithClass" {
        let p = protos(&n.c[0], st);
        let c = ty(&n.c[1], st, false);
        let suffix = if p == "Any" {
            String::new()
        } else {
            " & ".to_string() + p.strip_prefix("any ").unwrap_or(&p)
        };
        return c + &suffix;
    }
    if k == "SugaredOptional" {
        return paren(&ty(&n.c[0], st, false)) + "?";
    }
    if k == "SugaredArray" {
        return format!("[{}]", ty(&n.c[0], st, false));
    }
    if k == "SugaredDictionary" {
        return format!(
            "[{}: {}]",
            ty(&n.c[0], st, false),
            ty(&n.c[1], st, false)
        );
    }
    if k == "SugaredParen" {
        return format!("({})", ty(&n.c[0], st, false));
    }
    if k == "DynamicSelf" {
        return "Self".into();
    }
    if k == "InOut" {
        return "inout ".to_string() + &ty(&n.c[0], st, false);
    }
    if k == "BuiltinTypeName" {
        return n.text().to_string();
    }
    if k == "Pack" {
        return ty(n.c.last().unwrap(), st, false);
    }
    if k == "PackExpansion" {
        let mut st2 = st.clone();
        st2.in_exp = true;
        return "repeat ".to_string() + &ty(&n.c[0], &st2, false);
    }
    if k == "ConstrainedExistential" {
        let nodes = walk_vec(n);
        let pl = nodes.iter().find(|x| x.k == "ProtocolList").unwrap();
        let base = protos(pl, st);
        let rl = kid(n, "ConstrainedExistentialRequirementList");
        let mut args = Vec::new();
        if let Some(rl) = rl {
            for r in &rl.c {
                if r.k != "DependentGenericSameTypeRequirement" {
                    notimpl(format!("constrained existential requirement {}", r.k));
                }
                args.push(ty(&r.c[1], st, false));
            }
        }
        let suffix = if args.is_empty() {
            String::new()
        } else {
            format!("<{}>", args.join(", "))
        };
        return base + &suffix;
    }
    notimpl(format!("type {}", k))
}

fn protos(n: &Node, st: &State) -> String {
    let names: Vec<String> = if !n.c.is_empty() {
        n.c[0]
            .c
            .iter()
            .map(|t| nominal(&t.c[0], st, None))
            .collect()
    } else {
        Vec::new()
    };
    if names.is_empty() {
        "Any".into()
    } else {
        "any ".to_string() + &names.join(" & ")
    }
}

fn tuple_elem(e: &Node, st: &State) -> String {
    let lbl = kid(e, "TupleElementName");
    let mut s = if let Some(lbl) = lbl {
        lbl.text().to_string() + ": "
    } else {
        String::new()
    };
    s += &ty(e.c.last().unwrap(), st, false);
    if kid(e, "VariadicMarker").is_some() {
        s += "...";
    }
    s
}

#[derive(Clone, Debug)]
enum Throws {
    No,
    Untyped,
    Typed(Node),
}

fn fn_parts(n: &Node) -> (Vec<Node>, Option<Node>, Throws, bool) {
    let ta = kid(n, "TypedThrowsAnnotation");
    let throws = if let Some(ta) = ta {
        if !ta.c.is_empty() {
            Throws::Typed(ta.c.last().unwrap().clone())
        } else {
            Throws::Untyped
        }
    } else if kid(n, "ThrowsAnnotation").is_some() {
        Throws::Untyped
    } else {
        Throws::No
    };
    let at_node = kid(n, "ArgumentTuple").expect("ArgumentTuple");
    let at = &at_node.c[0].c[0]; // Type child, then Tuple or single type
    let args: Vec<Node> = if at.k == "Tuple" {
        at.c.clone()
    } else {
        vec![Node {
            k: "TupleElement".into(),
            t: None,
            i: None,
            c: vec![at.clone()],
        }]
    };
    (
        args,
        kid(n, "ReturnType").cloned(),
        throws,
        kid(n, "AsyncAnnotation").is_some(),
    )
}

fn throws_text(throws: &Throws, st: &State) -> String {
    match throws {
        Throws::No => String::new(),
        Throws::Untyped => " throws".into(),
        Throws::Typed(n) => format!(" throws({})", ty(n, st, false)),
    }
}

fn fn_type(n: &Node, st: &State, top: bool) -> String {
    let (args, ret, throws, is_async) = fn_parts(n);
    let mut pre: String = match n.k.as_str() {
        "ObjCBlock" => "@convention(block) ",
        "EscapingObjCBlock" => "@convention(block) ",
        "CFunctionPointer" => "@convention(c) ",
        "ThinFunctionType" => "@convention(thin) ",
        _ => "",
    }
    .to_string();
    if top {
        let p2 = match n.k.as_str() {
            "FunctionType" => "@escaping ",
            "AutoClosureType" => "@autoclosure ",
            "EscapingAutoClosureType" => "@autoclosure @escaping ",
            "EscapingObjCBlock" => "@escaping ",
            _ => "",
        };
        pre = format!("{}{}", p2, pre);
    } else if autoclsure_set().contains(n.k.as_str()) {
        notimpl("autoclosure inside a type");
    }
    let ret = ret.expect("return type");
    format!(
        "{}({}){}{} -> {}",
        pre,
        args.iter()
            .map(|a| ty(a.c.last().unwrap(), st, false))
            .collect::<Vec<_>>()
            .join(", "),
        if is_async { " async" } else { "" },
        throws_text(&throws, st),
        ty(&ret, st, false)
    )
}

fn unwrap(g: &Node) -> (Node, bool) {
    let mut e = g.c[0].clone();
    let mut static_ = false;
    while e.k == "DispatchThunk" || e.k == "Static" {
        static_ = static_ || e.k == "Static";
        e = e.c[0].clone();
    }
    if g.c.len() > 1 {
        notimpl(format!("suffix {}", g.c[1].k));
    }
    (e, static_)
}

fn ctx_info(c: &Node) -> (Option<Node>, Option<Node>, Vec<Node>) {
    let mut sigs = Vec::new();
    let mut c = c.clone();
    if c.k == "Extension" {
        sigs = c.c[2..]
            .iter()
            .filter(|x| x.k == "DependentGenericSignature")
            .cloned()
            .collect();
        c = c.c[1].clone();
    }
    if c.k == "Module" {
        return (None, None, sigs);
    }
    if !nominal_set().contains(c.k.as_str()) {
        notimpl(format!("context {}", c.k));
    }
    let proto = if c.k == "Protocol" {
        Some(c.clone())
    } else {
        None
    };
    (Some(c), proto, sigs)
}

fn requirement(r: &Node, st: &State) -> String {
    let k = r.k.as_str();
    if k == "DependentGenericConformanceRequirement" {
        let rhs = &r.c[1].c[0];
        return format!(
            "{}: {}",
            ty(&r.c[0], st, false),
            if rhs.k == "Protocol" {
                nominal(rhs, st, None)
            } else {
                ty(&r.c[1], st, false)
            }
        );
    }
    if k == "DependentGenericSameTypeRequirement" {
        return format!(
            "{} == {}",
            ty(&r.c[0], st, false),
            ty(&r.c[1], st, false)
        );
    }
    if k == "DependentGenericLayoutRequirement"
        && r.c.len() > 1
        && matches!(r.c[1].text(), "C" | "R" | "N" | "D")
    {
        return format!("{}: AnyObject", ty(&r.c[0], st, false));
    }
    if k == "DependentGenericInverseConformanceRequirement" {
        let kind = if r.c.len() > 1 { r.c[1].i } else { None };
        let name = if kind.is_none() || kind == Some(0) {
            "Copyable"
        } else if kind == Some(1) {
            "Escapable"
        } else {
            "Copyable"
        };
        return format!("{}: ~{}", ty(&r.c[0], st, false), name);
    }
    notimpl(format!("requirement {}", k))
}

fn generic_params(tree: &Node, ctxcounts: &[usize]) -> Vec<String> {
    let mut count: BTreeMap<i64, i64> = BTreeMap::new();
    for (d, c) in ctxcounts.iter().enumerate() {
        count.insert(d as i64, *c as i64);
    }
    for n in walk_vec(tree) {
        if n.k == "DependentGenericParamType" {
            let d = n.c[0].i.unwrap_or(0);
            let i = n.c[1].i.unwrap_or(0);
            let e = count.entry(d).or_insert(0);
            if i + 1 > *e {
                *e = i + 1;
            }
        }
        if n.k == "DependentGenericSignature" {
            let pc: Vec<i64> = n
                .c
                .iter()
                .filter(|x| x.k == "DependentGenericParamCount")
                .map(|x| x.i.unwrap_or(0))
                .collect();
            let base: i64 = if pc.is_empty() {
                0
            } else {
                let maxc = count.keys().copied().max().unwrap_or(-1) + 1;
                std::cmp::max(maxc - pc.len() as i64, 0)
            };
            for (j, c) in pc.iter().enumerate() {
                let e = count.entry(base + j as i64).or_insert(0);
                if *c > *e {
                    *e = *c;
                }
            }
        }
    }
    let mut out = Vec::new();
    for (d, cnt) in count {
        for i in 0..cnt {
            out.push(format!("T{}_{}", d, i));
        }
    }
    out
}

fn labels(e: &Node, n: usize, args: &[Node]) -> Vec<Option<String>> {
    let ll = kid(e, "LabelList");
    if let Some(ll) = ll {
        if !ll.c.is_empty() {
            return ll
                .c
                .iter()
                .map(|x| {
                    if x.k == "FirstElementMarker" {
                        None
                    } else {
                        Some(x.text().to_string())
                    }
                })
                .collect();
        }
    }
    if args.is_empty() {
        return Vec::new();
    }
    args.iter()
        .take(n)
        .map(|a| kid(a, "TupleElementName").map(|l| l.text().to_string()))
        .collect()
}

fn arg_kind(a: &Node) -> String {
    let mut t = a.c.last().unwrap();
    while pass_set().contains(t.k.as_str()) && !t.c.is_empty() {
        t = t.c.last().unwrap();
    }
    t.k.clone()
}

fn fn_node(a: &Node) -> Option<&Node> {
    let mut t = a.c.last()?;
    loop {
        if t.c.is_empty() {
            break;
        }
        let is_pass = pass_set().contains(t.k.as_str());
        let is_opt = t.k == "SugaredOptional" || t.k == "TypeList";
        let is_bound_opt = t.k == "BoundGenericEnum"
            && kid(&t.c[0].c[0], "Identifier").map(|x| x.text() == "Optional").unwrap_or(false);
        if is_pass || is_opt || is_bound_opt {
            t = t.c.last().unwrap();
        } else {
            break;
        }
    }
    if matches!(
        t.k.as_str(),
        "FunctionType" | "NoEscapeFunctionType" | "CFunctionPointer"
    ) {
        Some(t)
    } else {
        None
    }
}

fn cfn_params(g: &Node) -> usize {
    let (mut e, _static) = unwrap(g);
    let setter = accessors_map().get(e.k.as_str()).copied() == Some("set");
    if accessors_map().contains_key(e.k.as_str()) {
        e = e.c[0].clone();
    }
    let t = if matches!(e.k.as_str(), "Function" | "Allocator" | "Variable" | "Subscript") {
        kid(&e, "Type")
    } else {
        None
    };
    let t = match t {
        Some(t) => t,
        None => return 0,
    };
    let mut f = t.c[0].clone();
    if f.k == "DependentGenericType" {
        f = f.c[1].c[0].clone();
    }
    let (args, ret) = if e.k == "Variable" {
        (Vec::new(), Some(f.clone()))
    } else {
        let (a, r, _, _) = fn_parts(&f);
        (a, r)
    };
    let mut vals: Vec<Node> = args;
    if setter && ret.is_some() {
        vals.push(Node {
            k: "".into(),
            t: None,
            i: None,
            c: vec![ret.unwrap()],
        });
    }
    vals.iter()
        .filter(|a| fn_node(a).map(|f| f.k == "CFunctionPointer").unwrap_or(false))
        .count()
}

type DeriveRes = (Option<FuncSig>, String, BTreeMap<String, FuncSig>);

fn callbacks_ok(sig: DeriveRes, tree: &Node) -> DeriveRes {
    if sig.0.is_some() {
        let c_count = sig.2.values().filter(|s| s.cc == "c").count();
        if c_count < cfn_params(tree) {
            return (
                None,
                "a C function pointer parameter without a derived callback signature (stays loud)".into(),
                BTreeMap::new(),
            );
        }
    }
    sig
}

fn closure_literal(t: &Node, st: &State) -> String {
    let (args, ret, throws, is_async) = fn_parts(t);
    let ps = args
        .iter()
        .enumerate()
        .map(|(i, a)| format!("c{}: {}", i, ty(a.c.last().unwrap(), st, true)))
        .collect::<Vec<_>>()
        .join(", ");
    let ret = ret.expect("ret");
    let pre = match t.k.as_str() {
        "ObjCBlock" | "EscapingObjCBlock" => "@convention(block) ",
        "CFunctionPointer" => "@convention(c) ",
        "ThinFunctionType" => "@convention(thin) ",
        _ => "",
    };
    let async_kw = if is_async { " async" } else { "" };
    let thr = throws_text(&throws, st);
    let ft = format!(
        "{}({}){}{} -> {}",
        pre,
        args.iter()
            .map(|a| ty(a.c.last().unwrap(), st, false))
            .collect::<Vec<_>>()
            .join(", "),
        async_kw,
        thr,
        ty(&ret, st, false)
    );
    format!(
        "({{ ({}){}{} -> {} in fatalError() }} as {})",
        ps,
        async_kw,
        thr,
        ty(&ret, st, false),
        ft
    )
}

fn call_args(names: &[String], lbls: &[Option<String>], args: &[Node], st: &State) -> String {
    let mut out = Vec::new();
    for (i, nm) in names.iter().enumerate() {
        let lb = lbls.get(i).cloned().flatten();
        let a = &args[i];
        let k = arg_kind(a);
        let f = fn_node(a);
        let mut val = if let Some(f) = f {
            closure_literal(f, st)
        } else {
            let pre = if k == "PackExpansion" {
                "repeat each "
            } else if k == "InOut" {
                "&"
            } else {
                ""
            };
            pre.to_string()
                + nm
                + if autoclsure_set().contains(k.as_str()) {
                    "()"
                } else {
                    ""
                }
        };
        if let Some(lb) = lb {
            val = format!("{}: {}", lb, val);
        }
        out.push(val);
    }
    out.join(", ")
}

fn modules(g: &Node) -> Vec<String> {
    let mut mods: HashSet<String> = HashSet::new();
    for n in walk_vec(g) {
        if n.k == "Module" && !no_import().contains(n.text()) && !n.text().starts_with("__C") {
            mods.insert(n.text().to_string());
        }
    }
    for n in walk_vec(g) {
        if n.k == "Class"
            && n.c.len() > 1
            && n.c[0].k == "Module"
            && n.c[0].text() == "__C"
        {
            if let Some(m) = objc_modules(n.c[1].text()) {
                mods.insert(m.to_string());
            }
        }
    }
    if mods.contains("SwiftUI") {
        mods.insert("Combine".into());
    }
    let mut v: Vec<String> = mods.into_iter().collect();
    v.sort();
    v
}

fn c_return_clash(g: &Node, t: &Node) -> bool {
    let mut clang: HashSet<String> = HashSet::new();
    let mut swift: HashSet<String> = HashSet::new();
    for n in walk_vec(g) {
        if nominal_set().contains(n.k.as_str()) && n.c.len() > 1 && n.c[0].k == "Module" {
            let name = n.c[1].text().to_string();
            if !name.is_empty() {
                if n.c[0].text() == "__C" {
                    clang.insert(name);
                } else {
                    swift.insert(name);
                }
            }
        }
    }
    let clash: HashSet<String> = clang.intersection(&swift).cloned().collect();
    if clash.is_empty() {
        return false;
    }
    walk_vec(t).iter().any(|n| {
        nominal_set().contains(n.k.as_str())
            && n.c.len() > 1
            && n.c[0].k == "Module"
            && n.c[0].text() == "__C"
            && clash.contains(n.c[1].text())
    })
}

fn has_other_generic(s: &str) -> bool {
    let re = Regex::new(r"\bT\d+_\d+\b").unwrap();
    let found = re.find_iter(s).any(|m| m.as_str() != "T0_0");
    found
}
fn replace_t00(s: &str, target: &str) -> String {
    let mut out = String::new();
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < s.len() {
        if s[i..].starts_with("T0_0") {
            let prev_ok = if i == 0 {
                true
            } else {
                let p = bytes[i - 1] as char;
                !(p.is_alphanumeric() || p == '_' || p == '.')
            };
            let after = i + 4;
            let next_ok = after >= s.len() || {
                let c = bytes[after] as char;
                !(c.is_alphanumeric() || c == '_')
            };
            if prev_ok && next_ok {
                out.push_str(target);
                i += 4;
                continue;
            }
        }
        let ch = s[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}
fn bind_self_where(where_: &[String], target: &str) -> Vec<String> {
    let re_start = Regex::new(r"^T0_0\s*[=:]").unwrap();
    let mut out = Vec::new();
    for r in where_ {
        if !r.contains("T0_0") {
            out.push(r.clone());
            continue;
        }
        if re_start.is_match(r) {
            continue;
        }
        if !has_other_generic(r) {
            continue;
        }
        out.push(replace_t00(r, target));
    }
    out
}

fn self_alias(tree: &Node, st: &State) -> Option<String> {
    let (mut e, _) = unwrap(tree);
    if accessors_map().contains_key(e.k.as_str()) {
        e = e.c[0].clone();
    }
    let (tnode, proto, esigs) = match ctx_info(&e.c[0]) {
        (a, b, c) => (a, b, c),
    };
    let _ = tnode;
    let proto = proto?;
    for sig in esigs {
        for r in &sig.c {
            if r.k != "DependentGenericSameTypeRequirement" {
                continue;
            }
            for (lhs, rhs) in [(&r.c[0], &r.c[1]), (&r.c[1], &r.c[0])] {
                let mut x = lhs;
                while x.k == "Type" && !x.c.is_empty() {
                    x = &x.c[0];
                }
                if x.k == "DependentGenericParamType"
                    && x.c[0].i == Some(0)
                    && x.c[1].i == Some(0)
                {
                    return Some(ty(rhs, st, false));
                }
            }
        }
    }
    let _ = proto;
    None
}

fn entity_identifier(tree: &Node) -> String {
    let (mut e, _) = unwrap(tree);
    if accessors_map().contains_key(e.k.as_str()) {
        e = e.c[0].clone();
    }
    if e.c.len() > 1 && e.c[1].k == "Identifier" {
        return e.c[1].text().to_string();
    }
    String::new()
}

fn same_type_sibling(ir: &HashMap<String, FuncSig>, target: &str, tree: &Node) -> Option<String> {
    let marker = "RszrlE";
    let name = entity_identifier(tree);
    let token = if !name.is_empty() {
        format!("{}{}", name.chars().count(), name)
    } else {
        String::new()
    };
    if token.is_empty() || !target.contains(marker) {
        return None;
    }
    let cands: Vec<&String> = ir
        .keys()
        .filter(|sym| {
            sym.as_str() != target
                && sym.starts_with("_$s")
                && sym.contains(marker)
                && sym
                    .rsplit_once(marker)
                    .map(|(_, r)| r.starts_with(&token))
                    .unwrap_or(false)
        })
        .collect();
    if cands.len() == 1 {
        Some(cands[0].clone())
    } else {
        None
    }
}

// ---------- symbol graph fallback ----------

fn unbacktick(s: &str) -> String {
    let ch: Vec<char> = s.chars().collect();
    if ch.len() >= 2 && ch[0] == '`' && ch[ch.len() - 1] == '`' {
        ch[1..ch.len() - 1].iter().collect()
    } else {
        s.to_string()
    }
}
fn precise_identifier(name: &str) -> String {
    if let Some(r) = name.strip_prefix("_$s") {
        "s:".to_string() + r
    } else {
        name.to_string()
    }
}
fn mangled_module(pid: &str) -> String {
    if !pid.starts_with("s:") {
        return String::new();
    }
    let rest = &pid[2..];
    let m = Regex::new(r"^(\d+)").unwrap().captures(rest);
    let m = match m {
        Some(m) => m,
        None => return String::new(),
    };
    let n: usize = m[1].parse().unwrap();
    let start = m.get(0).unwrap().end();
    let chars: Vec<char> = rest.chars().collect();
    let mods: String = chars[start..std::cmp::min(start + n, chars.len())].iter().collect();
    if mods.chars().count() != n || mods.is_empty() || mods.starts_with("__C") {
        return String::new();
    }
    mods
}
fn qualify_type_identifier(spelling: &str, pid: &str) -> String {
    let m = mangled_module(pid);
    if m.is_empty()
        || no_import().contains(m.as_str())
        || !Regex::new(r"^[A-Za-z_][A-Za-z0-9_]*$").unwrap().is_match(&m)
    {
        return spelling.to_string();
    }
    if spelling.is_empty() || spelling.starts_with(&(m.clone() + ".")) {
        return spelling.to_string();
    }
    m + "." + spelling
}
fn skip_quoted(text: &[char], i: usize) -> usize {
    let n = text.len();
    if text[i] == '`' {
        return match text[i + 1..].iter().position(|&c| c == '`') {
            Some(p) => i + 1 + p + 1,
            None => n,
        };
    }
    if text[i] == '"' {
        let mut j = i + 1;
        while j < n {
            if text[j] == '\\' {
                j += 2;
                continue;
            }
            if text[j] == '"' {
                return j + 1;
            }
            j += 1;
        }
        return n;
    }
    i + 1
}
fn ident_at(text: &[char], i: usize, word: &str) -> bool {
    let n = text.len();
    let w: Vec<char> = word.chars().collect();
    if i + w.len() > n || text[i..i + w.len()] != w[..] {
        return false;
    }
    if i > 0
        && (text[i - 1].is_alphanumeric() || text[i - 1] == '_' || text[i - 1] == '`')
    {
        return false;
    }
    let e = i + w.len();
    !(e < n && (text[e].is_alphanumeric() || text[e] == '_' || text[e] == '`'))
}

fn return_region(text: &str) -> Option<(usize, usize)> {
    let chars: Vec<char> = text.chars().collect();
    let n = chars.len();
    let mut stack: Vec<char> = Vec::new();
    let mut i = 0usize;
    let mut start: Option<usize> = None;
    while i < n {
        let c = chars[i];
        if c == '`' || c == '"' {
            i = skip_quoted(&chars, i);
            continue;
        }
        if c == '/' && i + 1 < n && chars[i + 1] == '/' {
            let mut j = i;
            while j < n && chars[j] != '\n' {
                j += 1;
            }
            i = j;
            continue;
        }
        if stack.is_empty() && c == '-' && i + 1 < n && chars[i + 1] == '>' {
            start = Some(i + 2);
            break;
        }
        if c == '(' || c == '[' || c == '{' {
            stack.push(c);
        } else if c == ')' || c == ']' || c == '}' {
            stack.pop();
        } else if c == '<' {
            stack.push('<');
        } else if c == '>' && !(i > 0 && chars[i - 1] == '-') {
            if stack.last() == Some(&'<') {
                stack.pop();
            }
        }
        i += 1;
    }
    let mut start = start?;
    i = start;
    stack.clear();
    while i < n {
        let c = chars[i];
        if c == '`' || c == '"' {
            i = skip_quoted(&chars, i);
            continue;
        }
        if stack.is_empty() {
            if c == '{' || c == ';' || c == '\n' || c == '\r' || c == '=' {
                break;
            }
            if c == 'w' && ident_at(&chars, i, "where") {
                break;
            }
        }
        if c == '(' || c == '[' || c == '{' {
            stack.push(c);
        } else if c == ')' || c == ']' || c == '}' {
            stack.pop();
        } else if c == '<' {
            stack.push('<');
        } else if c == '>' && !(i > 0 && chars[i - 1] == '-') {
            if stack.last() == Some(&'<') {
                stack.pop();
            }
        }
        i += 1;
    }
    let mut end = i;
    while start < end && chars[start].is_whitespace() {
        start += 1;
    }
    while end > start && chars[end - 1].is_whitespace() {
        end -= 1;
    }
    Some((start, end))
}

fn fragment_type_text(
    frags: &[Value],
    lo: Option<usize>,
    hi: Option<usize>,
) -> (String, HashSet<String>) {
    let mut pos = 0usize;
    let mut out = String::new();
    let mut mods: HashSet<String> = HashSet::new();
    for f in frags {
        let sp = f.get("spelling").and_then(|x| x.as_str()).unwrap_or("");
        let spc: Vec<char> = sp.chars().collect();
        let a = pos;
        let b = pos + spc.len();
        pos = b;
        if let Some(lo) = lo {
            if b <= lo {
                continue;
            }
        }
        if let Some(hi) = hi {
            if a >= hi {
                break;
            }
        }
        let l = std::cmp::max(lo.unwrap_or(a), a) - a;
        let r = std::cmp::min(hi.unwrap_or(b), b) - a;
        let mut part: String = spc[l..r].iter().collect();
        let whole =
            lo.map(|lo| a >= lo).unwrap_or(true) && hi.map(|hi| b <= hi).unwrap_or(true);
        if whole && f.get("kind").and_then(|x| x.as_str()) == Some("typeIdentifier") {
            if let Some(pid) = f.get("preciseIdentifier").and_then(|x| x.as_str()) {
                let m = mangled_module(pid);
                if !m.is_empty() {
                    mods.insert(m);
                }
                if !out.trim_end().ends_with('.') {
                    part = qualify_type_identifier(&part, pid);
                }
            }
        }
        out += &part;
    }
    (out.trim().to_string(), mods)
}

fn interface_return(sym: &Value) -> Option<(String, Vec<String>)> {
    let frags = sym
        .get("declarationFragments")
        .and_then(|x| x.as_array())
        .cloned()
        .unwrap_or_default();
    if !frags.is_empty() {
        let text: String = frags
            .iter()
            .map(|f| f.get("spelling").and_then(|x| x.as_str()).unwrap_or(""))
            .collect();
        if let Some((lo, hi)) = return_region(&text) {
            let (ret, mods) = fragment_type_text(&frags, Some(lo), Some(hi));
            if !ret.is_empty() {
                let mut ms: Vec<String> = mods
                    .into_iter()
                    .filter(|m| !no_import().contains(m.as_str()) && !m.starts_with("__C"))
                    .collect();
                ms.sort();
                return Some((ret, ms));
            }
        }
    }
    let rf = sym
        .get("functionSignature")
        .and_then(|x| x.get("returns"))
        .and_then(|x| x.as_array())
        .cloned()
        .unwrap_or_default();
    if !rf.is_empty() {
        let (ret, mods) = fragment_type_text(&rf, None, None);
        if !ret.is_empty() {
            let mut ms: Vec<String> = mods
                .into_iter()
                .filter(|m| !no_import().contains(m.as_str()) && !m.starts_with("__C"))
                .collect();
            ms.sort();
            return Some((ret, ms));
        }
    }
    None
}

#[derive(Clone, Debug)]
struct SgRec {
    ret: String,
    params: Vec<(String, Option<i64>, Option<i64>)>,
    imports: Vec<String>,
}
impl SgRec {
    fn to_value(&self) -> Value {
        let params: Vec<Value> = self
            .params
            .iter()
            .map(|(n, d, i)| {
                serde_json::json!([
                    n,
                    d.map(Value::from).unwrap_or(Value::Null),
                    i.map(Value::from).unwrap_or(Value::Null)
                ])
            })
            .collect();
        serde_json::json!({"ret": self.ret, "params": params, "imports": self.imports})
    }
    fn from_value(v: &Value) -> Option<SgRec> {
        let ret = v.get("ret")?.as_str()?.to_string();
        let mut params = Vec::new();
        if let Some(arr) = v.get("params").and_then(|x| x.as_array()) {
            for p in arr {
                let a = p.as_array()?;
                let n = a.get(0)?.as_str()?.to_string();
                let d = a.get(1).and_then(|x| x.as_i64());
                let i = a.get(2).and_then(|x| x.as_i64());
                params.push((n, d, i));
            }
        }
        let imports = v
            .get("imports")
            .and_then(|x| x.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();
        Some(SgRec {
            ret,
            params,
            imports,
        })
    }
}
type SgData = HashMap<String, SgRec>;

fn extract_symbol_graph(module: &str, sdk: &str, target: &str, tag: &str) -> SgData {
    let outdir = std::path::Path::new(&sg_dir()).join(format!("out-{}", tag));
    let _ = std::fs::remove_dir_all(&outdir);
    std::fs::create_dir_all(&outdir).ok();
    let r = proc::run(
        &[
            "xcrun".into(),
            "swift-symbolgraph-extract".into(),
            "-module-name".into(),
            module.into(),
            "-target".into(),
            target.into(),
            "-sdk".into(),
            sdk.into(),
            "-output-dir".into(),
            outdir.to_string_lossy().into_owned(),
            "-minimum-access-level".into(),
            "public".into(),
        ],
        None,
        Some(Duration::from_secs(600)),
        None,
    );
    let _ = r.code;
    let mut data: SgData = HashMap::new();
    let mut files: Vec<String> = std::fs::read_dir(&outdir)
        .map(|rd| {
            rd.flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    files.sort();
    for fnm in files {
        if !fnm.ends_with(".json") {
            continue;
        }
        let doc: Value = match std::fs::read_to_string(outdir.join(&fnm))
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
        {
            Some(v) => v,
            None => continue,
        };
        let syms = match doc.get("symbols").and_then(|x| x.as_array()) {
            Some(s) => s,
            None => continue,
        };
        for sym in syms {
            let pid = match sym
                .get("identifier")
                .and_then(|x| x.get("precise"))
                .and_then(|x| x.as_str())
            {
                Some(p) => p.to_string(),
                None => continue,
            };
            if data.contains_key(&pid) {
                continue;
            }
            let got = match interface_return(sym) {
                Some(g) => g,
                None => continue,
            };
            if !Regex::new(r"\bsome\b").unwrap().is_match(&got.0) {
                continue;
            }
            let (ret, mods) = got;
            let mut params: Vec<(String, Option<i64>, Option<i64>)> = Vec::new();
            if let Some(ps) = sym
                .get("swiftGenerics")
                .and_then(|x| x.get("parameters"))
                .and_then(|x| x.as_array())
            {
                for p in ps {
                    if let Some(name) = p.get("name").and_then(|x| x.as_str()) {
                        params.push((
                            name.to_string(),
                            p.get("depth").and_then(|x| x.as_i64()),
                            p.get("index").and_then(|x| x.as_i64()),
                        ));
                    }
                }
            }
            if params.is_empty() {
                let mut names: Vec<String> = Vec::new();
                if let Some(ds) = sym.get("declarationFragments").and_then(|x| x.as_array()) {
                    for f in ds {
                        if f.get("kind").and_then(|x| x.as_str()) == Some("genericParameter") {
                            if let Some(s) = f.get("spelling").and_then(|x| x.as_str()) {
                                if !s.is_empty() {
                                    names.push(s.to_string());
                                }
                            }
                        }
                    }
                }
                for nm in names {
                    params.push((nm, None, None));
                }
            }
            data.insert(
                pid,
                SgRec {
                    ret,
                    params,
                    imports: mods,
                },
            );
        }
    }
    let _ = std::fs::remove_dir_all(&outdir);
    data
}

static SG_CACHE: OnceLock<Mutex<HashMap<(String, String, String), SgData>>> = OnceLock::new();
static SG_LOCKS: OnceLock<Mutex<HashMap<(String, String, String), std::sync::Arc<Mutex<()>>>>> =
    OnceLock::new();

fn symbol_graph(module: &str, sdk: &str) -> SgData {
    let target = probe_target("arm64", sdk);
    let key = (module.to_string(), sdk.to_string(), target.clone());
    let cache = SG_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    {
        let c = cache.lock().unwrap();
        if let Some(d) = c.get(&key) {
            return d.clone();
        }
    }
    let locks = SG_LOCKS.get_or_init(|| Mutex::new(HashMap::new()));
    let lock = {
        let mut lm = locks.lock().unwrap();
        lm.entry(key.clone())
            .or_insert_with(|| std::sync::Arc::new(Mutex::new(())))
            .clone()
    };
    let _guard = lock.lock().unwrap();
    {
        let c = cache.lock().unwrap();
        if let Some(d) = c.get(&key) {
            return d.clone();
        }
    }
    let sgd = sg_dir();
    std::fs::create_dir_all(&sgd).ok();
    let mut h = Sha256::new();
    h.update(format!("{}\0{}\0{}\0{}", module, target, sdk, toolchain_id(sdk)).as_bytes());
    let tag = hex::encode(h.finalize())[..24].to_string();
    let path = std::path::Path::new(&sgd).join(format!("{}.json", tag));
    let lockpath = format!("{}.lock", path.to_string_lossy());
    let lockfile = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&lockpath)
        .ok();
    if let Some(f) = &lockfile {
        use std::os::unix::io::AsRawFd;
        unsafe {
            libc::flock(f.as_raw_fd(), libc::LOCK_EX);
        }
    }
    let data: SgData = {
        if path.is_file() {
            if let Some(d) = std::fs::read_to_string(&path)
                .ok()
                .and_then(|s| serde_json::from_str::<Value>(&s).ok())
                .and_then(|v| v.as_object().map(|o| {
                    o.iter()
                        .filter_map(|(k, v)| SgRec::from_value(v).map(|r| (k.clone(), r)))
                        .collect()
                }))
            {
                d
            } else {
                extract_symbol_graph(module, sdk, &target, &tag)
            }
        } else {
            extract_symbol_graph(module, sdk, &target, &tag)
        }
    };
    if !path.is_file() {
        let mut obj = serde_json::Map::new();
        for (k, v) in &data {
            obj.insert(k.clone(), v.to_value());
        }
        let text = serde_json::to_string(&Value::Object(obj)).unwrap();
        let tmp = format!("{}.tmp{}", path.to_string_lossy(), std::process::id());
        if std::fs::write(&tmp, text).is_ok() {
            let _ = std::fs::rename(&tmp, &path);
        }
    }
    drop(lockfile);
    cache.lock().unwrap().insert(key, data.clone());
    data
}

fn interface_decl(name: &str, tree: &Node, sdk: &str) -> Option<SgRec> {
    let pid = precise_identifier(name);
    let (mut e, _) = unwrap(tree);
    if accessors_map().contains_key(e.k.as_str()) {
        e = e.c[0].clone();
    }
    let mut mods: Vec<String> = Vec::new();
    if let Some(c) = e.c.get(0) {
        if let Some(m) = walk_vec(c).into_iter().find(|n| n.k == "Module") {
            if !m.text().starts_with("__C") {
                mods.push(m.text().to_string());
            }
        }
    }
    let mut allmods: Vec<String> = walk_vec(tree)
        .into_iter()
        .filter(|n| n.k == "Module")
        .map(|n| n.text().to_string())
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    allmods.sort();
    for m in allmods {
        if !mods.contains(&m) && !m.starts_with("__C") {
            mods.push(m);
        }
    }
    for m in mods {
        if let Some(rec) = symbol_graph(&m, sdk).get(&pid) {
            return Some(rec.clone());
        }
    }
    None
}

fn function_own_generic_count(tree: &Node) -> i64 {
    let (mut e, _) = unwrap(tree);
    if accessors_map().contains_key(e.k.as_str()) {
        e = e.c[0].clone();
    }
    let tn = match kid(&e, "Type") {
        Some(t) => t,
        None => return 0,
    };
    if tn.c.is_empty() || e.k == "Variable" {
        return 0;
    }
    let f = &tn.c[0];
    if f.k != "DependentGenericType" {
        return 0;
    }
    f.c[0]
        .c
        .iter()
        .filter(|x| x.k == "DependentGenericParamCount")
        .map(|x| x.i.unwrap_or(0))
        .sum()
}

fn opaque_generic(tree: &Node) -> bool {
    let (mut e, _) = unwrap(tree);
    if accessors_map().contains_key(e.k.as_str()) {
        e = e.c[0].clone();
    }
    if !matches!(e.k.as_str(), "Function" | "Allocator" | "Variable" | "Subscript") {
        return false;
    }
    let tn = match kid(&e, "Type") {
        Some(t) => t,
        None => return false,
    };
    if tn.c.is_empty() {
        return false;
    }
    let mut f = tn.c[0].clone();
    let ret: Option<Node> = if e.k == "Variable" {
        Some(f)
    } else {
        if f.k == "DependentGenericType" {
            f = f.c[1].c[0].clone();
        }
        let (_, r, _, _) = fn_parts(&f);
        r
    };
    let ret = match ret {
        Some(r) => r,
        None => return false,
    };
    if !walk_vec(&ret).iter().any(|n| n.k == "OpaqueReturnType") {
        return false;
    }
    function_own_generic_count(tree) > 0
}

fn opaque_to_any(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let n = chars.len();
    let mut out = String::new();
    let mut i = 0usize;
    while i < n {
        let c = chars[i];
        if c == '`' {
            let j = match chars[i + 1..].iter().position(|&x| x == '`') {
                Some(p) => i + 1 + p,
                None => n - 1,
            };
            out.extend(&chars[i..=j]);
            i = j + 1;
            continue;
        }
        if c.is_alphabetic() || c == '_' {
            let mut j = i + 1;
            while j < n && (chars[j].is_alphanumeric() || chars[j] == '_') {
                j += 1;
            }
            let tok: String = chars[i..j].iter().collect();
            if tok == "some" && !(i > 0 && chars[i - 1] == '.') {
                out.push_str("any");
            } else {
                out.push_str(&tok);
            }
            i = j;
            continue;
        }
        out.push(c);
        i += 1;
    }
    out
}

fn map_generic_names(text: &str, mapping: &HashMap<String, String>) -> String {
    let chars: Vec<char> = text.chars().collect();
    let n = chars.len();
    let mut out = String::new();
    let mut i = 0usize;
    while i < n {
        let c = chars[i];
        if c == '`' {
            let j = chars[i + 1..].iter().position(|&x| x == '`');
            if j.is_none() {
                out.extend(&chars[i..]);
                break;
            }
            let j = i + 1 + j.unwrap();
            let name: String = chars[i + 1..j].iter().collect();
            if let Some(rep) = mapping.get(&name) {
                if !(i > 0 && chars[i - 1] == '.') {
                    out.push_str(rep);
                } else {
                    out.extend(&chars[i..=j]);
                }
            } else {
                out.extend(&chars[i..=j]);
            }
            i = j + 1;
            continue;
        }
        if c.is_alphabetic() || c == '_' {
            let mut j = i + 1;
            while j < n && (chars[j].is_alphanumeric() || chars[j] == '_') {
                j += 1;
            }
            let tok: String = chars[i..j].iter().collect();
            if let Some(rep) = mapping.get(&tok) {
                if !(i > 0 && chars[i - 1] == '.') {
                    out.push_str(rep);
                } else {
                    out.push_str(&tok);
                }
            } else {
                out.push_str(&tok);
            }
            i = j;
            continue;
        }
        out.push(c);
        i += 1;
    }
    out
}

fn closures_to_map(c: &BTreeMap<String, BTreeMap<usize, FuncSig>>, key: &str) -> BTreeMap<String, FuncSig> {
    let mut out = BTreeMap::new();
    if let Some(m) = c.get(key) {
        for (i, s) in m {
            out.insert(i.to_string(), s.clone());
        }
    }
    out
}

fn opaque_sig(name: &str, tree: &Node, target: &str, st: &State, sdk: &str) -> (Option<FuncSig>, String, BTreeMap<String, FuncSig>) {
    let rec = match interface_decl(name, tree, sdk) {
        Some(r) => r,
        None => return (None, String::new(), BTreeMap::new()),
    };
    let params = rec.params;
    let mut mp: HashMap<String, String> = HashMap::new();
    let mut mapped: Vec<String> = Vec::new();
    let structured = params
        .iter()
        .any(|(a, d, i)| !a.is_empty() && d.is_some() && i.is_some());
    if structured {
        for (nm, depth, index) in &params {
            if !(nm.chars().count() > 0) {
                continue;
            }
            let key = unbacktick(nm);
            if mp.contains_key(&key) {
                continue;
            }
            let v = format!("T{}_{}", depth.unwrap(), index.unwrap());
            mp.insert(key, v.clone());
            mapped.push(v);
        }
    } else {
        let names: Vec<String> = params.iter().map(|(p, _, _)| unbacktick(p)).collect();
        let pr = probe(tree, st);
        let re = Regex::new(r"gswProbe<([^>]*)>\(").unwrap();
        let gen: Vec<String> = re
            .captures(&pr)
            .map(|c| {
                c[1].split(',')
                    .map(|x| x.trim().to_string())
                    .filter(|x| !x.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        let own_n = std::cmp::min(function_own_generic_count(tree) as usize, gen.len());
        let own: Vec<String> = if own_n > 0 {
            gen[gen.len() - own_n..].to_vec()
        } else {
            gen.clone()
        };
        for (nm, pn) in names.iter().zip(own.iter()) {
            mp.insert(nm.clone(), pn.clone());
            mapped.push(pn.clone());
        }
    }
    let ret = map_generic_names(&opaque_to_any(rec.ret.trim()), &mp);
    if ret.is_empty() {
        return (None, String::new(), BTreeMap::new());
    }
    let mut st2 = st.clone();
    st2.oret = ret;
    st2.extra_gen = mapped;
    st2.extra_import = rec.imports;
    for _ in 0..TRIES {
        let (ir, err, clo) = both_arches(&probe(tree, &st2), sdk);
        if let Some(ir) = ir {
            if ir.contains_key(target) {
                return (
                    Some(ir[target].clone()),
                    "probe (opaque interface return)".into(),
                    closures_to_map(&clo, target),
                );
            }
            return (None, "the probe does not reference it".into(), BTreeMap::new());
        }
        match learn(&err, &st2) {
            Some(nxt) => st2 = nxt,
            None => {
                let re = Regex::new(r"error: ([^\n]*)").unwrap();
                let msgs: Vec<String> = re
                    .captures_iter(&err)
                    .take(3)
                    .map(|c| c[1].to_string())
                    .collect();
                return (
                    None,
                    "probe does not compile: ".to_string() + &msgs.join(" | "),
                    BTreeMap::new(),
                );
            }
        }
    }
    (None, "probe did not converge".into(), BTreeMap::new())
}

pub fn probe(g: &Node, st: &State) -> String {
    let (mut e, static_) = unwrap(g);
    let k = e.k.clone();
    let acc = accessors_map().get(k.as_str()).copied();
    if acc.is_some() {
        e = e.c[0].clone();
    }
    let mut depth: Vec<usize> = vec![0];
    let selfty: Option<String>;
    let proto: Option<Node>;
    let mut esigs: Vec<Node>;
    let mut params: Vec<String>;
    let throws: Throws;
    let ret: String;
    let mut is_async = false;
    let body: String;
    let selfp: Vec<String>;
    if k == "TypeMetadataAccessFunction" {
        let sf = nominal(&e.c[0].c[0], st, Some(&mut depth));
        selfty = Some(sf.clone());
        proto = None;
        esigs = Vec::new();
        params = Vec::new();
        throws = Throws::No;
        is_async = false;
        ret = "Any.Type".into();
        body = format!(
            "return unsafeBitCast({}.self, to: Any.Type.self)",
            sf
        );
        selfp = Vec::new();
    } else {
        if !matches!(e.k.as_str(), "Function" | "Allocator" | "Variable" | "Subscript") {
            notimpl(format!("entity {}", e.k));
        }
        let (tnode, pr, es) = ctx_info(&e.c[0]);
        proto = pr;
        esigs = es;
        selfty = tnode.as_ref().map(|tn| {
            if proto.is_some() {
                "T0_0".to_string()
            } else {
                nominal(tn, st, Some(&mut depth))
            }
        });
        let tkid = kid(&e, "Type");
        let mut ftype = tkid.and_then(|t| t.c.get(0).cloned());
        if let Some(ft) = &ftype {
            if ft.k == "DependentGenericType" {
                esigs.push(ft.c[0].clone());
                ftype = Some(ft.c[1].c[0].clone());
            }
        }
        let ftype = ftype.expect("ftype");
        let (args, retn, mut throws0, mut is_async0) = if e.k == "Variable" {
            (Vec::new(), Some(ftype.clone()), Throws::No, false)
        } else {
            fn_parts(&ftype)
        };
        if st.async_ {
            is_async0 = true;
        }
        if st.throws {
            throws0 = Throws::Untyped;
        }
        let names: Vec<String> = (0..args.len()).map(|i| format!("a{}", i)).collect();
        let param_type = |nm: &str, a: &Node| -> String {
            let t = ty(a.c.last().unwrap(), st, true);
            if let Some(own) = st.own.get(nm) {
                if !t.starts_with("consuming ")
                    && !t.starts_with("borrowing ")
                    && !t.starts_with("inout ")
                    && !t.starts_with('@')
                {
                    return own.clone() + " " + &t;
                }
            }
            t
        };
        params = names
            .iter()
            .zip(args.iter())
            .map(|(nm, a)| format!("p_{} {}: {}", nm, nm, param_type(nm, a)))
            .collect();
        let opaque = retn
            .as_ref()
            .map(|rn| walk_vec(rn).iter().any(|n| n.k == "OpaqueReturnType"))
            .unwrap_or(false);
        let discard = retn.is_some()
            && !(e.k == "Variable" && acc == Some("set"))
            && c_return_clash(g, retn.as_ref().unwrap());
        let mut opaque2 = opaque;
        let mut rv: String;
        if !st.oret.is_empty() {
            opaque2 = false;
            rv = st.oret.clone();
        } else if discard {
            opaque2 = true;
            rv = "()".into();
        } else if opaque2 {
            rv = "()".into();
        } else if let Some(rn) = &retn {
            rv = ty(rn, st, false);
        } else {
            rv = "()".into();
        }
        let op = if e.k == "Function" { e.c.get(1) } else { None };
        let instance = tnode.is_some()
            && !static_
            && e.k != "Allocator"
            && !(op
                .map(|o| operators().contains(&o.k.as_str()))
                .unwrap_or(false));
        let recv = if instance {
            "s".to_string()
        } else if tnode.is_some() {
            selfty.clone().unwrap_or_default()
        } else {
            e.c[0].text().to_string()
        };
        let mut cgen = generic_params(g, &depth[1..]);
        if proto.is_some() && !cgen.contains(&"T0_0".to_string()) {
            cgen.insert(0, "T0_0".into());
        }
        let mut cnames: HashSet<String> = HashSet::new();
        if proto.is_some() {
            cnames.insert("T0_0".into());
        }
        for (di, cnt) in depth[1..].iter().enumerate() {
            for ii in 0..*cnt {
                cnames.insert(format!("T{}_{}", di, ii));
            }
        }
        let own: Vec<String> = cgen
            .iter()
            .filter(|p| !cnames.contains(*p))
            .cloned()
            .collect();
        let genargs = if own.iter().any(|p| st.packs.contains(p)) {
            String::new()
        } else if !own.is_empty() && !instance {
            format!("<{}>", own.join(", "))
        } else {
            String::new()
        };
        let call: String;
        if e.k == "Allocator" {
            call = format!(
                "{}({})",
                selfty.clone().unwrap_or_default(),
                call_args(&names, &labels(&e, args.len(), &args), &args, st)
            );
        } else if let Some(op) = op {
            if op.k == "InfixOperator" {
                call = format!("{} {} {}", names[0], op.text(), names[1]);
            } else if op.k == "PrefixOperator" {
                call = format!("{}{}", op.text(), names[0]);
            } else if op.k == "PostfixOperator" {
                call = format!("{}{}", names[0], op.text());
            } else {
                call = format!(
                    "{}.{}{}({})",
                    recv,
                    ident(op),
                    genargs,
                    call_args(&names, &labels(&e, args.len(), &args), &args, st)
                );
            }
        } else {
            let target = if e.k == "Variable" {
                format!("{}.{}", recv, ident(&e.c[1]))
            } else {
                format!(
                    "{}[{}]",
                    recv,
                    call_args(&names, &labels(&e, args.len(), &args), &args, st)
                )
            };
            if acc == Some("set") {
                let f = retn.as_ref().and_then(|rn| {
                    let syn = Node {
                        k: "".into(),
                        t: None,
                        i: None,
                        c: vec![rn.clone()],
                    };
                    fn_node(&syn).cloned()
                });
                let vv = if let Some(f) = &f {
                    closure_literal(f, st)
                } else {
                    "v".to_string()
                };
                params.push(format!("_ v: {}", rv));
                call = format!("{} = {}", target, vv);
                rv = "()".into();
            } else if acc == Some("modify") {
                call = format!("gswTouch(&{})", target);
                rv = "()".into();
            } else {
                call = target;
            }
        }
        let prefix = if opaque2 {
            "_ = "
        } else if rv != "()" {
            "return "
        } else {
            ""
        };
        let mut b = prefix.to_string();
        if !matches!(throws0, Throws::No) {
            b += "try ";
        }
        if is_async0 {
            b += "await ";
        }
        b += &call;
        body = b;
        selfp = if instance {
            vec![format!("p_s s: {}", selfty.clone().unwrap_or_default())]
        } else {
            Vec::new()
        };
        ret = rv;
        throws = throws0;
        is_async = is_async0;
    }
    let mut gen = generic_params(g, &depth[1..]);
    if proto.is_some() && !gen.contains(&"T0_0".to_string()) {
        gen.insert(0, "T0_0".into());
    }
    for p in &st.extra_gen {
        if !gen.contains(p) {
            gen.push(p.clone());
        }
    }
    let mut where_: Vec<String> = Vec::new();
    if let Some(pr) = &proto {
        where_.push(format!("T0_0: {}", nominal(pr, st, None)));
    }
    for s in &esigs {
        for r in &s.c {
            if r.k.ends_with("Requirement") {
                where_.push(requirement(r, st));
            }
        }
    }
    for r in &st.reqs {
        if !where_.contains(r) {
            where_.push(r.clone());
        }
    }
    let mut conf = String::new();
    if !st.alias.is_empty() {
        conf = format!("public typealias T0_0 = {}\n", st.alias);
        gen.retain(|p| p != "T0_0");
        where_ = bind_self_where(&where_, &st.alias);
    } else if !st.conf.is_empty() {
        let re = Regex::new(r"(?:struct|class) (\w+)").unwrap();
        let cm = re.captures(&st.conf).unwrap()[1].to_string();
        conf = format!("{}\npublic typealias T0_0 = {}\n", st.conf, cm);
        gen.retain(|p| p != "T0_0");
        where_ = bind_self_where(&where_, &cm);
    }
    for (i, p) in gen.iter().enumerate() {
        if !st.packs.contains(p) {
            params.push(format!("p_g{} g{}: {}.Type", i, i, p));
        }
    }
    let gen_decl: Vec<String> = gen
        .iter()
        .map(|p| {
            if st.packs.contains(p) {
                format!("each {}", p)
            } else {
                p.clone()
            }
        })
        .collect();
    let gen_s = if gen.is_empty() {
        String::new()
    } else {
        format!("<{}>", gen_decl.join(", "))
    };
    let has_selfp = !selfp.is_empty();
    let mut allp = selfp;
    allp.extend(params);
    let sig = format!(
        "{}{}public func gswProbe{}({}){}{}{}{}",
        if st.mainactor { "@MainActor " } else { "" },
        "",
        gen_s,
        allp.join(", "),
        if is_async { " async" } else { "" },
        throws_text(&throws, st),
        if ret == "()" {
            String::new()
        } else {
            format!(" -> {}", ret)
        },
        if where_.is_empty() {
            String::new()
        } else {
            format!(" where {}", where_.join(", "))
        }
    );
    let mut mods: HashSet<String> = modules(g).into_iter().collect();
    for m in &st.extra_import {
        if !no_import().contains(m.as_str()) && !m.starts_with("__C") {
            mods.insert(m.clone());
        }
    }
    let mut mods_v: Vec<String> = mods.into_iter().collect();
    mods_v.sort();
    let builtin = walk_vec(g).iter().any(|n| n.k == "BuiltinTypeName");
    let mut imports = String::new();
    if builtin {
        imports += "import Builtin\n";
    }
    for m in &mods_v {
        imports += &format!("import {}\n", m);
    }
    let mut flags = fljags();
    if builtin {
        flags.push("-Xfrontend".into());
        flags.push("-enable-builtin-module".into());
    }
    format!(
        "// swiftc: {}\nimport Foundation\n{}@inline(never) public func gswTouch<V>(_ x: inout V) {{}}\n{}{} {{\n  {}{}\n}}\n",
        flags.join(" "),
        imports,
        conf,
        sig,
        if has_selfp { "var s = s; " } else { "" },
        body
    )
}

fn learn(err: &str, st: &State) -> Option<State> {
    let fixes: Vec<(&str, &str)> = vec![
        (r"reference to generic type '(\w+)' requires arguments", "more"),
        (r"generic type '(\w+)' specialized with too (?:few|many) type parameters \(got \d+, but expected (\d+)\)", "set"),
        (r"cannot specialize non-generic type '(\w+)'", "zero"),
        (r"requires that '(T\d+_\d+(?:\.\w+)*)' conform to '([\w.]+)'", "req"),
        (r"requires that '(T\d+_\d+(?:\.\w+)*)' inherit from '([\w.]+)'", "req"),
        (r"type '(T\d+_\d+(?:\.\w+)*)' does not conform to protocol '([\w.]+)'", "req"),
        (r"'(\w+)' has been renamed to '([\w.]+)'", "ren"),
    ];
    for (pat, what) in fixes {
        let rx = Regex::new(pat).unwrap();
        for m in rx.captures_iter(err) {
            let nm = m[1].to_string();
            let mut ns = st.clone();
            if what == "more" {
                let cur = *ns.ctx.get(&nm).unwrap_or(&0);
                if cur < 4 {
                    ns.ctx.insert(nm, cur + 1);
                    return Some(ns);
                }
            } else if what == "set" {
                let want: i64 = m[2].parse().unwrap();
                if *ns.ctx.get(&nm).unwrap_or(&-1) != want {
                    ns.ctx.insert(nm, want);
                    return Some(ns);
                }
            } else if what == "zero" {
                let cur = *ns.ctx.get(&nm).unwrap_or(&0);
                if cur != 0 {
                    ns.ctx.insert(nm, 0);
                    return Some(ns);
                }
                if !ns.flat.contains(&nm) {
                    ns.flat.push(nm);
                    return Some(ns);
                }
            } else if what == "req" {
                let rq = format!("{}: {}", m[1].to_string(), m[2].to_string());
                if !ns.reqs.contains(&rq) {
                    ns.reqs.push(rq);
                    return Some(ns);
                }
            } else if what == "ren" {
                if ns.ren.get(&nm).map(|x| x.as_str()) != Some(m.get(2).unwrap().as_str()) {
                    ns.ren.insert(nm, m[2].to_string());
                    return Some(ns);
                }
            }
        }
    }
    if Regex::new(r"generic parameter '\w+' could not be inferred")
        .unwrap()
        .is_match(err)
        && !st.self_name.is_empty()
        && *st.ctx.get(&st.self_name).unwrap_or(&0) == 0
    {
        let mut ns = st.clone();
        ns.ctx.insert(st.self_name.clone(), 1);
        return Some(ns);
    }
    if Regex::new(r"main actor-isolated .*nonisolated context")
        .unwrap()
        .is_match(err)
        && !st.mainactor
    {
        let mut ns = st.clone();
        ns.mainactor = true;
        return Some(ns);
    }
    if Regex::new(r"'async' (?:call|property access) in a function that does not support concurrency|expression is 'async' but is not marked with 'await'")
        .unwrap()
        .is_match(err)
        && !st.async_
    {
        let mut ns = st.clone();
        ns.async_ = true;
        return Some(ns);
    }
    if Regex::new(r"call can throw, but it is not marked with 'try'|errors thrown from here are not handled")
        .unwrap()
        .is_match(err)
        && !st.throws
    {
        let mut ns = st.clone();
        ns.throws = true;
        return Some(ns);
    }
    if let Some(m) = Regex::new(r"requires the types '([^']+)' and '([^']+)' be equivalent")
        .unwrap()
        .captures(err)
    {
        let rq = format!("{} == {}", m[1].to_string(), m[2].to_string());
        if !st.reqs.contains(&rq) {
            let mut ns = st.clone();
            ns.reqs.push(rq);
            return Some(ns);
        }
    }
    if let Some(nc) = Regex::new(
        r":(\d+):(\d+): error: parameter of noncopyable type '[^']+' must specify ownership",
    )
    .unwrap()
    .captures(err)
    {
        let line_no: usize = nc[1].parse().unwrap();
        let col: usize = nc[2].parse().unwrap();
        let lm_re = Regex::new(&format!(r"(?m)^\s*{}\s*\|\s?(.*)$", line_no)).unwrap();
        if let Some(lm) = lm_re.captures(err) {
            let line = lm[1].to_string();
            let pmr = Regex::new(r"_ (\w+):").unwrap();
            let mut last: Option<String> = None;
            for m in pmr.captures_iter(&line) {
                let ms = m.get(0).unwrap().start();
                if ms < col {
                    last = Some(m[1].to_string());
                }
            }
            if let Some(nm) = last {
                let mut ns = st.clone();
                if ns.own.get(&nm).map(|x| x.as_str()) != Some("consuming") {
                    ns.own.insert(nm, "consuming".into());
                    return Some(ns);
                }
            }
        }
    }
    None
}

fn pack_names(g: &Node) -> HashSet<String> {
    let mut out = HashSet::new();
    for n in walk_vec(g) {
        if n.k != "PackExpansion" || n.c.len() < 2 {
            continue;
        }
        for x in walk_vec(&n.c[1]) {
            if x.k == "DependentGenericParamType" {
                out.insert(format!(
                    "T{}_{}",
                    x.c[0].i.unwrap_or(0),
                    x.c[1].i.unwrap_or(0)
                ));
            }
        }
    }
    out
}

pub fn first_state(g: &Node) -> State {
    let packs = pack_names(g);
    let mut used: Vec<i64> = walk_vec(g)
        .iter()
        .filter(|n| n.k == "DependentGenericParamType" && n.c[0].i == Some(0))
        .map(|n| n.c[1].i.unwrap_or(0))
        .collect();
    let mut e = g.c[0].clone();
    while e.k == "DispatchThunk" || e.k == "Static" || accessors_map().contains_key(e.k.as_str()) {
        e = e.c[0].clone();
    }
    if let Some(tn) = kid(&e, "Type") {
        if !tn.c.is_empty() && tn.c[0].k == "DependentGenericType" {
            let pcs: Vec<i64> = tn.c[0].c[0]
                .c
                .iter()
                .filter(|x| x.k == "DependentGenericParamCount")
                .map(|x| x.i.unwrap_or(0))
                .collect();
            if pcs.len() == 1 && pcs[0] != 0 {
                used.retain(|i| *i >= pcs[0]);
            }
        }
    }
    let mut c: Option<Node> = if e.k == "TypeMetadataAccessFunction" {
        Some(e.c[0].c[0].clone())
    } else if !e.c.is_empty() {
        Some(e.c[0].clone())
    } else {
        None
    };
    if let Some(cc) = &c {
        if cc.k == "Extension" {
            c = Some(cc.c[1].clone());
        }
    }
    let mut st = State {
        packs,
        ..Default::default()
    };
    let mut c = match c {
        Some(c) if nominal_set().contains(c.k.as_str()) && c.k != "Protocol" => c,
        _ => return st,
    };
    while nominal_set().contains(c.c[0].k.as_str()) {
        c = c.c[0].clone();
    }
    st.self_name = c.c[1].text().to_string();
    if used.is_empty() {
        if e.k == "TypeMetadataAccessFunction" {
            st.ctx.insert(st.self_name.clone(), 1);
        }
        return st;
    }
    let mx = *used.iter().max().unwrap();
    st.ctx.insert(st.self_name.clone(), mx + 1);
    st
}

fn ext_protocol(g: &Node) -> String {
    let mut e = g.c[0].clone();
    while accessors_map().contains_key(e.k.as_str()) || e.k == "Static" || e.k == "DispatchThunk" {
        e = e.c[0].clone();
    }
    let c = if !e.c.is_empty() {
        Some(e.c[0].clone())
    } else {
        None
    };
    if let Some(c) = c {
        if c.k == "Extension" && c.c.len() > 1 && c.c[1].k == "Protocol" {
            return c.c[1].c[1].text().to_string();
        }
    }
    String::new()
}

fn conformer_sig(target: &str, tree: &Node, st: &State, sdk: &str) -> DeriveRes {
    if let Some(alias) = self_alias(tree, st) {
        let mut st2 = st.clone();
        st2.alias = alias;
        let (ir, _err, clo) = both_arches(&probe(tree, &st2), sdk);
        if let Some(ir) = &ir {
            if ir.contains_key(target) {
                return (
                    Some(ir[target].clone()),
                    "probe on a concrete Self".into(),
                    closures_to_map(&clo, target),
                );
            }
        }
        let sib = ir.as_ref().and_then(|ir| same_type_sibling(ir, target, tree));
        if let Some(sib) = sib {
            if let Some(ir) = ir {
                return (
                    Some(ir[&sib].clone()),
                    "probe on a concrete Self (sibling extension)".into(),
                    closures_to_map(&clo, &sib),
                );
            }
        }
    }
    for conf in conformers(&ext_protocol(tree)) {
        let mut st2 = st.clone();
        st2.conf = conf.to_string();
        let (ir, _err, clo) = both_arches(&probe(tree, &st2), sdk);
        if let Some(ir) = &ir {
            if ir.contains_key(target) {
                return (
                    Some(ir[target].clone()),
                    "probe on a conformer".into(),
                    closures_to_map(&clo, target),
                );
            }
        }
    }
    (
        None,
        "the probe does not reference it (no conformer reaches it)".into(),
        BTreeMap::new(),
    )
}

fn both_arches(
    src: &str,
    sdk: &str,
) -> (
    Option<HashMap<String, FuncSig>>,
    String,
    BTreeMap<String, BTreeMap<usize, FuncSig>>,
) {
    let (x, err) = compile_ir(src, "x86_64", sdk);
    let x = match x {
        Some(x) => x,
        None => return (None, err, BTreeMap::new()),
    };
    let (a, err) = compile_ir(src, "arm64", sdk);
    let a = match a {
        Some(a) => a,
        None => return (None, err, BTreeMap::new()),
    };
    let fx = gir::ir_functions(&x);
    let fa = gir::ir_functions(&a);
    let mut merged: HashMap<String, FuncSig> = HashMap::new();
    for (n, s) in fx {
        if fa.get(&n) == Some(&s) {
            merged.insert(n, s);
        }
    }
    let clo = gir::closure_args(&a, &merged);
    (Some(merged), String::new(), clo)
}

fn runtime_sig(name: &str, sdk: &str) -> DeriveRes {
    let raw = runtime_src(name).unwrap_or("");
    let mut src = if raw.starts_with("// swiftc:") {
        raw.to_string()
    } else {
        format!("// swiftc: -Onone\n{}", raw)
    };
    let first_line = src.lines().next().unwrap_or("").to_string();
    if !first_line.contains("-parse-as-library") {
        src = src.replacen("\n", " -parse-as-library\n", 1);
    }
    let (ir, err, clo) = both_arches(&src, sdk);
    let ok = ir.as_ref().map(|i| i.contains_key(name)).unwrap_or(false);
    if !ok {
        let tail = if err.len() > 300 {
            &err[err.len() - 300..]
        } else {
            &err[..]
        };
        return (None, "runtime probe does not call it ".to_string() + tail, BTreeMap::new());
    }
    let ir = ir.unwrap();
    (
        Some(ir[name].clone()),
        "runtime probe".into(),
        closures_to_map(&clo, name),
    )
}

fn derive_one(name: &str, g: Option<&Node>, sdk: &str) -> DeriveRes {
    if runtime_src(name).is_some() {
        return runtime_sig(name, sdk);
    }
    if let Some(spec) = gir::abi_sigs().get(name) {
        return (Some(gir::parse_spec(spec)), "abi rule".into(), BTreeMap::new());
    }
    let g = match g {
        Some(g) => g,
        None => return (None, "no demangle tree".into(), BTreeMap::new()),
    };
    let res = catch_lift(|| -> DeriveRes {
        let mut e = g.c[0].clone();
        if e.k == "MethodLookupFunction" {
            return (
                Some(gir::parse_spec("swift|ptr|ptr,ptr")),
                "rule".into(),
                BTreeMap::new(),
            );
        }
        if e.k == "Destructor" {
            return (
                Some(gir::parse_spec("swift|ptr|ptr:self")),
                "rule".into(),
                BTreeMap::new(),
            );
        }
        let twin = e.k == "Constructor";
        let mut nsub = 0usize;
        let mut tree = g.clone();
        if tree.c.len() == 2
            && tree.c[0].k == "GenericSpecializationPrespecialized"
            && tree.c[1].k == "Function"
        {
            nsub = tree.c[0]
                .c
                .iter()
                .filter(|x| x.k == "GenericSpecializationParam")
                .count();
            tree = Node {
                k: tree.k.clone(),
                t: tree.t.clone(),
                i: tree.i,
                c: vec![tree.c[1].clone()],
            };
            e = tree.c[0].clone();
        }
        if twin {
            let mut alloc = e.clone();
            alloc.k = "Allocator".into();
            let rest = tree.c[1..].to_vec();
            tree = Node {
                k: tree.k.clone(),
                t: tree.t.clone(),
                i: tree.i,
                c: vec![alloc]
                    .into_iter()
                    .chain(rest.into_iter())
                    .collect(),
            };
            e = tree.c[0].clone();
        }
        let target = if twin {
            format!("{}C", &name[..name.len() - 1])
        } else {
            name.to_string()
        };
        let _ = e;
        let mut st = first_state(&tree);
        let ep = ext_protocol(&tree);
        let try_opaque = |s: &State| -> Option<DeriveRes> {
            if !opaque_generic(&tree) {
                return None;
            }
            let (sig, how, fns) = opaque_sig(&target, &tree, &target, s, sdk);
            if sig.is_some() {
                Some(callbacks_ok((sig, how, fns), &tree))
            } else {
                None
            }
        };
        for _ in 0..TRIES {
            let (ir, err, clo) = both_arches(&probe(&tree, &st), sdk);
            if ir.is_some() && nsub > 0 {
                let ir = ir.unwrap();
                let key = ir
                    .keys()
                    .filter(|k| target.starts_with(k.as_str()) && k.as_str() != target)
                    .max_by_key(|k| k.len())
                    .cloned();
                if let Some(key) = key {
                    let mut sig = ir[&key].clone();
                    let mut strip = nsub;
                    let mut params = sig.params.clone();
                    let mut i = params.len() as i64 - 1;
                    while i >= 0 {
                        if strip > 0 && params[i as usize].a.is_empty() {
                            params.remove(i as usize);
                            strip -= 1;
                        }
                        i -= 1;
                    }
                    sig.params = params;
                    if strip == 0 {
                        return callbacks_ok(
                            (
                                Some(sig),
                                "probe (generic pre-specialization)".into(),
                                closures_to_map(&clo, &key),
                            ),
                            &tree,
                        );
                    }
                }
                return (
                    None,
                    "the probe does not reference the pre-specialization base".into(),
                    BTreeMap::new(),
                );
            }
            let fns = closures_to_map(&clo, &target);
            if let Some(ir) = &ir {
                if ir.contains_key(&target) {
                    return callbacks_ok(
                        (
                            Some(ir[&target].clone()),
                            "probe".to_string()
                                + if twin { " (fC twin)" } else { "" },
                            fns,
                        ),
                        &tree,
                    );
                }
                if target.ends_with("Tj") && ir.contains_key(&target[..target.len() - 2]) {
                    let b = &target[..target.len() - 2];
                    return callbacks_ok(
                        (
                            Some(ir[b].clone()),
                            "probe (dispatch thunk of base)".into(),
                            closures_to_map(&clo, b),
                        ),
                        &tree,
                    );
                }
                if let Some(fb) = try_opaque(&st) {
                    return fb;
                }
                if !ep.is_empty() {
                    if let Some(r) = st.ren.get(&ep) {
                        if !r.ends_with("Protocol") {
                            let mut st2 = st.clone();
                            st2.ren.insert(ep.clone(), r.clone() + "Protocol");
                            let (ir2, _err2, clo2) = both_arches(&probe(&tree, &st2), sdk);
                            if let Some(ir2) = &ir2 {
                                if ir2.contains_key(&target) {
                                    return callbacks_ok(
                                        (
                                            Some(ir2[&target].clone()),
                                            "probe".to_string()
                                                + if twin { " (fC twin)" } else { "" },
                                            closures_to_map(&clo2, &target),
                                        ),
                                        &tree,
                                    );
                                }
                            }
                        }
                    }
                    return callbacks_ok(conformer_sig(&target, &tree, &st, sdk), &tree);
                }
                return (None, "the probe does not reference it".into(), BTreeMap::new());
            }
            match learn(&err, &st) {
                None => {
                    if let Some(fb) = try_opaque(&st) {
                        return fb;
                    }
                    if !ep.is_empty() {
                        let cs = conformer_sig(&target, &tree, &st, sdk);
                        if cs.0.is_some() {
                            return callbacks_ok(cs, &tree);
                        }
                    }
                    let re = Regex::new(r"error: ([^\n]*)").unwrap();
                    let msgs: Vec<String> = re
                        .captures_iter(&err)
                        .take(3)
                        .map(|c| c[1].to_string())
                        .collect();
                    return (
                        None,
                        "probe does not compile: ".to_string() + &msgs.join(" | "),
                        BTreeMap::new(),
                    );
                }
                Some(nxt) => st = nxt,
            }
        }
        if let Some(fb) = try_opaque(&st) {
            return fb;
        }
        (None, "probe did not converge".into(), BTreeMap::new())
    });
    match res {
        Ok(r) => r,
        Err(e) => (None, format!("unsupported: {}", e.msg), BTreeMap::new()),
    }
}

pub fn derive(names: &[String], sdk: &str) -> BTreeMap<String, DeriveRes> {
    if names.is_empty() {
        return BTreeMap::new();
    }
    let not_rt: Vec<String> = names
        .iter()
        .filter(|n| runtime_src(n).is_none())
        .cloned()
        .collect();
    let tr = trees(&not_rt);
    let available = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    let jobs = std::env::var("NATIVEIZER_JOBS")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|n| *n > 0)
        .unwrap_or_else(|| available.min(JOBS))
        .min(names.len());
    let next = AtomicUsize::new(0);
    let out = Mutex::new(BTreeMap::new());
    std::thread::scope(|scope| {
        for _ in 0..jobs {
            scope.spawn(|| loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                if i >= names.len() {
                    break;
                }
                let n = &names[i];
                let r = derive_one(n, tr.get(n), sdk);
                out.lock().unwrap().insert(n.clone(), r);
            });
        }
    });
    out.into_inner().unwrap()
}

// ---------- toolchain / compile_ir ----------

static TC_CACHE: OnceLock<Mutex<HashMap<String, String>>> = OnceLock::new();
static PT_CACHE: OnceLock<Mutex<HashMap<String, String>>> = OnceLock::new();

pub fn toolchain_id(sdk: &str) -> String {
    let cache = TC_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Some(v) = cache.lock().unwrap().get(sdk) {
        return v.clone();
    }
    let mut h = Sha256::new();
    let r = proc::run(
        &[
            "/bin/sh".into(),
            "-c".into(),
            "xcrun swiftc --version 2>&1".into(),
        ],
        None,
        None,
        None,
    );
    h.update(r.stdout.as_bytes());
    let r2 = proc::run(
        &[
            "xcrun".into(),
            "--sdk".into(),
            sdk.into(),
            "--show-sdk-build-version".into(),
        ],
        None,
        None,
        None,
    );
    h.update(r2.stdout.as_bytes());
    h.update(b"nativeizer-rs-gswift-v1");
    let out = hex::encode(h.finalize());
    cache.lock().unwrap().insert(sdk.to_string(), out.clone());
    out
}

pub fn probe_target(arch: &str, sdk: &str) -> String {
    let key = format!("{}\0{}", arch, sdk);
    let cache = PT_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Some(v) = cache.lock().unwrap().get(&key) {
        return v.clone();
    }
    let p = std::path::Path::new(sdk).join("SDKSettings.json");
    let v: Value = serde_json::from_str(&std::fs::read_to_string(&p).unwrap_or_default())
        .unwrap_or(Value::Null);
    let ver = match v.get("Version") {
        Some(Value::String(s)) => s.clone(),
        Some(x) => x.to_string(),
        None => "".into(),
    };
    let out = format!("{}-apple-macos{}", arch, ver);
    cache.lock().unwrap().insert(key, out.clone());
    out
}

static COMPILE_CACHE_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

pub fn compile_ir(src: &str, arch: &str, sdk: &str) -> (Option<String>, String) {
    let cache = cache_dir();
    std::fs::create_dir_all(&cache).ok();
    let mut h = Sha256::new();
    h.update((src.to_string() + &probe_target(arch, sdk) + sdk + &toolchain_id(sdk)).as_bytes());
    let tag = hex::encode(h.finalize());
    let key = &tag[..24];
    let out = std::path::Path::new(&cache).join(format!("{}.ll", key));
    let path = std::path::Path::new(&cache).join(format!("{}.swift", key));
    let lockpath = format!("{}.lock", out.to_string_lossy());
    let lockf = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&lockpath)
        .ok();
    if let Some(f) = &lockf {
        use std::os::unix::io::AsRawFd;
        unsafe {
            libc::flock(f.as_raw_fd(), libc::LOCK_EX);
        }
    }
    let res = compile_locked(src, arch, sdk, &out, &path);
    drop(lockf);
    let _ = COMPILE_CACHE_LOCK.get_or_init(|| Mutex::new(()));
    res
}

fn compile_locked(
    src: &str,
    arch: &str,
    sdk: &str,
    out: &std::path::Path,
    path: &std::path::Path,
) -> (Option<String>, String) {
    if out.is_file() {
        return (
            Some(std::fs::read_to_string(out).unwrap_or_default()),
            String::new(),
        );
    }
    let errp = format!("{}.err", out.to_string_lossy());
    if std::path::Path::new(&errp).is_file() {
        return (None, std::fs::read_to_string(&errp).unwrap_or_default());
    }
    let tmp = format!(".{}.tmp", std::process::id());
    let path_tmp = format!("{}{}", path.to_string_lossy(), tmp);
    std::fs::write(&path_tmp, src).ok();
    std::fs::rename(&path_tmp, path).ok();
    let out_tmp = format!("{}{}", out.to_string_lossy(), tmp);
    let mut cmd: Vec<String> = vec![
        "xcrun".into(),
        "swiftc".into(),
        "-target".into(),
        probe_target(arch, sdk),
        "-sdk".into(),
        sdk.into(),
        "-emit-ir".into(),
    ];
    cmd.extend(gir::swiftc_flags(&path.to_string_lossy()));
    cmd.push(path.to_string_lossy().into_owned());
    cmd.push("-o".into());
    cmd.push(out_tmp.clone());
    let r = proc::run(&cmd, None, Some(Duration::from_secs(600)), None);
    if r.code != 0 {
        if r.code == 1 {
            let ep_tmp = format!("{}{}", errp, tmp);
            std::fs::write(&ep_tmp, &r.stderr).ok();
            std::fs::rename(&ep_tmp, &errp).ok();
        }
        return (None, r.stderr);
    }
    std::fs::rename(&out_tmp, out).ok();
    (
        Some(std::fs::read_to_string(out).unwrap_or_default()),
        String::new(),
    )
}
