// AdvSIMD (NEON) AArch64 families for the recompiler — Rust port of sbt/lift_neon.py.

use crate::a64::*;
use crate::cgen::{cc_expr, has_vector, mem_addr, rd, reg_parts, simd_load, simd_store, wr};
use crate::err::{notimpl, shape};
use regex::Regex;
use std::collections::HashMap;
use std::sync::OnceLock;

include!("lift_neon_tables.rs");

pub const C_HELPERS: &str = include_str!("c_helpers_neon.txt");

const GPR: &[&str] = &["x", "zr", "sp"];

fn get2(t: &[(&str, &'static str)], k: &str) -> Option<&'static str> {
    t.iter().find(|(a, _)| *a == k).map(|(_, b)| *b)
}
fn elem_get(k: &str) -> Option<(&'static str, &'static str)> {
    ELEM.iter()
        .find(|(a, _, _)| *a == k)
        .map(|(_, t, r)| (*t, *r))
}
fn narrow_get(k: &str) -> Option<(&'static str, &'static str)> {
    NARROW
        .iter()
        .find(|(a, _, _)| *a == k)
        .map(|(_, t, r)| (*t, *r))
}
fn vu(e: u32) -> &'static str {
    VU.iter().find(|(k, _)| *k == e).map(|(_, v)| *v).unwrap()
}
fn vut(e: u32) -> Option<&'static str> {
    VUT.iter().find(|(k, _)| *k == e).map(|(_, v)| *v)
}
fn vst(e: u32) -> Option<&'static str> {
    VST.iter().find(|(k, _)| *k == e).map(|(_, v)| *v)
}
fn hut(e: u32) -> Option<&'static str> {
    HUT.iter().find(|(k, _)| *k == e).map(|(_, v)| *v)
}
fn clear(bits: u32) -> &'static str {
    CLEAR.iter().find(|(k, _)| *k == bits).map(|(_, v)| *v).unwrap()
}

fn tfmt(tmpl: &str, kv: &HashMap<&'static str, String>) -> String {
    let mut out = String::new();
    let mut chars = tmpl.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '{' {
            let mut key = String::new();
            while let Some(&n) = chars.peek() {
                chars.next();
                if n == '}' {
                    break;
                }
                key.push(n);
            }
            match kv.get(key.as_str()) {
                Some(v) => out.push_str(v),
                None => shape(format!("template key {{{}}}", key)),
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn py_repr_float(f: f64) -> String {
    if f == 0.0 {
        return if f.is_sign_negative() { "-0.0".into() } else { "0.0".into() };
    }
    let neg = f < 0.0;
    let a = f.abs();
    let s = format!("{:e}", a);
    let (mant, exp_s) = s.split_once('e').unwrap();
    let exp: i32 = exp_s.parse().unwrap();
    let digits: String = mant.chars().filter(|c| *c != '.').collect();
    let digits = digits.trim_end_matches('0');
    let digits = if digits.is_empty() { "0" } else { digits };
    let sign = if neg { "-" } else { "" };
    if exp >= -4 && exp < 16 {
        if exp >= 0 {
            let int_len = (exp + 1) as usize;
            if digits.len() <= int_len {
                let mut r = digits.to_string();
                r.push_str(&"0".repeat(int_len - digits.len()));
                format!("{}{}.0", sign, r)
            } else {
                format!("{}{}.{}", sign, &digits[..int_len], &digits[int_len..])
            }
        } else {
            let zeros = (-exp - 1) as usize;
            format!("{}0.{}{}", sign, "0".repeat(zeros), digits)
        }
    } else {
        let mant_out = if digits.len() == 1 {
            digits.to_string()
        } else {
            format!("{}.{}", &digits[..1], &digits[1..])
        };
        let esign = if exp >= 0 { "+" } else { "-" };
        format!("{}{}e{}{:02}", sign, mant_out, esign, exp.abs())
    }
}

// (kind, index, esize, count, lane)
type VInfo = (&'static str, u32, u32, u32, i32);

fn vinfo(ins: &Insn, o: &Operand) -> VInfo {
    let (kind, idx, w) = reg_parts(ins.reg_name(o.reg));
    if kind != "v" {
        return (kind, idx, w, 1, -1);
    }
    if let Some((count, esize)) = vas_parts(o.vas) {
        return ("v", idx, esize, count, o.vector_index);
    }
    let re = Regex::new(&format!(r"\bv{}\.([bhsd])\[{}\]", idx, o.vector_index)).unwrap();
    if let Some(c) = re.captures(&ins.op_str) {
        let es = match &c[1] {
            "b" => 8,
            "h" => 16,
            "s" => 32,
            "d" => 64,
            _ => unreachable!(),
        };
        return ("v", idx, es, 1, o.vector_index);
    }
    notimpl(format!("neon:vas {}", ins.op_str))
}

fn el(var: &str, e: u32, k: u32, t: &str) -> String {
    if t == "s" {
        return format!("(int64_t)(int{}_t){}.u{}[{}]", e, var, e, k);
    }
    format!("{}.{}{}[{}]", var, if t == "f" { "f" } else { "u" }, e, k)
}

fn wbits(d: &VInfo) -> u32 {
    if d.0 == "v" {
        d.2 * d.3
    } else {
        d.2
    }
}

fn finish(srcs: &[(&'static str, u32)], init: &str, body: &[String], bits: u32, dst: u32) -> String {
    // Python: "V128 _%s=c->V[%d]; " (no spaces around =)
    let decl: String = srcs
        .iter()
        .map(|(s, i)| format!("V128 _{}", s) + "=" + &format!("c->V[{}]; ", i))
        .collect();
    format!(
        "{{ {}V128 _r={}; {} {} c->V[{}]=_r; }}",
        decl,
        init,
        body.join(" "),
        clear(bits),
        dst
    )
}

fn third_op(ins: &Insn, ops: &[Operand], k: usize) -> (Option<VInfo>, i64) {
    if ops.len() <= k {
        return (None, 0);
    }
    let o = &ops[k];
    if o.ty == OP_REG {
        return (Some(vinfo(ins, o)), 0);
    }
    (None, if o.ty == OP_IMM { o.imm } else { 0 })
}

fn lift_elem(ins: &Insn, m: &str, ops: &[Operand]) -> String {
    let d = vinfo(ins, &ops[0]);
    let a = vinfo(ins, &ops[1]);
    let (b, imm) = third_op(ins, ops, 2);
    let (tmpl, rk) = elem_get(m).unwrap_or_else(|| notimpl(format!("neon:{}", m)));
    if REG_ONLY.contains(&m) && b.is_none() {
        notimpl(format!("neon:{} #imm", m));
    }
    if !VINT.is_empty() {
        let _ = VINT;
    }
    let (e, n) = if BITWISE.contains(&m) {
        (64, std::cmp::max(1, wbits(&d) / 64))
    } else {
        (d.2, d.3)
    };
    let has_f = tmpl.contains("{f") || rk == "f";
    let half = e == 16 && has_f;
    if (half && !HALF_F32.contains(&m) && !get2(HALF_EXACT, m).is_some())
        || (!half && has_f && e != 32 && e != 64)
    {
        notimpl(format!("neon:fp16 {}", m));
    }
    let mut body: Vec<String> = Vec::new();
    for j in 0..n {
        let bj = b.map(|bb| if bb.4 >= 0 { bb.4 as u32 } else { j }).unwrap_or(j);
        let mut k: HashMap<&'static str, String> = HashMap::new();
        k.insert("a", el("_a", e, j, "u"));
        k.insert("sa", el("_a", e, j, "s"));
        k.insert("fa", el("_a", e, j, "f"));
        if b.is_some() {
            k.insert("b", el("_b", e, bj, "u"));
            k.insert("sb", el("_b", e, bj, "s"));
            k.insert("fb", el("_b", e, bj, "f"));
        } else {
            k.insert("b", "0".into());
            k.insert("sb", "0".into());
            k.insert("fb", "0.0".into());
        }
        k.insert("d", el("_d", e, j, "u"));
        k.insert("fd", el("_d", e, j, "f"));
        k.insert("E", e.to_string());
        k.insert("M", format!("0x{:x}ULL", (1u128 << e) - 1));
        k.insert("N", imm.to_string());
        k.insert("S", e.to_string());
        k.insert("SB", format!("0x{:x}ULL", 1u128 << (e - 1)));
        k.insert("T", if e == 32 { "float".into() } else { "double".into() });
        k.insert("P", py_repr_float(2f64.powi(imm as i32)));
        if half && get2(HALF_EXACT, m).is_some() {
            let t = get2(HALF_EXACT, m).unwrap();
            body.push(format!("_r.u16[{}]={};", j, tfmt(t, &k)));
        } else if half {
            let fa = format!("n_h2f({})", k["a"]);
            let fb = format!("n_h2f({})", k["b"]);
            let fd = format!("n_h2f({})", k["d"]);
            k.insert("fa", fa);
            k.insert("fb", fb);
            k.insert("fd", fd);
            k.insert("S", "32".into());
            k.insert("T", "float".into());
            if rk == "f" {
                body.push(format!("_r.u16[{}]=n_f2h({});", j, tfmt(tmpl, &k)));
            } else {
                body.push(format!("_r.u16[{}]={};", j, tfmt(tmpl, &k)));
            }
        } else {
            body.push(format!("_r.{}{}[{}]={};", rk, e, j, tfmt(tmpl, &k)));
        }
    }
    if FAST.iter().any(|(k, _)| *k == m) && !half {
        let (vt, lanes): (&str, u32) = if e == 32 { ("vf32", 4) } else { ("vf64", 2) };
        let bv = if b.is_none() || b.unwrap().4 < 0 {
            format!("_b.{}", vt)
        } else {
            format!(
                "__builtin_shufflevector(_b.{},_b.{},{})",
                vt,
                vt,
                vec![b.unwrap().4.to_string(); lanes as usize].join(",")
            )
        };
        let mut ops_v: HashMap<&'static str, String> = HashMap::new();
        ops_v.insert("a", format!("_a.{}", vt));
        ops_v.insert("b", bv.clone());
        ops_v.insert("d", format!("_d.{}", vt));
        if n < lanes {
            for key in ["a", "b", "d"] {
                let v = ops_v.get(key).unwrap().clone();
                ops_v.insert(key, format!("n_ones_{}({},{})", vt, v, n));
            }
        }
        let fast_tmpl = get2(FAST, m).unwrap();
        let mut fast: Vec<String> = Vec::new();
        fast.push(format!("_r.{}={};", vt, tfmt(fast_tmpl, &ops_v)));
        fast.push(format!(
            "{} _m=_r.{}!=_r.{};",
            if e == 32 { "gv4i" } else { "gv2l" },
            vt,
            vt
        ));
        let any_nan = format!(
            "__builtin_ia32_movmsk{}(({})_m) & {}",
            if e == 32 { "ps" } else { "pd" },
            if e == 32 { "gv4f" } else { "gv2d" },
            (1u32 << n) - 1
        );
        let fix = format!(
            "_r.{}=n_fixv_{}{}(_a.{},{},_d.{},_r.{},{});",
            vt, m, e, vt, bv, vt, vt, n
        );
        body = fast;
        body.push(format!(
            "if (__builtin_expect(({})!=0, 0)) {{ {} }}",
            any_nan, fix
        ));
    } else if VINT.iter().any(|(k, _)| *k == m)
        && !half
        && !(b.is_some() && b.unwrap().4 >= 0)
        && (b.is_some() || !get2(VINT, m).unwrap().contains("{b}"))
    {
        let vint = get2(VINT, m).unwrap();
        let vun = vu(e);
        let expr = if m == "ushr" && imm >= e as i64 {
            format!("_a.{}^_a.{}", vun, vun)
        } else {
            let mut kv: HashMap<&'static str, String> = HashMap::new();
            kv.insert("a", format!("_a.{}", vun));
            kv.insert("b", format!("_b.{}", vun));
            kv.insert("N", imm.to_string());
            tfmt(vint, &kv)
        };
        body = vec![format!("_r.{}={};", vun, expr)];
    }
    let mut srcs: Vec<(&'static str, u32)> = vec![("a", a.1)];
    if b.is_some() {
        srcs.push(("b", b.unwrap().1));
    }
    srcs.push(("d", d.1));
    finish(&srcs, "{0}", &body, wbits(&d), d.1)
}

fn lift_long(ins: &Insn, m: &str, ops: &[Operand]) -> String {
    let base = if m.ends_with('2') {
        &m[..m.len() - 1]
    } else {
        m
    };
    let d = vinfo(ins, &ops[0]);
    let a = vinfo(ins, &ops[1]);
    let (b, imm) = third_op(ins, ops, 2);
    let ed = d.2;
    let n = d.3;
    let es = ed / 2;
    let off: u32 = if base != m { n } else { 0 };
    let t = if base.starts_with('s') && base != "shll" { "s" } else { "u" };
    let long_t = get2(LONG, base).unwrap_or_else(|| notimpl(format!("neon:long {}", m)));
    let mut body: Vec<String> = Vec::new();
    for j in 0..n {
        let x = format!("(uint64_t){}", el("_a", es, off + j, t));
        let y = if b.is_some() {
            let bb = b.unwrap();
            let lane = if bb.4 >= 0 { bb.4 as u32 } else { off + j };
            format!("(uint64_t){}", el("_b", es, lane, t))
        } else {
            "0".to_string()
        };
        let mut kv: HashMap<&'static str, String> = HashMap::new();
        kv.insert("x", x);
        kv.insert("y", y);
        kv.insert("w", "(uint64_t)".to_string() + &el("_a", ed, j, "u"));
        kv.insert("N", imm.to_string());
        kv.insert("d", "(uint64_t)".to_string() + &el("_d", ed, j, "u"));
        body.push(format!("_r.u{}[{}]={};", ed, j, tfmt(long_t, &kv)));
    }
    if hut(es).is_some() && ed == 2 * es {
        let half = |v: &str, lane: i64| -> String {
            let elems: Vec<String> = (0..n)
                .map(|j| {
                    if lane >= 0 {
                        lane.to_string()
                    } else {
                        (off + j).to_string()
                    }
                })
                .collect();
            format!("__builtin_shufflevector({}, {}, {})", v, v, elems.join(","))
        };
        let src = |r: &str| -> String {
            if t == "s" {
                format!("({})_ {}.{}", vst(es).unwrap(), r, vu(es)).replace("_ ", "_")
            } else {
                format!("_{}.{}", r, vu(es))
            }
        };
        let wide = |r: &str, lane: i64| -> String {
            let dst_ty = if t == "s" { vst(ed).unwrap() } else { vut(ed).unwrap() };
            format!(
                "(({})__builtin_convertvector({}, {}))",
                vut(ed).unwrap(),
                half(&src(r), lane),
                dst_ty
            )
        };
        let mut kv: HashMap<&'static str, String> = HashMap::new();
        kv.insert("x", wide("a", -1));
        kv.insert(
            "y",
            if b.is_some() {
                wide("b", b.unwrap().4 as i64)
            } else {
                "0".to_string()
            },
        );
        kv.insert("w", format!("_a.{}", vu(ed)));
        kv.insert("d", format!("_d.{}", vu(ed)));
        kv.insert("N", imm.to_string());
        body = vec![format!("_r.{}={};", vu(ed), tfmt(long_t, &kv))];
    }
    let mut srcs: Vec<(&'static str, u32)> = vec![("a", a.1)];
    if b.is_some() {
        srcs.push(("b", b.unwrap().1));
    }
    srcs.push(("d", d.1));
    finish(&srcs, "{0}", &body, 128, d.1)
}

fn lift_narrow(ins: &Insn, m: &str, ops: &[Operand]) -> String {
    let base = if m.ends_with('2') {
        &m[..m.len() - 1]
    } else {
        m
    };
    let d = vinfo(ins, &ops[0]);
    let a = vinfo(ins, &ops[1]);
    let (b, imm) = third_op(ins, ops, 2);
    let es = a.2;
    let ns = a.3;
    let hi = base != m;
    let (tmpl, rk): (&str, &str) = if base == "fcvtn" && es == 32 {
        ("n_f32to16({f})", "u")
    } else {
        narrow_get(base).unwrap_or_else(|| notimpl(format!("neon:narrow {}", m)))
    };
    if tmpl.contains("{y}") != b.is_some() {
        notimpl(format!("neon:{} operands", m));
    }
    let mut body: Vec<String> = Vec::new();
    for j in 0..ns {
        let mut kv: HashMap<&'static str, String> = HashMap::new();
        kv.insert("x", el("_a", es, j, "u"));
        kv.insert("sx", el("_a", es, j, "s"));
        kv.insert(
            "y",
            if b.is_some() {
                el("_b", es, j, "u")
            } else {
                "".to_string()
            },
        );
        kv.insert("f", el("_a", es, j, "f"));
        kv.insert("N", imm.to_string());
        kv.insert("H", (es / 2).to_string());
        body.push(format!(
            "_r.{}{}[{}]={};",
            rk,
            es / 2,
            (if hi { ns } else { 0 }) + j,
            tfmt(tmpl, &kv)
        ));
    }
    let vnar = get2(VNARROW, base);
    if vnar.is_some() && hut(es / 2).is_some() {
        let mut kv: HashMap<&'static str, String> = HashMap::new();
        kv.insert("x", format!("_a.{}", vu(es)));
        kv.insert("N", imm.to_string());
        kv.insert(
            "R",
            (if imm > 0 { 1u64 << (imm - 1) } else { 0 }).to_string(),
        );
        let v = tfmt(vnar.unwrap(), &kv);
        body = vec![format!(
            "{{ {} _n=__builtin_convertvector({}, {}); memcpy(&_r.u64[{}], &_n, 8); }}",
            hut(es / 2).unwrap(),
            v,
            hut(es / 2).unwrap(),
            if hi { 1 } else { 0 }
        )];
    }
    let mut srcs: Vec<(&'static str, u32)> = vec![("a", a.1), ("d", d.1)];
    if b.is_some() {
        srcs.push(("b", b.unwrap().1));
    }
    finish(
        &srcs,
        if hi { "_d" } else { "{0}" },
        &body,
        if hi { 128 } else { 64 },
        d.1,
    )
}

fn lift_fcvtl(ins: &Insn, m: &str, ops: &[Operand]) -> String {
    let d = vinfo(ins, &ops[0]);
    let a = vinfo(ins, &ops[1]);
    let n = 128 / d.2;
    let off = if m == "fcvtl2" { n } else { 0 };
    let body: Vec<String> = (0..n)
        .map(|j| {
            if d.2 == 64 {
                format!("_r.f64[{}]=n_f32to64(_a.f32[{}]);", j, off + j)
            } else {
                format!("_r.f32[{}]=n_h2fq(_a.u16[{}]);", j, off + j)
            }
        })
        .collect();
    finish(&[("a", a.1)], "{0}", &body, 128, d.1)
}

fn lift_addlp(ins: &Insn, m: &str, ops: &[Operand]) -> String {
    let d = vinfo(ins, &ops[0]);
    let a = vinfo(ins, &ops[1]);
    let (t, acc) = ADDLP
        .iter()
        .find(|(k, _, _)| *k == m)
        .map(|(_, t, a)| (*t, *a))
        .unwrap();
    let ed = d.2;
    let es = a.2;
    let mut body = Vec::new();
    for j in 0..d.3 {
        let prefix = if acc {
            format!("(uint64_t){}+", el("_d", ed, j, "u"))
        } else {
            String::new()
        };
        body.push(format!(
            "_r.u{}[{}]={}(uint64_t){}+(uint64_t){};",
            ed,
            j,
            prefix,
            el("_a", es, 2 * j, t),
            el("_a", es, 2 * j + 1, t)
        ));
    }
    finish(&[("a", a.1), ("d", d.1)], "{0}", &body, wbits(&d), d.1)
}

fn perm_map(m: &str, n: usize, imm: usize) -> Vec<(&'static str, usize)> {
    let mut cat: Vec<(&'static str, usize)> = Vec::new();
    for k in 0..n {
        cat.push(("a", k));
    }
    for k in 0..n {
        cat.push(("b", k));
    }
    let h = n / 2;
    let pick = |j: usize| -> usize {
        match m {
            "zip1" => (j % 2) * n + j / 2,
            "zip2" => (j % 2) * n + h + j / 2,
            "uzp1" => 2 * j,
            "uzp2" => 2 * j + 1,
            "trn1" => (j % 2) * n + j - j % 2,
            "trn2" => (j % 2) * n + j - j % 2 + 1,
            _ => imm + j,
        }
    };
    (0..n).map(|j| cat[pick(j)]).collect()
}

fn lift_perm(ins: &Insn, m: &str, ops: &[Operand]) -> String {
    let d = vinfo(ins, &ops[0]);
    let a = vinfo(ins, &ops[1]);
    let (b, _) = third_op(ins, ops, 2);
    let (e, n): (u32, usize) = if m == "ext" {
        (8, (wbits(&d) / 8) as usize)
    } else {
        (d.2, d.3 as usize)
    };
    let src: Vec<(&'static str, usize)> = if m.starts_with("rev") {
        let k: u32 = m[3..].parse().unwrap();
        let k = k / e;
        if k < 2 {
            notimpl(format!("neon:{}.{}", m, e));
        }
        (0..n).map(|j| ("a", j ^ (k as usize - 1))).collect()
    } else {
        let imm = if m == "ext" { ops[3].imm as usize } else { 0 };
        perm_map(m, n, imm)
    };
    let body: Vec<String> = src
        .iter()
        .enumerate()
        .map(|(j, (s, k))| format!("_r.u{}[{}]=_{}.u{}[{}];", e, j, s, e, k))
        .collect();
    let mut srcs: Vec<(&'static str, u32)> = vec![("a", a.1)];
    if b.is_some() {
        srcs.push(("b", b.unwrap().1));
    }
    finish(&srcs, "{0}", &body, wbits(&d), d.1)
}

fn lift_tbl(ins: &Insn, m: &str, ops: &[Operand]) -> String {
    let regs: Vec<VInfo> = ops.iter().map(|o| vinfo(ins, o)).collect();
    let d = regs[0];
    let tabs = &regs[1..regs.len() - 1];
    let x = regs[regs.len() - 1];
    let nb = wbits(&d) / 8;
    format!(
        "{{ V128 _t[{}]={{{}}}; V128 _x=c->V[{}]; V128 _r={}; for(int _j=0;_j<{};_j++){{ unsigned _k=_x.u8[_j]; if(_k<{}) _r.u8[_j]=_t[_k>>4].u8[_k&15]; }} {} c->V[{}]=_r; }}",
        tabs.len(),
        tabs.iter().map(|t| format!("c->V[{}]", t.1)).collect::<Vec<_>>().join(","),
        x.1,
        if m == "tbx" { format!("c->V[{}]", d.1) } else { "{0}".to_string() },
        nb,
        16 * tabs.len(),
        clear(wbits(&d)),
        d.1
    )
}

fn lift_pairwise(ins: &Insn, m: &str, ops: &[Operand]) -> String {
    let d = vinfo(ins, &ops[0]);
    let a = vinfo(ins, &ops[1]);
    let b = vinfo(ins, &ops[2]);
    let e = d.2;
    let n = d.3;
    if m == "faddp" && e == 16 {
        let mut body: Vec<String> = (0..n / 2)
            .map(|j| format!("_r.u16[{}]=s_fadd16(_a.u16[{}],_a.u16[{}]);", j, 2 * j, 2 * j + 1))
            .collect();
        body.extend((0..n / 2).map(|j| {
            format!(
                "_r.u16[{}]=s_fadd16(_b.u16[{}],_b.u16[{}]);",
                n / 2 + j,
                2 * j,
                2 * j + 1
            )
        }));
        return format!(
            "{{ V128 _a=c->V[{}], _b=c->V[{}], _r={{0}}; {} {} c->V[{}]=_r; }}",
            a.1,
            b.1,
            body.join(" "),
            clear(wbits(&d)),
            d.1
        );
    }
    let mut cat: Vec<(&'static str, u32)> = Vec::new();
    for k in 0..n {
        cat.push(("a", k));
    }
    for k in 0..n {
        cat.push(("b", k));
    }
    let mut body = Vec::new();
    for j in 0..n as usize {
        let (s1, k1) = cat[2 * j];
        let (s2, k2) = cat[2 * j + 1];
        if m == "faddp" {
            body.push(format!(
                "_r.f{}[{}]=n_fadd{}(_{}.f{}[{}],_{}.f{}[{}]);",
                e, j, e, s1, e, k1, s2, e, k2
            ));
        } else {
            body.push(format!(
                "_r.u{}[{}]=_{}.u{}[{}]+_{}.u{}[{}];",
                e, j, s1, e, k1, s2, e, k2
            ));
        }
    }
    finish(&[("a", a.1), ("b", b.1)], "{0}", &body, wbits(&d), d.1)
}

fn lift_reduce(ins: &Insn, m: &str, ops: &[Operand]) -> String {
    let d = vinfo(ins, &ops[0]);
    let a = vinfo(ins, &ops[1]);
    if d.0 == "v" {
        return lift_pairwise(ins, m, ops);
    }
    let e = a.2;
    let n = a.3;
    let ed = d.2;
    if let Some(fr) = get2(FREDUCE, m) {
        if e != 32 && e != 64 {
            notimpl(format!("neon:{}.{}", m, e));
        }
        let mut xs: Vec<String> = (0..n).map(|k| format!("_a.f{}[{}]", e, k)).collect();
        while xs.len() > 1 {
            let mut nx = Vec::new();
            for k in (0..xs.len()).step_by(2) {
                nx.push(format!("n_{}{}({},{})", fr, e, xs[k], xs[k + 1]));
            }
            xs = nx;
        }
        return finish(
            &[("a", a.1)],
            "{0}",
            &[format!("_r.f{}[0]={};", e, xs[0])],
            ed,
            d.1,
        );
    }
    if m == "faddp" {
        if e == 16 {
            return format!(
                "{{ V128 _a=c->V[{}], _r={{0}}; _r.u16[0]=s_fadd16(_a.u16[0],_a.u16[1]); c->V[{}]=_r; }}",
                a.1, d.1
            );
        }
        return finish(
            &[("a", a.1)],
            "{0}",
            &[format!("_r.f{}[0]=n_fadd{}(_a.f{}[0],_a.f{}[1]);", e, e, e, e)],
            ed,
            d.1,
        );
    }
    let signed = matches!(m, "saddlv" | "smaxv" | "sminv");
    let xs: Vec<String> = (0..n)
        .map(|k| el("_a", e, k, if signed { "s" } else { "u" }))
        .collect();
    let cmp = if m.contains("max") { ">" } else { "<" };
    let mut body: Vec<String> = vec![format!(
        "{} _s={};",
        if signed { "int64_t" } else { "uint64_t" },
        xs[0]
    )];
    if m.contains("add") {
        for x in &xs[1..] {
            body.push(format!("_s+={};", x));
        }
    } else {
        for x in &xs[1..] {
            body.push(format!("if({}{}_s) _s={};", x, cmp, x));
        }
    }
    body.push(format!("_r.u{}[0]=_s;", ed));
    finish(&[("a", a.1)], "{0}", &body, ed, d.1)
}

fn lift_dot(ins: &Insn, m: &str, ops: &[Operand]) -> String {
    let d = vinfo(ins, &ops[0]);
    let a = vinfo(ins, &ops[1]);
    let b = vinfo(ins, &ops[2]);
    let t = if m == "sdot" { "s" } else { "u" };
    let mut body = Vec::new();
    for i in 0..d.3 {
        let bi = if b.4 >= 0 { b.4 as u32 } else { i };
        let terms: Vec<String> = (0..4)
            .map(|k| {
                format!(
                    "{}*{}",
                    el("_a", 8, 4 * i + k, t),
                    el("_b", 8, 4 * bi + k, t)
                )
            })
            .collect();
        body.push(format!(
            "_r.u32[{}]=_d.u32[{}]+(uint32_t)({});",
            i,
            i,
            terms.join("+")
        ));
    }
    finish(&[("a", a.1), ("b", b.1), ("d", d.1)], "{0}", &body, wbits(&d), d.1)
}

fn lift_modimm(ins: &Insn, m: &str, ops: &[Operand]) -> String {
    let d = vinfo(ins, &ops[0]);
    let o = &ops[1];
    let e = d.2;
    let n = d.3;
    let vval: u128;
    if o.ty == OP_FP {
        if !matches!(e, 16 | 32 | 64) {
            notimpl(format!("neon:fmov.{}", e));
        }
        vval = match e {
            16 => crate::lift_scalar::f64_to_f16_bits(o.fp) as u128,
            32 => (o.fp as f32).to_bits() as u128,
            64 => o.fp.to_bits() as u128,
            _ => unreachable!(),
        };
    } else {
        let mut v = (o.imm as u64) as u128 & 0xFFFFFFFFFFFFFFFFu128;
        let sa = o.shift_value;
        if o.shift_type == SFT_LSL {
            v <<= sa;
        } else if o.shift_type == SFT_MSL {
            v = (v << sa) | ((1u128 << sa) - 1);
        }
        let raw = if m == "mvni" { !v } else { v };
        vval = raw & ((1u128 << e) - 1);
    }
    let body: Vec<String> = (0..n)
        .map(|j| {
            let s = match m {
                "orr" => format!("_d.u{}[{}]|0x{:x}ULL", e, j, vval),
                "bic" => format!("_d.u{}[{}]&~0x{:x}ULL", e, j, vval),
                _ => format!("0x{:x}ULL", vval),
            };
            format!("_r.u{}[{}]={};", e, j, s)
        })
        .collect();
    finish(&[("d", d.1)], "{0}", &body, wbits(&d), d.1)
}

fn lift_lane(ins: &Insn, m: &str, ops: &[Operand]) -> String {
    let d = vinfo(ins, &ops[0]);
    let s = vinfo(ins, &ops[1]);
    if GPR.contains(&d.0) {
        let val = format!("c->V[{}].u{}[{}]", s.1, s.2, std::cmp::max(s.4, 0));
        let expr = if m == "smov" {
            format!("(uint64_t)(int64_t)(int{}_t){}", s.2, val)
        } else {
            val
        };
        return wr(d.0, d.1, d.2, &expr);
    }
    let src = if GPR.contains(&s.0) {
        rd(s.0, s.1, s.2)
    } else {
        format!("_a.u{}[{}]", s.2, s.4)
    };
    let pre = if GPR.contains(&s.0) {
        String::new()
    } else {
        format!("V128 _a=c->V[{}]; ", s.1)
    };
    if d.0 == "v" && d.4 >= 0 {
        return format!(
            "{{ {}c->V[{}].u{}[{}]=(uint{}_t)({}); }}",
            pre, d.1, d.2, d.4, d.2, src
        );
    }
    if s.0 == "v" && s.4 < 0 {
        return finish(&[("a", s.1)], "_a", &[], wbits(&d), d.1);
    }
    let body: Vec<String> = (0..d.3)
        .map(|j| format!("_r.u{}[{}]=(uint{}_t)({});", d.2, j, d.2, src))
        .collect();
    format!(
        "{{ {}V128 _r={{0}}; {} {} c->V[{}]=_r; }}",
        pre,
        body.join(" "),
        clear(wbits(&d)),
        d.1
    )
}

fn lift_imm_or_elem(ins: &Insn, m: &str, ops: &[Operand]) -> String {
    if ops[1].ty == OP_IMM {
        lift_modimm(ins, m, ops)
    } else {
        lift_elem(ins, m, ops)
    }
}

fn lift_fmov(ins: &Insn, m: &str, ops: &[Operand]) -> String {
    if ops[1].ty == OP_FP {
        lift_modimm(ins, m, ops)
    } else {
        lift_lane(ins, m, ops)
    }
}

fn lift_mem(ins: &Insn, m: &str, ops: &[Operand]) -> String {
    let mi = ops
        .iter()
        .position(|o| o.ty == OP_MEM)
        .unwrap_or_else(|| shape("no mem operand"));
    let vl: Vec<VInfo> = ops[..mi].iter().map(|o| vinfo(ins, o)).collect();
    let (bk, bi, _) = reg_parts(ins.reg_name(ops[mi].mem.base));
    let store = m.starts_with("st");
    let rep = m.ends_with('r');
    let nst: u32 = m[2..3].parse().unwrap();
    let e = vl[0].2;
    let n = vl[0].3;
    let lane = vl.iter().map(|v| v.4).max().unwrap();
    let eb = e / 8;
    let nb = e * n / 8;
    let mut body: Vec<String> = Vec::new();
    let mut size: u32;
    if lane >= 0 || rep {
        for (r, v) in vl.iter().enumerate() {
            let p = format!("*(uint{}_t*)(_ad+{})", e, r as u32 * eb);
            if store {
                body.push(format!("{}=c->V[{}].u{}[{}];", p, v.1, e, lane));
            } else if lane >= 0 {
                body.push(format!("c->V[{}].u{}[{}]={};", v.1, e, lane, p));
            } else {
                body.push(format!(
                    "{{ uint{}_t _v={}; V128 _r={{0}}; for(int _j=0;_j<{};_j++) _r.u{}[_j]=_v; c->V[{}]=_r; }}",
                    e, p, n, e, v.1
                ));
            }
        }
        size = vl.len() as u32 * eb;
    } else if nst == 1 {
        body = vl
            .iter()
            .enumerate()
            .map(|(r, v)| {
                let addr = format!("(_ad+{})", r as u32 * nb);
                if store {
                    simd_store(v.1, nb * 8, &addr)
                } else {
                    simd_load(v.1, nb * 8, &addr)
                }
            })
            .collect();
        size = vl.len() as u32 * nb;
    } else {
        if !store {
            for v in &vl {
                if nb == 8 {
                    body.push(format!("c->V[{}].u64[1]=0;", v.1));
                }
            }
        }
        for j in 0..n {
            for (r, v) in vl.iter().enumerate() {
                let p = format!(
                    "*(uint{}_t*)(_ad+{})",
                    e,
                    (j * nst + r as u32) * eb
                );
                if store {
                    body.push(format!("{}=c->V[{}].u{}[{}];", p, v.1, e, j));
                } else {
                    body.push(format!("c->V[{}].u{}[{}]={};", v.1, e, j, p));
                }
            }
        }
        size = nst * n * eb;
    }
    let post = if ops.len() > mi + 1 {
        Some(&ops[mi + 1])
    } else {
        None
    };
    let mut wb = String::new();
    if ins.writeback {
        let inc = if let Some(p) = post {
            if p.ty == OP_REG {
                let (k, i, _) = reg_parts(ins.reg_name(p.reg));
                rd(k, i, 64)
            } else {
                format!("{}", p.imm)
            }
        } else {
            format!("{}", size)
        };
        wb = wr(bk, bi, 64, &format!("_ad + {}", inc));
    }
    let _ = size;
    format!(
        "{{ uint64_t _ad={}; {} {} }}",
        rd(bk, bi, 64),
        body.join(" "),
        wb
    )
}

fn lift_aes(ins: &Insn, m: &str, ops: &[Operand]) -> String {
    let d = vinfo(ins, &ops[0]);
    let a = vinfo(ins, &ops[1]);
    let op = AES_OP
        .iter()
        .find(|(k, _)| *k == m)
        .map(|(_, v)| *v)
        .unwrap();
    format!(
        "c->V[{}]=n_aes(c->V[{}], c->V[{}], {});",
        d.1,
        if op < 2 { d.1 } else { a.1 },
        a.1,
        op
    )
}

fn lift_pmull(ins: &Insn, m: &str, ops: &[Operand]) -> String {
    let d = vinfo(ins, &ops[0]);
    let a = vinfo(ins, &ops[1]);
    let b = vinfo(ins, &ops[2]);
    let hi = m == "pmull2";
    if d.2 == 128 {
        return format!(
            "{{ V128 _a=c->V[{}], _b=c->V[{}]; c->V[{}]=n_pmull64(_a.u64[{}], _b.u64[{}]); }}",
            a.1,
            b.1,
            d.1,
            if hi { 1 } else { 0 },
            if hi { 1 } else { 0 }
        );
    }
    let body: Vec<String> = (0..8)
        .map(|j| {
            let off = if hi { 8 } else { 0 };
            format!(
                "_r.u16[{}]=(uint16_t)n_clmul8(_a.u8[{}],_b.u8[{}]);",
                j,
                off + j,
                off + j
            )
        })
        .collect();
    finish(&[("a", a.1), ("b", b.1)], "{0}", &body, 128, d.1)
}

fn lift_crypto(ins: &Insn, m: &str, ops: &[Operand]) -> String {
    let r: Vec<u32> = ops
        .iter()
        .filter(|o| o.ty == OP_REG)
        .map(|o| reg_parts(ins.reg_name(o.reg)).1)
        .collect();
    let mut v: Vec<String> = r.iter().map(|k| format!("c->V[{}]", k)).collect();
    v.push(String::new());
    v.push(String::new());
    let call_t = get2(CRYPTO, m).unwrap_or_else(|| notimpl(format!("crypto {}", m)));
    let last = ops.last().unwrap();
    let mut kv: HashMap<&'static str, String> = HashMap::new();
    kv.insert("d", v[0].clone());
    kv.insert("n", v[1].clone());
    kv.insert("m", v[2].clone());
    kv.insert("a", v[3].clone());
    kv.insert("ns", format!("{}.u32[0]", v[1]));
    kv.insert("i", std::cmp::max(last.vector_index, 0).to_string());
    kv.insert(
        "imm",
        (if m == "xar" { last.imm } else { 0 }).to_string(),
    );
    let call = tfmt(call_t, &kv);
    format!("{{ V128 _r={}; c->V[{}]=_r; }}", call, r[0])
}

fn dispatch_handler(m: &str) -> Option<&'static str> {
    if m == "orr" || m == "bic" {
        return Some("imm_or_elem");
    }
    if elem_get(m).is_some() {
        return Some("elem");
    }
    if get2(LONG, m).is_some()
        || (m.ends_with('2') && get2(LONG, &m[..m.len() - 1]).is_some())
    {
        return Some("long");
    }
    if narrow_get(m).is_some()
        || (m.ends_with('2') && narrow_get(&m[..m.len() - 1]).is_some())
        || (m.ends_with('2') && &m[..m.len() - 1] == "fcvtn")
        || m == "fcvtn"
    {
        return Some("narrow");
    }
    if m == "fcvtl" || m == "fcvtl2" {
        return Some("fcvtl");
    }
    if matches!(
        m,
        "zip1" | "zip2" | "uzp1" | "uzp2" | "trn1" | "trn2" | "ext" | "rev16" | "rev32" | "rev64"
    ) {
        return Some("perm");
    }
    if m == "tbl" || m == "tbx" {
        return Some("tbl");
    }
    if m == "addp" || m == "faddp" {
        return Some("reduce");
    }
    if matches!(
        m,
        "addv" | "uaddlv" | "saddlv" | "umaxv" | "uminv" | "smaxv" | "sminv"
    ) {
        return Some("reduce");
    }
    if m == "udot" || m == "sdot" {
        return Some("dot");
    }
    if m == "movi" || m == "mvni" {
        return Some("modimm");
    }
    if m == "fmov" {
        return Some("fmov");
    }
    if matches!(m, "dup" | "mov" | "ins" | "umov" | "smov") {
        return Some("lane");
    }
    if matches!(
        m,
        "ld1" | "ld2" | "ld3" | "ld4" | "ld1r" | "ld2r" | "ld3r" | "ld4r" | "st1" | "st2" | "st3"
            | "st4"
    ) {
        return Some("mem");
    }
    if AES_OP.iter().any(|(k, _)| *k == m) {
        return Some("aes");
    }
    if m == "pmull" || m == "pmull2" {
        return Some("pmull");
    }
    if ADDLP.iter().any(|(k, _, _)| *k == m) {
        return Some("addlp");
    }
    if get2(FREDUCE, m).is_some() {
        return Some("reduce");
    }
    if get2(CRYPTO, m).is_some() {
        return Some("crypto");
    }
    None
}

pub fn is_mnemonic(m: &str) -> bool {
    dispatch_handler(m).is_some()
}

pub fn mnemonics() -> Vec<&'static str> {
    // Not used for membership by hot code (is_mnemonic); kept for callers needing a list.
    let _ = OnceLock::<()>::new();
    vec![]
}

pub fn scalar_form(ins: &Insn, m: &str) -> bool {
    if SCALAR.contains(&m) || get2(CRYPTO, m).is_some() {
        return true;
    }
    if HALF_F32.contains(&m) && !ins.operands.is_empty() {
        let rn = ins.reg_name(ins.operands[0].reg);
        if rn.starts_with('h') {
            return true;
        }
    }
    false
}

pub fn lift_neon(ins: &Insn, m: &str, ops: &[Operand]) -> String {
    let h = match dispatch_handler(m) {
        Some(h) => h,
        None => notimpl(format!("neon:{}", m)),
    };
    match h {
        "imm_or_elem" => lift_imm_or_elem(ins, m, ops),
        "elem" => lift_elem(ins, m, ops),
        "long" => lift_long(ins, m, ops),
        "narrow" => lift_narrow(ins, m, ops),
        "fcvtl" => lift_fcvtl(ins, m, ops),
        "perm" => lift_perm(ins, m, ops),
        "tbl" => lift_tbl(ins, m, ops),
        "reduce" => lift_reduce(ins, m, ops),
        "dot" => lift_dot(ins, m, ops),
        "modimm" => lift_modimm(ins, m, ops),
        "fmov" => lift_fmov(ins, m, ops),
        "lane" => lift_lane(ins, m, ops),
        "mem" => lift_mem(ins, m, ops),
        "aes" => lift_aes(ins, m, ops),
        "pmull" => lift_pmull(ins, m, ops),
        "addlp" => lift_addlp(ins, m, ops),
        "crypto" => lift_crypto(ins, m, ops),
        _ => notimpl(format!("neon:{}", m)),
    }
}
