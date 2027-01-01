// Scalar (non-vector) AArch64 families for the recompiler — Rust port of sbt/lift_scalar.py.

use crate::a64::*;
use crate::cgen::{cc_expr, mem_addr, rd, reg_parts, wr};
use crate::err::notimpl;
use regex::Regex;
use std::collections::HashSet;
use std::sync::OnceLock;

pub const C_HELPERS: &str = include_str!("c_helpers_scalar.txt");

pub const LSE_OPS: &[&str] = &[
    "ldadd", "ldclr", "ldset", "ldeor", "ldsmax", "ldsmin", "ldumax", "ldumin", "swp", "cas",
    "stadd", "stclr", "stset", "steor", "stsmax", "stsmin", "stumax", "stumin",
];
pub const ORDERS: &[&str] = &["", "a", "l", "al"];
pub const SIZES: &[&str] = &["", "b", "h"];

fn lse_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(&format!("^({})(al|a|l)?(b|h)?$", LSE_OPS.join("|"))).unwrap()
    })
}
fn ord_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"^(ldar|ldapr|stlr|ldapur|stlur)(b|h)?$").unwrap())
}
fn casp_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"^casp(al|a|l)?$").unwrap())
}
fn excl_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"^(ld|st)(a|l)?x(r|p)(b|h)?$").unwrap())
}

fn rmw_order(o: &str) -> &'static str {
    match o {
        "" => "__ATOMIC_RELAXED",
        "a" => "__ATOMIC_ACQUIRE",
        "l" => "__ATOMIC_RELEASE",
        "al" => "__ATOMIC_SEQ_CST",
        _ => panic!("order {}", o),
    }
}
fn cas_fail(o: &str) -> &'static str {
    match o {
        "" => "__ATOMIC_RELAXED",
        "a" => "__ATOMIC_ACQUIRE",
        "l" => "__ATOMIC_RELAXED",
        "al" => "__ATOMIC_SEQ_CST",
        _ => panic!("order {}", o),
    }
}
fn rmw_fn(base: &str) -> &'static str {
    match base {
        "ldadd" => "__atomic_fetch_add",
        "ldclr" => "__atomic_fetch_and",
        "ldset" => "__atomic_fetch_or",
        "ldeor" => "__atomic_fetch_xor",
        "swp" => "__atomic_exchange_n",
        "ldsmax" => "__atomic_fetch_max",
        "ldsmin" => "__atomic_fetch_min",
        "ldumax" => "__atomic_fetch_max",
        "ldumin" => "__atomic_fetch_min",
        _ => panic!("rmw {}", base),
    }
}

pub const FP_UNARY: &[&str] = &["fabs", "fneg", "fsqrt", "frinta", "frintm", "frintp", "fcvt"];
pub const FP_BINARY: &[&str] = &["fadd", "fsub", "fmul", "fdiv", "fnmul", "fabd", "fmaxnm", "fminnm"];

fn fp_fma(m: &str) -> Option<(bool, bool)> {
    match m {
        "fmadd" => Some((false, false)),
        "fmsub" => Some((false, true)),
        "fnmadd" => Some((true, true)),
        "fnmsub" => Some((true, false)),
        _ => None,
    }
}

fn fp_toint(m: &str) -> Option<(i32, i32)> {
    Some(match m {
        "fcvtas" => (0, 0),
        "fcvtau" => (0, 1),
        "fcvtns" => (4, 0),
        "fcvtnu" => (4, 1),
        "fcvtms" => (1, 0),
        "fcvtmu" => (1, 1),
        "fcvtps" => (2, 0),
        "fcvtpu" => (2, 1),
        "fcvtzs" => (3, 0),
        "fcvtzu" => (3, 1),
        _ => return None,
    })
}

fn frint_mode(m: &str) -> Option<i32> {
    match m {
        "frinta" => Some(0),
        "frintm" => Some(1),
        "frintp" => Some(2),
        _ => None,
    }
}

fn crc_param(m: &str) -> Option<(u32, u32)> {
    Some(match m {
        "crc32b" => (0xEDB88320, 1),
        "crc32h" => (0xEDB88320, 2),
        "crc32w" => (0xEDB88320, 4),
        "crc32x" => (0xEDB88320, 8),
        "crc32cb" => (0x82F63B78, 1),
        "crc32ch" => (0x82F63B78, 2),
        "crc32cw" => (0x82F63B78, 4),
        "crc32cx" => (0x82F63B78, 8),
        _ => return None,
    })
}

fn is_excl(m: &str) -> bool {
    static S: OnceLock<HashSet<&'static str>> = OnceLock::new();
    let s = S.get_or_init(|| {
        let mut s = HashSet::new();
        s.insert("clrex");
        for o in ["", "a"] {
            for f in ["r", "p"] {
                let zs: &[&str] = if f == "r" { SIZES } else { &[""] };
                for z in zs {
                    s.insert(Box::leak(format!("ld{}x{}{}", o, f, z).into_boxed_str()));
                }
            }
        }
        for o in ["", "l"] {
            for f in ["r", "p"] {
                let zs: &[&str] = if f == "r" { SIZES } else { &[""] };
                for z in zs {
                    s.insert(Box::leak(format!("st{}x{}{}", o, f, z).into_boxed_str()));
                }
            }
        }
        s
    });
    s.contains(m)
}

pub fn mnemonics() -> &'static HashSet<&'static str> {
    static M: OnceLock<HashSet<&'static str>> = OnceLock::new();
    M.get_or_init(|| {
        let mut s: HashSet<&'static str> = HashSet::new();
        for x in [
            "brk", "ccmp", "ccmn", "ngc", "ngcs", "smnegl", "umnegl", "fmov", "fcsel", "fccmp",
            "fccmpe", "mrs", "msr",
        ] {
            s.insert(x);
        }
        for x in FP_UNARY {
            s.insert(x);
        }
        for x in FP_BINARY {
            s.insert(x);
        }
        for x in ["fmadd", "fmsub", "fnmadd", "fnmsub"] {
            s.insert(x);
        }
        for x in [
            "fcvtas", "fcvtau", "fcvtns", "fcvtnu", "fcvtms", "fcvtmu", "fcvtps", "fcvtpu",
            "fcvtzs", "fcvtzu",
        ] {
            s.insert(x);
        }
        for op in LSE_OPS {
            for o in ORDERS {
                for z in SIZES {
                    if !(op.starts_with("st") && (*o == "a" || *o == "al")) {
                        // LSE_CLAIM is a set of owned strings; these lookups use &str; we leak small strings
                        // via Box::leak because the set lives for the process lifetime.
                        let nm = format!("{}{}{}", op, o, z);
                        s.insert(Box::leak(nm.into_boxed_str()));
                    }
                }
            }
        }
        for &(name, _) in &[
            ("crc32b", 0),
            ("crc32h", 0),
            ("crc32w", 0),
            ("crc32x", 0),
            ("crc32cb", 0),
            ("crc32ch", 0),
            ("crc32cw", 0),
            ("crc32cx", 0),
        ] {
            s.insert(name);
        }
        for o in ORDERS {
            s.insert(Box::leak(format!("casp{}", o).into_boxed_str()));
        }
        for b in ["ldar", "ldapr", "stlr", "ldapur", "stlur"] {
            for z in SIZES {
                s.insert(Box::leak(format!("{}{}", b, z).into_boxed_str()));
            }
        }
        // EXCL set
        s.insert("clrex");
        for o in ["", "a"] {
            for f in ["r", "p"] {
                let zs: &[&str] = if f == "r" { SIZES } else { &[""] };
                for z in zs {
                    s.insert(Box::leak(format!("ld{}x{}{}", o, f, z).into_boxed_str()));
                }
            }
        }
        for o in ["", "l"] {
            for f in ["r", "p"] {
                let zs: &[&str] = if f == "r" { SIZES } else { &[""] };
                for z in zs {
                    s.insert(Box::leak(format!("st{}x{}{}", o, f, z).into_boxed_str()));
                }
            }
        }
        s
    })
}

fn uint_ctype(w: u32) -> String {
    match w {
        8 => "uint8_t".into(),
        16 => "uint16_t".into(),
        32 => "uint32_t".into(),
        64 => "uint64_t".into(),
        128 => "unsigned __int128".into(),
        _ => panic!("uint {}", w),
    }
}

fn sign_const(w: u32) -> &'static str {
    match w {
        16 => "0x8000u",
        32 => "0x80000000u",
        64 => "0x8000000000000000ULL",
        _ => panic!("sign {}", w),
    }
}

fn mask_w(w: u32) -> u64 {
    if w >= 64 {
        u64::MAX
    } else {
        (1u64 << w) - 1
    }
}

fn hex_lower(v: u64) -> String {
    format!("{:x}", v)
}

pub fn py_repr_float(f: f64) -> String {
    if f.is_nan() {
        return "nan".into();
    }
    if f.is_infinite() {
        return if f > 0.0 { "inf".into() } else { "-inf".into() };
    }
    if f == 0.0 {
        return if f.is_sign_negative() { "-0.0".into() } else { "0.0".into() };
    }
    let neg = f < 0.0;
    let a = f.abs();
    // Rust {:e} gives shortest round-trip mantissa with exponent, e.g. 9.223372036854776e18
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
                format!(
                    "{}{}.{}",
                    sign,
                    &digits[..int_len],
                    &digits[int_len..]
                )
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

pub fn f64_to_f16_bits(x: f64) -> u16 {
    let bits = x.to_bits();
    let sign = ((bits >> 63) & 1) as u16;
    let exp = ((bits >> 52) & 0x7ff) as i32;
    let frac = bits & 0xfffffffffffff;
    if exp == 0x7ff {
        if frac != 0 {
            return (sign << 15) | 0x7e00 | (((frac >> 42) & 0x1ff) as u16);
        }
        return (sign << 15) | 0x7c00;
    }
    if exp == 0 {
        return sign << 15;
    }
    let e = exp - 1023;
    if e > 15 {
        return (sign << 15) | 0x7c00;
    }
    if e >= -14 {
        let mut mant = (frac >> 42) as u32; // 10 fractional bits
        let rem = frac & ((1u64 << 42) - 1);
        let half = 1u64 << 41;
        if rem > half || (rem == half && (mant & 1) != 0) {
            mant += 1;
        }
        let mut he = e + 15;
        if mant >= 0x400 {
            mant = 0;
            he += 1;
        }
        if he >= 0x1f {
            return (sign << 15) | 0x7c00;
        }
        return (sign << 15) | (((he as u16) << 10) | (mant as u16 & 0x3ff));
    }
    // subnormal: value = (1.frac) * 2^e; unit = 2^-24
    if e < -25 {
        return sign << 15;
    }
    let m = frac | (1u64 << 52);
    let shift = (28 - e) as u32; // e in [-25, -15] => shift in [43, 53]
    let mut r = (m >> shift) as u32;
    let rem = m & ((1u64 << shift) - 1);
    let half = 1u64 << (shift - 1);
    if rem > half || (rem == half && (r & 1) != 0) {
        r += 1;
    }
    if r >= 0x400 {
        r = 0x400;
    }
    (sign << 15) | (r as u16 & 0x7fff)
}

// register access
fn vreg(ins: &Insn, o: &Operand) -> (&'static str, u32, u32) {
    let (k, i, w) = reg_parts(ins.reg_name(o.reg));
    if !matches!(k, "h" | "s" | "d") {
        notimpl(format!("scalar fp reg {}", ins.reg_name(o.reg)));
    }
    (k, i, w)
}

fn vget(idx: u32, w: u32) -> String {
    let fld = match w {
        16 => "u16[0]",
        32 => "u32[0]",
        64 => "u64[0]",
        _ => panic!("vget width"),
    };
    format!("c->V[{}].{}", idx, fld)
}

fn vput(idx: u32, w: u32, val: &str) -> String {
    let cast = match w {
        16 => "(uint64_t)(uint16_t)",
        32 => "(uint64_t)(uint32_t)",
        _ => "(uint64_t)",
    };
    format!(
        "c->V[{}].u64[0]={}({}); c->V[{}].u64[1]=0;",
        idx, cast, val, idx
    )
}

fn ireg(ins: &Insn, o: &Operand) -> (&'static str, u32, u32) {
    reg_parts(ins.reg_name(o.reg))
}

fn set_nzcv(nzcv: i64) -> String {
    format!(
        "c->NF={}; c->ZF={}; c->CF={}; c->VF={};",
        (nzcv >> 3) & 1,
        (nzcv >> 2) & 1,
        (nzcv >> 1) & 1,
        nzcv & 1
    )
}

// integer families
fn lift_ccmp(ins: &Insn, m: &str, ops: &[Operand]) -> String {
    let (k, i, w) = ireg(ins, &ops[0]);
    let mask = mask_w(w);
    let b = if ops[1].ty == OP_IMM {
        format!("0x{}ULL", hex_lower((ops[1].imm as u64) & mask))
    } else {
        let (k2, i2, _) = ireg(ins, &ops[1]);
        rd(k2, i2, w)
    };
    let (bb, ci) = if m == "ccmp" {
        (format!("(~(uint64_t)({}))", b), "1")
    } else {
        (format!("(uint64_t)({})", b), "0")
    };
    format!(
        "if {} {{ flags_add(c, {}, (uint64_t)({}) & 0x{}ULL, {} & 0x{}ULL, {}); }} else {{ {} }}",
        cc_expr(ins.cc),
        w,
        rd(k, i, w),
        hex_lower(mask),
        bb,
        hex_lower(mask),
        ci,
        set_nzcv(ops[2].imm)
    )
}

fn lift_ngc(ins: &Insn, m: &str, ops: &[Operand]) -> String {
    let (dk, di, w) = ireg(ins, &ops[0]);
    let (sk, si, _) = ireg(ins, &ops[1]);
    let mask = mask_w(w);
    let mut out = vec![format!(
        "{{ uint64_t _b=(~(uint64_t)({})) & 0x{}ULL, _ci=c->CF; uint64_t _r=(_b + _ci) & 0x{}ULL;",
        rd(sk, si, w),
        hex_lower(mask),
        hex_lower(mask)
    )];
    if m == "ngcs" {
        out.push(format!("flags_add(c, {}, 0, _b, _ci);", w));
    }
    out.push(format!("{} }}", wr(dk, di, w, "_r")));
    out.join(" ")
}

fn lift_mnegl(ins: &Insn, m: &str, ops: &[Operand]) -> String {
    let (dk, di, _) = ireg(ins, &ops[0]);
    let (ak, ai, _) = ireg(ins, &ops[1]);
    let (bk, bi, _) = ireg(ins, &ops[2]);
    let (ct, st) = if m == "smnegl" {
        ("int64_t", "int32_t")
    } else {
        ("uint64_t", "uint32_t")
    };
    wr(
        dk,
        di,
        64,
        &format!(
            "(uint64_t)0 - (uint64_t)(({})({})({}) * ({})({})({}))",
            ct,
            st,
            rd(ak, ai, 32),
            ct,
            st,
            rd(bk, bi, 32)
        ),
    )
}

// atomics and ordering
fn lift_lse(ins: &Insn, m: &str, ops: &[Operand]) -> String {
    let caps = lse_re().captures(m).expect("lse_re");
    let op = caps.get(1).unwrap().as_str();
    let order = caps.get(2).map(|x| x.as_str()).unwrap_or("");
    let size = caps.get(3).map(|x| x.as_str());
    let w = match size {
        Some("b") => 8,
        Some("h") => 16,
        _ => ireg(ins, &ops[0]).2,
    };
    let ct = format!("uint{}_t", w);
    let rw = if w == 64 { 64 } else { 32 };
    let (sk, si, _) = ireg(ins, &ops[0]);
    let addr = mem_addr(ins, ops.last().unwrap(), None).0;
    let rs = format!("({})({})", ct, rd(sk, si, rw));
    if op == "cas" {
        let (tk, ti, _) = ireg(ins, &ops[1]);
        return format!(
            "{{ {} _e={}; __atomic_compare_exchange_n(({}*)({}), &_e, ({})({}), 0, {}, {}); {} }}",
            ct,
            rs,
            ct,
            addr,
            ct,
            rd(tk, ti, rw),
            rmw_order(order),
            cas_fail(order),
            wr(sk, si, rw, "_e")
        );
    }
    let base = if op.starts_with("st") {
        format!("ld{}", &op[2..])
    } else {
        op.to_string()
    };
    let at = if base == "ldsmax" || base == "ldsmin" {
        format!("int{}_t", w)
    } else {
        ct.clone()
    };
    let val = if base == "ldclr" {
        format!("({})~{}", ct, rs)
    } else {
        format!("({}){}", at, rs)
    };
    let call = format!(
        "({}){}(({}*)({}), {}, {})",
        ct,
        rmw_fn(&base),
        at,
        addr,
        val,
        rmw_order(order)
    );
    if op.starts_with("st") {
        return format!("(void){};", call);
    }
    let (tk, ti, _) = ireg(ins, &ops[1]);
    format!("{{ {} _o={}; {} }}", ct, call, wr(tk, ti, rw, "_o"))
}

fn lift_casp(ins: &Insn, m: &str, ops: &[Operand]) -> String {
    let caps = casp_re().captures(m).expect("casp_re");
    let order = caps.get(1).map(|x| x.as_str()).unwrap_or("");
    let (sk, si, w) = ireg(ins, &ops[0]);
    let (s2k, s2i, _) = ireg(ins, &ops[1]);
    let (tk, ti, _) = ireg(ins, &ops[2]);
    let (t2k, t2i, _) = ireg(ins, &ops[3]);
    let (ct, sh) = if w == 64 {
        ("unsigned __int128", 64)
    } else {
        ("uint64_t", 32)
    };
    let pair = |k1: &str, i1: u32, k2: &str, i2: u32| {
        format!(
            "(({})({})<<{}|({})({}))",
            ct,
            rd(k2, i2, w),
            sh,
            ct,
            rd(k1, i1, w)
        )
    };
    let addr = mem_addr(ins, &ops[4], None).0;
    format!(
        "{{ {} _e={}, _n={}; __atomic_compare_exchange_n(({}*)({}), &_e, _n, 0, {}, {}); {} {} }}",
        ct,
        pair(sk, si, s2k, s2i),
        pair(tk, ti, t2k, t2i),
        ct,
        addr,
        rmw_order(order),
        cas_fail(order),
        wr(sk, si, w, "(uint64_t)_e"),
        wr(s2k, s2i, w, &format!("(uint64_t)(_e>>{})", sh))
    )
}

fn lift_excl(ins: &Insn, m: &str, ops: &[Operand]) -> String {
    if m == "clrex" {
        return "s_xa=~0ULL;".to_string();
    }
    let caps = excl_re().captures(m).expect("excl_re");
    let kind = caps.get(1).unwrap().as_str();
    let order = caps.get(2).map(|x| x.as_str()).unwrap_or("");
    let _form = caps.get(3).unwrap().as_str();
    let size = caps.get(4).map(|x| x.as_str());
    let regs: Vec<(&'static str, u32, u32)> = ops[..ops.len() - 1]
        .iter()
        .map(|o| ireg(ins, o))
        .collect();
    let data: Vec<_> = if kind == "ld" {
        regs.clone()
    } else {
        regs[1..].to_vec()
    };
    let w: u32 = match size {
        Some("b") => 8,
        Some("h") => 16,
        _ => data[0].2,
    };
    let ct = uint_ctype(w * data.len() as u32);
    let rw = if w == 64 { 64 } else { 32 };
    let mask_v = if w >= 64 { u64::MAX } else { (1u64 << w) - 1 };
    let mask = format!("0x{}ULL", hex_lower(mask_v));
    let mo = if !order.is_empty() {
        "__ATOMIC_SEQ_CST"
    } else {
        "__ATOMIC_RELAXED"
    };
    let head = format!("{{ uint64_t _a={};", mem_addr(ins, ops.last().unwrap(), None).0);
    if kind == "ld" {
        let outs: Vec<String> = data
            .iter()
            .enumerate()
            .map(|(j, (k, i, _w))| {
                wr(
                    k,
                    *i,
                    rw,
                    &format!("(uint64_t)(_v>>{})&{}", w * j as u32, mask),
                )
            })
            .collect();
        return format!(
            "{} {} _v=__atomic_load_n(({}*)_a, {}); s_xa=_a; s_xv=(unsigned __int128)_v; {} }}",
            head,
            ct,
            ct,
            mo,
            outs.join(" ")
        );
    }
    let new = data
        .iter()
        .enumerate()
        .map(|(j, (k, i, _w))| {
            format!(
                "(({})({}({})&{})<<{})",
                ct,
                "(uint64_t)",
                rd(k, *i, rw),
                mask,
                w * j as u32
            )
        })
        .collect::<Vec<_>>()
        .join("|");
    let (sk, si, _) = regs[0];
    format!(
        "{} {} _e=({})s_xv, _n={}; int _f=s_xa!=_a || !__atomic_compare_exchange_n(({}*)_a, &_e, _n, 0, {}, __ATOMIC_RELAXED); s_xa=~0ULL; {} }}",
        head,
        ct,
        ct,
        new,
        ct,
        mo,
        wr(sk, si, 32, "(uint64_t)_f")
    )
}

fn lift_crc(ins: &Insn, m: &str, ops: &[Operand]) -> String {
    let (poly, nb) = crc_param(m).unwrap();
    let (dk, di, _) = ireg(ins, &ops[0]);
    let (ak, ai, _) = ireg(ins, &ops[1]);
    let (bk, bi, bw) = ireg(ins, &ops[2]);
    wr(
        dk,
        di,
        32,
        &format!(
            "s_crc({}, (uint{}_t){}, {}, 0x{:x}u)",
            rd(ak, ai, 32),
            8 * nb,
            rd(bk, bi, bw),
            nb,
            poly
        ),
    )
}

fn lift_sysreg(ins: &Insn, m: &str, ops: &[Operand]) -> String {
    let regs: Vec<_> = ops
        .iter()
        .filter(|o| o.ty == OP_REG)
        .map(|o| ireg(ins, o))
        .collect();
    let compact: String = ins.op_str.chars().filter(|c| *c != ' ').collect();
    let parts: Vec<&str> = compact.split(',').collect();
    let name = if m == "mrs" {
        parts.get(1).copied().unwrap_or("")
    } else {
        parts.first().copied().unwrap_or("")
    };
    let (k, i, _) = regs[0];
    if name == "nzcv" && m == "mrs" {
        return wr(
            k,
            i,
            64,
            "((uint64_t)c->NF<<31)|((uint64_t)c->ZF<<30)|((uint64_t)c->CF<<29)|((uint64_t)c->VF<<28)",
        );
    }
    if name == "nzcv" {
        return format!(
            "{{ uint64_t _v={}; c->NF=(_v>>31)&1; c->ZF=(_v>>30)&1; c->CF=(_v>>29)&1; c->VF=(_v>>28)&1; }}",
            rd(k, i, 64)
        );
    }
    if (name == "rndr" || name == "rndrrs") && m == "mrs" {
        return format!(
            "{{ uint64_t _v; int _ok=s_rdrand(&_v); {} c->NF=0; c->ZF=!_ok; c->CF=0; c->VF=0; }}",
            wr(k, i, 64, "_v")
        );
    }
    if (name == "cntpct_el0" || name == "cntvct_el0") && m == "mrs" {
        return wr(k, i, 64, "s_cntpct()");
    }
    notimpl(format!("sysreg {} {}", m, name))
}

fn lift_ordered(ins: &Insn, m: &str, ops: &[Operand]) -> String {
    let caps = ord_re().captures(m).expect("ord_re");
    let op = caps.get(1).unwrap().as_str();
    let size = caps.get(2).map(|x| x.as_str());
    let (k, i, rw) = ireg(ins, &ops[0]);
    let w = match size {
        Some("b") => 8,
        Some("h") => 16,
        _ => rw,
    };
    let ct = format!("uint{}_t", w);
    let addr = mem_addr(ins, &ops[1], None).0;
    if op == "stlr" || op == "stlur" {
        return format!(
            "__atomic_store_n(({}*)({}), ({})({}), __ATOMIC_SEQ_CST);",
            ct,
            addr,
            ct,
            rd(k, i, rw)
        );
    }
    let order = if op == "ldar" {
        "__ATOMIC_SEQ_CST"
    } else {
        "__ATOMIC_ACQUIRE"
    };
    wr(
        k,
        i,
        rw,
        &format!("__atomic_load_n(({}*)({}), {})", ct, addr, order),
    )
}

// scalar floating point
fn lift_fmov(ins: &Insn, ops: &[Operand]) -> String {
    let (dk, di, dw) = reg_parts(ins.reg_name(ops[0].reg));
    if ops[1].ty == OP_FP {
        if !matches!(dk, "h" | "s" | "d") {
            notimpl(format!("fmov imm to {}", dk));
        }
        let bits: u64 = match dw {
            16 => f64_to_f16_bits(ops[1].fp) as u64,
            32 => (ops[1].fp as f32).to_bits() as u64,
            64 => ops[1].fp.to_bits(),
            _ => panic!("fmov imm width"),
        };
        return vput(di, dw, &format!("0x{}ULL", hex_lower(bits)));
    }
    let (sk, si, sw) = reg_parts(ins.reg_name(ops[1].reg));
    if (dk == "h" || sk == "h") && matches!(dk, "h" | "x" | "zr") && matches!(sk, "h" | "x" | "zr") {
        let src = if sk == "h" {
            format!("c->V[{}].u16[0]", si)
        } else {
            format!("(uint16_t){}", rd(sk, si, sw))
        };
        return if dk == "h" {
            vput(di, 16, &src)
        } else {
            wr(dk, di, dw, &format!("(uint64_t){}", src))
        };
    }
    if sw != dw {
        notimpl(format!("fmov width {}<-{}", dw, sw));
    }
    if matches!(dk, "h" | "s" | "d") && matches!(sk, "h" | "s" | "d") {
        return vput(di, dw, &vget(si, sw));
    }
    if matches!(dk, "s" | "d") && matches!(sk, "x" | "zr") {
        return vput(di, dw, &rd(sk, si, sw));
    }
    if matches!(dk, "x" | "zr") && matches!(sk, "s" | "d") {
        return wr(dk, di, dw, &vget(si, sw));
    }
    notimpl(format!("fmov {}<-{}", dk, sk))
}

fn lift_fcmp_cond(ins: &Insn, ops: &[Operand]) -> String {
    let (_, ai, w) = vreg(ins, &ops[0]);
    let (_, bi, bw) = vreg(ins, &ops[1]);
    if bw != w {
        notimpl("fccmp mixed widths");
    }
    let a = format!("s_tf{}({})", w, vget(ai, w));
    let b = format!("s_tf{}({})", w, vget(bi, w));
    format!(
        "if {} {{ double _x={},_y={}; c->NF=(_x<_y); c->ZF=(_x==_y); c->CF=(_x>=_y||_x!=_x||_y!=_y); c->VF=(_x!=_x||_y!=_y); }} else {{ {} }}",
        cc_expr(ins.cc),
        a,
        b,
        set_nzcv(ops[2].imm)
    )
}

fn lift_fp_toint(ins: &Insn, m: &str, ops: &[Operand]) -> String {
    let (dk, di, dw) = ireg(ins, &ops[0]);
    let (_, si, sw) = vreg(ins, &ops[1]);
    let (md, uns) = fp_toint(m).unwrap();
    let scale = if ops.len() == 3 {
        let f = 2f64.powi(ops[2].imm as i32);
        format!(" * {}", py_repr_float(f))
    } else {
        String::new()
    };
    let val = format!(
        "s_f2i((double)s_tf{}({}){}, {}, {}, {})",
        sw,
        vget(si, sw),
        scale,
        md,
        dw,
        uns
    );
    if matches!(dk, "h" | "s" | "d") {
        return vput(di, dw, &val);
    }
    if dk != "x" && dk != "zr" {
        notimpl(format!("{} to {}", m, dk));
    }
    wr(dk, di, dw, &val)
}

fn lift_fcvt_half(ins: &Insn, ops: &[Operand]) -> String {
    let (dk, di, dw) = reg_parts(ins.reg_name(ops[0].reg));
    let (sk, si, sw) = reg_parts(ins.reg_name(ops[1].reg));
    let src = format!("c->V[{}].u{}[0]", si, sw);
    if sk == "h" && dk == "s" {
        return vput(di, 32, &format!("n_bits32(n_h2fq({}))", src));
    }
    if sk == "h" && dk == "d" {
        return vput(di, 64, &format!("n_bits64(n_f32to64(n_h2fq({})))", src));
    }
    let val = if sk == "s" {
        format!("n_f32to16(n_flt32({}))", src)
    } else if sk == "d" {
        format!("s_f64to16({})", src)
    } else {
        notimpl(format!("fcvt {}<-{}", dk, sk));
    };
    if dk != "h" || !(sk == "s" || sk == "d") {
        notimpl(format!("fcvt {}<-{}", dk, sk));
    }
    let _ = dw;
    format!("c->V[{}].u64[0]=(uint64_t){}; c->V[{}].u64[1]=0;", di, val, di)
}

fn lift_fp(ins: &Insn, m: &str, ops: &[Operand]) -> String {
    if m == "fcvt" {
        let has_h = ops[..ops.len().min(2)]
            .iter()
            .any(|o| o.ty == OP_REG && reg_parts(ins.reg_name(o.reg)).0 == "h");
        if has_h {
            return lift_fcvt_half(ins, ops);
        }
    }
    let (_, di, dw) = vreg(ins, &ops[0]);
    let srcs: Vec<(&'static str, u32, u32)> = ops[1..]
        .iter()
        .filter(|o| o.ty == OP_REG)
        .map(|o| vreg(ins, o))
        .collect();
    let (_, ai, aw) = srcs[0];
    let a = vget(ai, aw);
    if m == "fcvt" {
        if dw == 64 && aw == 32 {
            return vput(di, 64, &format!("s_cvt_sd({})", a));
        }
        if dw == 32 && aw == 64 {
            return vput(di, 32, &format!("s_cvt_ds({})", a));
        }
        notimpl(format!("fcvt {}<-{}", dw, aw));
    }
    if srcs.iter().any(|s| s.2 != dw) {
        notimpl(format!("{} mixed widths", m));
    }
    let v: Vec<String> = srcs.iter().map(|s| vget(s.1, dw)).collect();
    let sg = sign_const(dw);
    if m == "fabs" {
        return vput(di, dw, &format!("{} & ~{}", a, sg));
    }
    if m == "fneg" {
        return vput(di, dw, &format!("{} ^ {}", a, sg));
    }
    if m == "fadd" || m == "fsub" || m == "fmul" || m == "fdiv" {
        return vput(di, dw, &format!("s_{}{}({}, {})", m, dw, v[0], v[1]));
    }
    if m == "fsqrt" {
        return vput(di, dw, &format!("s_sqrt{}({})", dw, a));
    }
    if let Some(md) = frint_mode(m) {
        return vput(di, dw, &format!("s_frint{}({}, {})", dw, a, md));
    }
    if m == "fnmul" {
        return vput(di, dw, &format!("s_fmul{}({}, {}) ^ {}", dw, v[0], v[1], sg));
    }
    if m == "fabd" {
        return vput(
            di,
            dw,
            &format!("s_fsub{}({}, {}) & ~{}", dw, v[0], v[1], sg),
        );
    }
    if m == "fmaxnm" || m == "fminnm" {
        return vput(
            di,
            dw,
            &format!(
                "s_maxnm{}({}, {}, {})",
                dw,
                v[0],
                v[1],
                if m == "fminnm" { 1 } else { 0 }
            ),
        );
    }
    if m == "fcsel" {
        return vput(
            di,
            dw,
            &format!("({} ? {} : {})", cc_expr(ins.cc), v[0], v[1]),
        );
    }
    if let Some((nega, negn)) = fp_fma(m) {
        let n = if negn {
            format!("({} ^ {})", v[0], sg)
        } else {
            v[0].clone()
        };
        let ad = if nega {
            format!("({} ^ {})", v[2], sg)
        } else {
            v[2].clone()
        };
        return vput(
            di,
            dw,
            &format!("s_fma{}({}, {}, {})", dw, ad, n, v[1]),
        );
    }
    notimpl(format!("scalar fp {}", m))
}

pub fn lift_scalar(ins: &Insn, m: &str, ops: &[Operand]) -> String {
    if m == "brk" {
        return "__builtin_trap();".to_string();
    }
    if m == "ccmp" || m == "ccmn" {
        return lift_ccmp(ins, m, ops);
    }
    if m == "ngc" || m == "ngcs" {
        return lift_ngc(ins, m, ops);
    }
    if m == "smnegl" || m == "umnegl" {
        return lift_mnegl(ins, m, ops);
    }
    if ord_re().is_match(m) {
        return lift_ordered(ins, m, ops);
    }
    if casp_re().is_match(m) {
        return lift_casp(ins, m, ops);
    }
    if is_excl(m) {
        return lift_excl(ins, m, ops);
    }
    if crc_param(m).is_some() {
        return lift_crc(ins, m, ops);
    }
    if m == "mrs" || m == "msr" {
        return lift_sysreg(ins, m, ops);
    }
    if lse_re().is_match(m) {
        return lift_lse(ins, m, ops);
    }
    if m == "fmov" {
        return lift_fmov(ins, ops);
    }
    if m == "fccmp" || m == "fccmpe" {
        return lift_fcmp_cond(ins, ops);
    }
    if fp_toint(m).is_some() {
        return lift_fp_toint(ins, m, ops);
    }
    if mnemonics().contains(m) {
        return lift_fp(ins, m, ops);
    }
    notimpl(format!("scalar:{}", m))
}
