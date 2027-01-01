// Mach-O arm64 loader — Rust port of sbt/macho.py.
// Segments, sections, __text + LC_FUNCTION_STARTS, chained fixups (rebases/binds) with the
// import table, and __stubs -> GOT -> import name. Builds the flat guest image with fixups applied.
// Pure parsing (no capstone); iter_functions (disassembly) lives in lift.

pub const LC_SEGMENT_64: u32 = 0x19;
pub const LC_FUNCTION_STARTS: u32 = 0x26;
pub const LC_DYLD_CHAINED_FIXUPS: u32 = 0x80000034;
pub const CHAINED_PTR_64: u16 = 2;
pub const CHAINED_PTR_64_OFFSET: u16 = 6;
pub const CHAINED_IMPORT: u32 = 1;
pub const CHAINED_IMPORT_ADDEND: u32 = 2;
pub const CHAINED_IMPORT_ADDEND64: u32 = 3;
pub const PAGE_NO_FIXUPS: u16 = 0xFFFF;
pub const STUB_SIZE: usize = 12;

#[derive(Debug)]
pub struct MachoError(pub String);

// One chained-fixup entry: (vmaddr, is_bind, target_or_ordinal, addend)
#[derive(Clone, Copy, Debug)]
pub struct Fixup {
    pub vmaddr: u64,
    pub bind: bool,
    pub target: u64,
    pub addend: i64,
}

pub struct Segment {
    pub vmaddr: u64,
    pub fileoff: u64,
    pub filesize: u64,
}

pub struct Section {
    pub addr: u64,
    pub size: u64,
    pub offset: u32,
}

pub struct MachO {
    pub data: Vec<u8>,
    pub segs: Vec<Segment>,
    pub segnames: Vec<String>,
    // (segname, sectname) -> section
    pub sects: Vec<((String, String), Section)>,
    pub base: u64,
    pub text: (u64, Vec<u8>), // (__text,__text addr, bytes)
    pub fstarts: Vec<u64>,
    pub fixups: Vec<Fixup>,
    pub imports: Vec<String>,
}

fn u32le(b: &[u8], i: usize) -> Result<u32, MachoError> {
    if i + 4 > b.len() { return Err(MachoError("truncated u32".into())); }
    Ok(u32::from_le_bytes([b[i], b[i+1], b[i+2], b[i+3]]))
}
fn u16le(b: &[u8], i: usize) -> Result<u16, MachoError> {
    if i + 2 > b.len() { return Err(MachoError("truncated u16".into())); }
    Ok(u16::from_le_bytes([b[i], b[i+1]]))
}
fn u64le(b: &[u8], i: usize) -> Result<u64, MachoError> {
    if i + 8 > b.len() { return Err(MachoError("truncated u64".into())); }
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[i..i+8]);
    Ok(u64::from_le_bytes(a))
}
fn i64le(b: &[u8], i: usize) -> Result<i64, MachoError> {
    Ok(u64le(b, i)? as i64)
}
fn i32le(b: &[u8], i: usize) -> Result<i32, MachoError> {
    Ok(u32le(b, i)? as i32)
}

// Decode one ULEB128 at b[i]; return (value, next index).
pub fn uleb(b: &[u8], mut i: usize) -> Result<(u64, usize), MachoError> {
    let mut r: u64 = 0;
    let mut s: u32 = 0;
    loop {
        if i >= b.len() || s > 63 || (s == 63 && b[i] > 1) {
            return Err(MachoError("truncated or overflowing ULEB128".into()));
        }
        let c = b[i];
        i += 1;
        r |= ((c & 0x7F) as u64) << s;
        s += 7;
        if c < 0x80 { return Ok((r, i)); }
    }
}

fn cstr(b: &[u8], start: usize, end: usize) -> String {
    let slice = &b[start..end];
    let n = slice.iter().position(|&x| x == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(&slice[..n]).into_owned()
}

// Walk LC_DYLD_CHAINED_FIXUPS. Returns (fixups, import_names).
pub fn chained_fixups(data: &[u8], segs: &[Segment], off: usize, size: usize, base: u64) -> Result<(Vec<Fixup>, Vec<String>), MachoError> {
    if off + size > data.len() { return Err(MachoError("chained fixups out of bounds".into())); }
    let cf = &data[off..off + size];
    let starts_off = u32le(cf, 4)? as usize;
    let imports_off = u32le(cf, 8)? as usize;
    let syms_off = u32le(cf, 12)? as usize;
    let imports_count = u32le(cf, 16)? as usize;
    let imports_fmt = u32le(cf, 20)?;
    if imports_fmt != CHAINED_IMPORT && imports_fmt != CHAINED_IMPORT_ADDEND && imports_fmt != CHAINED_IMPORT_ADDEND64 {
        return Err(MachoError(format!("bad import format {}", imports_fmt)));
    }
    let mut names: Vec<String> = Vec::with_capacity(imports_count);
    let mut imp_add: Vec<i64> = Vec::with_capacity(imports_count);
    for k in 0..imports_count {
        let (name_off, add): (u32, i64) = match imports_fmt {
            CHAINED_IMPORT => { (u32le(cf, imports_off + 4 * k)? >> 9, 0) }
            CHAINED_IMPORT_ADDEND => {
                let v = u32le(cf, imports_off + 8 * k)?;
                let a = i32le(cf, imports_off + 8 * k + 4)? as i64;
                (v >> 9, a)
            }
            _ => {
                let name = u32le(cf, imports_off + 16 * k + 4)?;
                let a = i64le(cf, imports_off + 16 * k + 8)?;
                (name, a)
            }
        };
        let start = syms_off + name_off as usize;
        if start >= cf.len() { return Err(MachoError("import name oob".into())); }
        let end = cf[start..].iter().position(|&x| x == 0).map(|p| start + p).unwrap_or(cf.len());
        names.push(cstr(cf, start, end));
        imp_add.push(add);
    }
    let mut fixups: Vec<Fixup> = Vec::new();
    let seg_count = u32le(cf, starts_off)? as usize;
    for si in 0..seg_count {
        let so = u32le(cf, starts_off + 4 + 4 * si)? as usize;
        if so == 0 { continue; }
        let p = starts_off + so;
        // Python: struct.unpack_from("<IHH", cf, p) — first u32 is discarded, then u16 page_size, u16 pfmt
        let _flags = u32le(cf, p)?;
        let page_size = u16le(cf, p + 4)? as u32;
        let pfmt = u16le(cf, p + 6)?;
        let page_count = u16le(cf, p + 20)? as usize;
        // Python does not check pfmt here; it is used later in the rebase calculation
        if si >= segs.len() { return Err(MachoError(format!("segment index {} oob (segs len {})", si, segs.len()))); }
        let vmaddr = segs[si].vmaddr;
        let fileoff = segs[si].fileoff as usize;
        for pi in 0..page_count {
            let ps = u16le(cf, p + 22 + 2 * pi)?;
            if ps == PAGE_NO_FIXUPS { continue; }
            if ps & 0x8000 != 0 { return Err(MachoError("multi-start pages are 32-bit formats only".into())); }
            let mut o = pi * page_size as usize + ps as usize;
            loop {
                let v = u64le(data, fileoff + o)?;
                if v >> 63 != 0 {
                    let ord = (v & 0xFFFFFF) as usize;
                    let add = ((v >> 24) & 0xFF) as i64 + imp_add.get(ord).copied().unwrap_or(0);
                    fixups.push(Fixup { vmaddr: vmaddr + o as u64, bind: true, target: (v & 0xFFFFFF) as u64, addend: add });
                } else {
                    let mut tgt = v & 0xFFFFFFFFF;
                    if pfmt == CHAINED_PTR_64_OFFSET { tgt += base; }
                    let high = ((v >> 36) & 0xFF) << 56;
                    fixups.push(Fixup { vmaddr: vmaddr + o as u64, bind: false, target: tgt | high, addend: 0 });
                }
                let nxt = ((v >> 51) & 0xFFF) as usize;
                if nxt == 0 { break; }
                o += nxt * 4;
            }
        }
    }
    Ok((fixups, names))
}

// Parse one arm64 Mach-O into segs/sects/text/fstarts/fixups/imports/base.
pub fn load_macho(path: &str) -> Result<MachO, MachoError> {
    let data = std::fs::read(path).map_err(|e| MachoError(e.to_string()))?;
    let ncmds = u32le(&data, 16)? as usize;
    let mut i = 32usize;
    let mut segs: Vec<Segment> = Vec::new();
    let mut segnames: Vec<String> = Vec::new();
    let mut sects: Vec<((String, String), Section)> = Vec::new();
    let mut fn_starts_off = 0u32;
    let mut fn_starts_size = 0u32;
    let mut cf_off = 0u32;
    let mut cf_size = 0u32;
    for _ in 0..ncmds {
        let cmd = u32le(&data, i)?;
        let sz = u32le(&data, i + 4)? as usize;
        if cmd == LC_SEGMENT_64 {
            // segname at i+8..i+24
            segnames.push(cstr(&data, i + 8, i + 24));
            // Python: struct.unpack_from('<4Q', data, i + 24) gives [vmaddr, vmsize, fileoff, filesize]
            // Python uses: vmaddr, _, fileoff, _ = segs[si]  =>  vmaddr=vals[0], fileoff=vals[2]
            let vmaddr = u64le(&data, i + 24)?;      // offset 24: vmaddr
            let _vmsize = u64le(&data, i + 32)?;     // offset 32: vmsize (discarded)
            let fileoff = u64le(&data, i + 40)?;     // offset 40: fileoff
            let filesize = u64le(&data, i + 48)?;    // offset 48: filesize
            segs.push(Segment { vmaddr, fileoff, filesize });
            let nsects = u32le(&data, i + 64)? as usize;
            for k in 0..nsects {
                let s = i + 72 + 80 * k;
                let sn = cstr(&data, s, s + 16);
                let sg = cstr(&data, s + 16, s + 32);
                let addr = u64le(&data, s + 32)?;
                let size = u64le(&data, s + 40)?;
                let offset = u32le(&data, s + 48)?;
                sects.push(((sg, sn), Section { addr, size, offset }));
            }
        } else if cmd == LC_FUNCTION_STARTS {
            fn_starts_off = u32le(&data, i + 8)?;
            fn_starts_size = u32le(&data, i + 12)?;
        } else if cmd == LC_DYLD_CHAINED_FIXUPS {
            cf_off = u32le(&data, i + 8)?;
            cf_size = u32le(&data, i + 12)?;
        }
        i += sz;
    }
    // base = __TEXT vmaddr
    let text_idx = segnames.iter().position(|n| n == "__TEXT").ok_or_else(|| MachoError("no __TEXT".into()))?;
    let base = segs[text_idx].vmaddr;
    // function starts
    let b = &data[fn_starts_off as usize..(fn_starts_off + fn_starts_size) as usize];
    let mut a = base;
    let mut j = 0usize;
    let mut fs: Vec<u64> = Vec::new();
    while j < b.len() {
        let (d, nj) = uleb(b, j)?;
        j = nj;
        if d == 0 { break; }
        a = a.wrapping_add(d);
        fs.push(a);
    }
    let taddr = sects.iter().find(|((sg, sn), _)| sg == "__TEXT" && sn == "__text").map(|(_, s)| s.addr).ok_or_else(|| MachoError("no __text".into()))?;
    let tsize = sects.iter().find(|((sg, sn), _)| sg == "__TEXT" && sn == "__text").map(|(_, s)| s.size).ok_or_else(|| MachoError("no __text".into()))?;
    let toff = sects.iter().find(|((sg, sn), _)| sg == "__TEXT" && sn == "__text").map(|(_, s)| s.offset).ok_or_else(|| MachoError("no __text".into()))? as usize;
    let text_bytes = data[toff..(toff + tsize as usize)].to_vec();
    let (fixups, imports) = chained_fixups(&data, &segs, cf_off as usize, cf_size as usize, base)?;
    Ok(MachO { data, segs, segnames, sects, base, text: (taddr, text_bytes), fstarts: fs, fixups, imports })
}

// Flat image (segments at vmaddr-base); with guest_base, rebases/binds are applied, else raw bytes.
// import_addr maps a bind ordinal to its host address.
pub fn build_image(m: &MachO, guest_base: Option<u64>, import_addr: &dyn Fn(u64) -> u64) -> Vec<u8> {
    let base = m.base;
    let mut max_end = 0u64;
    for s in &m.segs { max_end = max_end.max(s.vmaddr + s.filesize); }
    let mut img = vec![0u8; (max_end - base) as usize];
    for s in &m.segs {
        let dst = (s.vmaddr - base) as usize;
        let src = s.fileoff as usize;
        let n = s.filesize as usize;
        if src + n <= m.data.len() && dst + n <= img.len() {
            img[dst..dst + n].copy_from_slice(&m.data[src..src + n]);
        }
    }
    let gb = match guest_base { Some(g) => g, None => return img };
    for f in &m.fixups {
        let ptr = if f.bind { import_addr(f.target).wrapping_add(f.addend as u64) } else { gb.wrapping_add(f.target.wrapping_sub(base)) };
        let at = (f.vmaddr - base) as usize;
        if at + 8 <= img.len() {
            img[at..at + 8].copy_from_slice(&ptr.to_le_bytes());
        }
    }
    img
}

/// Yield (start, decoded instructions) per LC_FUNCTION_STARTS range inside __text; undecodable
/// words are '.byte' skipdata items.
pub fn iter_functions(
    text_addr: u64,
    text_bytes: &[u8],
    fstarts: &[u64],
) -> Vec<(u64, Vec<crate::a64::Insn>)> {
    let tend = text_addr + text_bytes.len() as u64;
    let inside: Vec<u64> = {
        let mut v: Vec<u64> = fstarts
            .iter()
            .copied()
            .filter(|&a| a >= text_addr && a < tend)
            .collect();
        v.sort();
        v.dedup();
        v
    };
    let mut bounds: Vec<u64> = inside.clone();
    bounds.push(tend);
    let mut out = Vec::with_capacity(inside.len());
    for (idx, start) in inside.iter().enumerate() {
        let end = bounds[idx + 1];
        let s = (*start - text_addr) as usize;
        let e = (end - text_addr) as usize;
        let insns = crate::a64::disasm(&text_bytes[s..e], *start);
        out.push((*start, insns));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn uleb_basics() {
        assert_eq!(uleb(&[0x00], 0).unwrap(), (0, 1));
        assert_eq!(uleb(&[0x7f], 0).unwrap(), (0x7f, 1));
        assert_eq!(uleb(&[0x80, 0x01], 0).unwrap(), (0x80, 2));
        assert_eq!(uleb(&[0xe5, 0x8e, 0x26], 0).unwrap(), (624485, 3));
    }
}

