// Rust port of tools/refresh_host.py (and shared CLI helpers).

use crate::gdyld;
use crate::gdyld_hdr as hdr;
use crate::gdyld_load as load;
use crate::gswift;
use crate::pyjson;
use crate::proc;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::path::Path;

fn has_objc(libs: &[String]) -> bool {
    libs.iter().any(|l| l == load::LIBOBJC)
}

fn basenames_from_dir(dir: &str, prefix: &str, suffix: &str) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .map(|rd| {
            rd.flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .filter(|n| n.starts_with(prefix) && n.ends_with(suffix))
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v.into_iter().map(|n| Path::new(dir).join(n).to_string_lossy().into_owned()).collect()
}

pub fn refresh_host(exe_path: &str, out_dir: &str, sdk: &str, ui_guard: bool) -> Vec<String> {
    let exe = load::realpath(&std::env::current_dir().map(|p| p.join(exe_path).to_string_lossy().into_owned()).unwrap_or_else(|_| exe_path.to_string()));
    let out = {
        let p = Path::new(out_dir);
        if p.is_absolute() { p.to_path_buf() } else { std::env::current_dir().unwrap().join(p) }
    };
    let out = out.to_string_lossy().into_owned();
    let mut images = load::load_images(&exe, &HashSet::new(), None);
    let (flats, mut host_binds, mut report) = load::link(&mut images);
    let host_files = images[0].host_files.clone();
    let files: Vec<String> = (0..flats.len()).map(|k| Path::new(&out).join(format!("image{}.bin", k)).to_string_lossy().into_owned()).collect();
    for (k, flat) in flats.iter().enumerate() {
        let mut h = Sha256::new();
        h.update(flat);
        images[k].image_digest = h.finalize().to_vec();
    }
    let keys = gdyld::import_keys(&host_binds);
    let ui: HashSet<(String, String)> = if ui_guard {
        host_binds
            .iter()
            .filter(|b| gdyld::ui_import(&b.lib, &b.name))
            .map(|b| keys[&(b.lib.clone(), b.name.clone())].clone())
            .collect()
    } else {
        HashSet::new()
    };
    report.push(format!(
        "UI guard: {}",
        if ui_guard { "on (headless)" } else { "OFF (runner option: window and GPU allowed)" }
    ));
    for b in host_binds.iter_mut() {
        let kk = keys[&(b.lib.clone(), b.name.clone())].clone();
        b.lib = kk.0;
        b.name = kk.1;
    }
    let mut names: Vec<(String, String)> = host_binds
        .iter()
        .map(|b| (b.lib.clone(), b.name.clone()))
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    names.sort();
    let weak: HashSet<(String, String)> = host_binds
        .iter()
        .filter(|b| b.weak)
        .map(|b| (b.lib.clone(), b.name.clone()))
        .collect();
    let mut extra: HashMap<String, (Option<String>, String)> = HashMap::new();
    for (n, p) in &host_files {
        extra.insert(n.clone(), (None, p.clone()));
    }
    let libs = hdr::host_libs(&images);
    let (mut hdrs, mut link_flags) = hdr::framework_headers(sdk, &libs, &extra);
    let imported_simd: HashSet<String> = names
        .iter()
        .map(|n| n.1[1.min(n.1.len())..].to_string())
        .collect();
    hdrs.extend(hdr::simd_math_header(sdk, &imported_simd));
    let (mut declared, mut usable) = hdr::declared_names(sdk, &hdrs);
    let wanted: HashSet<String> = names
        .iter()
        .filter(|n| n.1.starts_with('_'))
        .map(|n| n.1[1..].split('$').next().unwrap_or("").to_string())
        .collect::<HashSet<_>>()
        .difference(&declared)
        .cloned()
        .collect();
    let lapack: Vec<String> = if names.iter().any(|n| n.1.contains("$NEWLAPACK")) {
        vec!["-DACCELERATE_NEW_LAPACK".into()]
    } else {
        Vec::new()
    };
    let cview = if !wanted.is_empty() {
        let nu: Vec<String> = hdrs
            .iter()
            .filter(|h| !usable.contains(*h) && !Path::new(h).is_absolute())
            .cloned()
            .collect();
        hdr::c_view_header(sdk, &nu, &wanted, &lapack)
    } else {
        Vec::new()
    };
    if !cview.is_empty() {
        hdrs.extend(cview);
        let (d, u) = hdr::declared_names(sdk, &hdrs);
        declared = d;
        usable = u;
    }
    let base = hdr::base_headers();
    let mut allh = base.clone();
    for h in &usable {
        if !base.contains(h) {
            allh.push(h.clone());
        }
    }
    let allp = hdr::c_prototypes(sdk, &allh);
    let gone = hdr::unavailable_names(sdk, &allh);
    let gone_names: HashSet<String> = names
        .iter()
        .map(|n| if n.1.starts_with('_') { n.1[1..].to_string() } else { n.1.clone() })
        .filter(|x| gone.contains(x))
        .collect();
    for g in &gone_names {
        declared.remove(g);
    }
    let mut noesc: HashMap<String, String> = HashMap::new();
    for (n, t) in &allp {
        if t.contains(hdr::NOESCAPE) {
            let t2 = t.replace(&(hdr::NOESCAPE.to_string() + " "), "").replace(hdr::NOESCAPE, "");
            let t3 = hdr::trail_attr_re().replace(&t2, "").into_owned();
            noesc.insert(n.clone(), t3);
        }
    }
    let bare_names: Vec<String> = names.iter().map(|n| n.1.clone()).collect();
    report.extend(gswift::augment(&images, &bare_names, sdk));
    let lib_paths: HashMap<String, String> = extra
        .iter()
        .map(|(k, (_h, p))| (k.clone(), p.clone()))
        .collect();
    let allp_keys: HashSet<String> = allp.keys().cloned().collect();
    let (mut bridge, classes) = gdyld::bridge_hpp(
        &names,
        &declared,
        &lib_paths,
        &weak,
        None,
        None,
        Some(&noesc),
        &ui,
        &allp_keys,
        None,
    );
    let mut fns = allp_keys.clone();
    fns.extend(hdr::extra_dlsym().iter().cloned());
    let syms: HashSet<String> = names.iter().map(|k| k.1.clone()).collect();
    let dlt: Vec<String> = gdyld::dl_named(&images, &fns)
        .into_iter()
        .filter(|n| !noesc.contains_key(n) && !syms.contains(&format!("_{}", n)))
        .collect();
    bridge += &gdyld::dltyped_hpp(&dlt);
    let mut ws: Vec<(String, String)> = weak.iter().cloned().collect();
    ws.sort();
    let mut proto_suff: Vec<String> = Vec::new();
    for cls in ["prototype", "suffixed"] {
        if let Some(v) = classes.get(cls) {
            proto_suff.extend(v.iter().cloned());
        }
    }
    for (_lib, n) in &ws {
        if proto_suff.contains(n) {
            link_flags.push(format!("-Wl,-U,{}", n));
        }
    }
    link_flags.push("-lobjc".into());
    link_flags.push("-lffi".into());
    let mut declared_special = declared.clone();
    for k in gdyld::special().keys() {
        if !k.is_empty() {
            declared_special.insert(k[1..].to_string());
        }
    }
    let (sw_flags, sw_report) = gswift::prepare(&images, &names, &out, sdk, &declared_special, &weak);
    link_flags.extend(sw_flags);
    report.extend(sw_report);
    let order = load::init_order(&images);
    let mut all_init_imgs = order.clone();
    for i in 0..images.len() {
        if !order.contains(&i) {
            all_init_imgs.push(i);
        }
    }
    let mut inits = Vec::new();
    let mut init_img = Vec::new();
    for &i in &all_init_imgs {
        for a in load::initializers(&images[i], &flats[i]) {
            inits.push(a);
            init_img.push(i);
        }
    }
    let oc = load::objc_info(&images);
    let tlvs: Vec<(u64, i64, i64, Vec<u64>, u64)> =
        images.iter().filter_map(load::tlv_info).collect();
    std::fs::write(Path::new(&out).join("bridge.hpp"), &bridge).ok();
    let has_oc = has_objc(&libs);
    let vmeth = if has_oc {
        let fws: Vec<String> = hdrs.iter().filter(|h| !Path::new(h).is_absolute()).cloned().collect();
        hdr::objc_variadics(sdk, &fws)
    } else {
        Vec::new()
    };
    std::fs::write(
        Path::new(&out).join("layout.hpp"),
        gdyld::layout_hpp(
            &images,
            &files,
            &host_binds,
            &names,
            &inits,
            &tlvs,
            false,
            (&order, &init_img),
            &oc,
            &vmeth,
        ),
    )
    .ok();
    let mut host_hdrs = base.clone();
    for h in &usable {
        if !base.contains(h) {
            host_hdrs.push(h.clone());
        }
    }
    let fp: Vec<(String, String, i64, i64, String)> = if has_oc {
        let hs: Vec<String> = usable
            .iter()
            .filter(|h| !Path::new(h).is_absolute() && !base.contains(*h))
            .cloned()
            .collect();
        hdr::objc_fnparams(sdk, &hs)
    } else {
        Vec::new()
    };
    let vecs = if has_oc { hdr::objc_vecrecs(sdk, &hdrs) } else { Vec::new() };
    let ok: HashSet<String> = if !fp.is_empty() {
        let mut types: Vec<String> = fp.iter().map(|r| r.4.clone()).collect();
        types.sort();
        types.dedup();
        hdr::compiling_types(sdk, &host_hdrs, &types)
    } else {
        HashSet::new()
    };
    let (dlrows, dlhost) = gdyld::dl_rows(&images);
    let valid_fp: Vec<(String, String, i64, i64, String)> =
        fp.iter().filter(|r| ok.contains(&r.4)).cloned().collect();
    let claims = gdyld::claim_stubs(&images, &host_binds);
    std::fs::write(
        Path::new(&out).join("gdyld_gen.hpp"),
        gdyld::gen_hpp(&dlrows, &dlhost, &valid_fp, &vecs, &claims),
    )
    .ok();
    let hostp = Path::new(&out).join("host.cpp").to_string_lossy().into_owned();
    std::fs::write(
        &hostp,
        gdyld::host_cpp(&host_hdrs, false, ui_guard, &[]),
    )
    .ok();
    for ln in &report {
        println!("{}", ln);
    }
    println!("host files refreshed in {}; compiling host.cpp...", out);
    let host_cmd: Vec<String> = vec![
        hdr::CLANGXX.into(), "-arch".into(), "x86_64".into(), "-std=c++17".into(),
        "-nostdinc++".into(), "-O2".into(), "-Wall".into(), "-Wextra".into(),
        "-Wno-unused-parameter".into(), "-Wno-unused-function".into(),
        "-Wno-unneeded-internal-declaration".into(), "-I".into(), gdyld::here().into(),
        "-I".into(), out.clone(), "-x".into(), hdr::HOST_LANG.into(), "-c".into(),
        hostp.clone(), "-o".into(), format!("{}.o", hostp),
    ];
    let r = proc::run(&host_cmd, None, None, None);
    if r.code != 0 {
        let all = if r.stderr.is_empty() { r.stdout } else { r.stderr };
        let tail: String = all.chars().rev().take(4000).collect::<Vec<_>>().into_iter().rev().collect();
        panic!("host.cpp compile failed (exit {}):\n{}", r.code, tail);
    }
    let mut objs: Vec<String> = Vec::new();
    objs.extend(basenames_from_dir(&out, "image", ".cc.o"));
    objs.extend(basenames_from_dir(&out, "image", ".c.o"));
    objs.extend(basenames_from_dir(&out, "image", "_eh.cpp.o"));
    objs.push(Path::new(&out).join("gd_disp.c.o").to_string_lossy().into_owned());
    objs.push(format!("{}.o", hostp));
    objs.sort();
    let eh = Path::new(&out).join("gd_eh_helpers.cc.o");
    if eh.is_file() {
        objs.push(eh.to_string_lossy().into_owned());
    }
    let f16 = Path::new(&out).join("gd_f16_stubs.o");
    if f16.is_file() {
        objs.push(f16.to_string_lossy().into_owned());
    }
    let rsp = Path::new(&out).join("units.filelist");
    std::fs::write(&rsp, objs.join("\n") + "\n").ok();
    let exe = Path::new(&out).join("translated").to_string_lossy().into_owned();
    let mut lk: Vec<String> = vec![
        hdr::CLANGXX.into(), "-arch".into(), "x86_64".into(),
        format!("-Wl,-filelist,{}", rsp.to_string_lossy()),
    ];
    lk.extend(link_flags);
    lk.push(format!("-Wl,-stack_size,{}", gdyld::HOST_MAIN_STACK));
    lk.push("-o".into());
    lk.push(exe.clone());
    let jv = serde_json::json!({"host": host_cmd, "link": lk});
    std::fs::write(
        Path::new(&out).join("host_link_cmds.json"),
        pyjson::dumps_sorted(&jv),
    )
    .ok();
    println!("linking {} objects...", objs.len());
    let r = proc::run(&lk, None, None, None);
    if r.code != 0 {
        let all = if r.stderr.is_empty() { r.stdout } else { r.stderr };
        let tail: String = all.chars().rev().take(4000).collect::<Vec<_>>().into_iter().rev().collect();
        panic!("link failed (exit {}):\n{}", r.code, tail);
    }
    let size = std::fs::metadata(&exe).map(|m| m.len()).unwrap_or(0);
    println!("built executable: {}, {} bytes", exe, size);
    report
}
