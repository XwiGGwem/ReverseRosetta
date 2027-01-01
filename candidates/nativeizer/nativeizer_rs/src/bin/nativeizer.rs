use nativeizer_rs::gdyld;
use nativeizer_rs::gdyld_load as load;
use nativeizer_rs::tool_cli;
use std::collections::HashMap;
use std::panic::AssertUnwindSafe;

fn sdk_path() -> String {
    let r = nativeizer_rs::proc::run(
        &["xcrun".into(), "--show-sdk-path".into()],
        None,
        None,
        None,
    );
    r.stdout.trim().to_string()
}

fn abspath(p: &str) -> String {
    let path = std::path::Path::new(p);
    if path.is_absolute() {
        p.to_string()
    } else {
        std::env::current_dir()
            .unwrap()
            .join(path)
            .to_string_lossy()
            .into_owned()
    }
}

fn panic_msg(e: Box<dyn std::any::Any + Send>) -> String {
    if let Some(s) = e.downcast_ref::<String>() {
        s.clone()
    } else if let Some(s) = e.downcast_ref::<&str>() {
        (*s).to_string()
    } else {
        "panic".into()
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        eprintln!("usage: nativeizer <translate|refresh-host> ...");
        std::process::exit(2);
    }
    let cmd = args[0].clone();
    let rest: Vec<String> = args[1..].to_vec();
    let raw: Vec<String> = rest.iter().filter(|a| !a.starts_with("--")).cloned().collect();
    let opts: Vec<String> = rest.iter().filter(|a| a.starts_with("--")).cloned().collect();
    // Quiet panic hook: we print a concise error from the payload.
    if std::env::var_os("NATIVEIZER_DEBUG").is_none() {
        std::panic::set_hook(Box::new(|_| {}));
    }
    let result = std::panic::catch_unwind(AssertUnwindSafe(|| match cmd.as_str() {
        "translate" => {
            if raw.len() != 2 {
                panic!("usage: translate.py <arm64 executable> <out dir> [--ui-guard-off] [--scan-bundle] [--extra-dylib=<path>]");
            }
            let mut ui_guard = true;
            let mut scan = false;
            let mut extras: Vec<String> = Vec::new();
            for o in &opts {
                if o == "--ui-guard-off" {
                    ui_guard = false;
                } else if o == "--scan-bundle" {
                    scan = true;
                } else if let Some(p) = o.strip_prefix("--extra-dylib=") {
                    if !p.is_empty() {
                        extras.push(abspath(p));
                    } else {
                        panic!("usage: translate.py <arm64 executable> <out dir> [--ui-guard-off] [--scan-bundle] [--extra-dylib=<path>]");
                    }
                } else {
                    panic!("usage: translate.py <arm64 executable> <out dir> [--ui-guard-off] [--scan-bundle] [--extra-dylib=<path>]");
                }
            }
            let exe = abspath(&raw[0]);
            if scan {
                for p in load::scan_bundle(&exe) {
                    if !extras.contains(&p) {
                        extras.push(p);
                    }
                }
            }
            let sdk = sdk_path();
            let res = gdyld::translate(&exe, &abspath(&raw[1]), &sdk, &HashMap::new(), ui_guard, if extras.is_empty() { None } else { Some(&extras[..]) });
            for ln in &res.report {
                println!("{}", ln);
            }
            println!(
                "executable: {} | unsupported instructions: {} | build error: {}",
                res.exe,
                res.unsupported.len(),
                if res.error.is_empty() { "none".to_string() } else { res.error.clone() }
            );
            if !res.error.is_empty() || !res.unsupported.is_empty() {
                std::process::exit(1);
            }
        }
        "refresh-host" => {
            if raw.len() != 2 {
                panic!("usage: refresh_host.py <arm64 exe> <out dir> [--ui-guard-off]");
            }
            let ui_guard = !opts.iter().any(|o| o == "--ui-guard-off");
            let sdk = sdk_path();
            tool_cli::refresh_host(&abspath(&raw[0]), &abspath(&raw[1]), &sdk, ui_guard);
        }
        other => panic!("unknown subcommand {}", other),
    }));
    if let Err(e) = result {
        eprintln!("nativeizer: Error: {}", panic_msg(e));
        std::process::exit(1);
    }
}
