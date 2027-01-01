// Shared path resolution: the sbt resource directory and Python-compatible realpath.
use std::path::PathBuf;
use std::sync::OnceLock;

pub fn sbt_dir() -> &'static str {
    static P: OnceLock<String> = OnceLock::new();
    P.get_or_init(|| {
        if let Ok(d) = std::env::var("GDYLD_SBT_DIR") {
            if !d.is_empty() {
                return crate::gdyld_load::realpath(&d);
            }
        }
        let manifest = env!("CARGO_MANIFEST_DIR");
        let p: PathBuf = PathBuf::from(manifest).parent().unwrap().join("sbt");
        crate::gdyld_load::realpath(&p.to_string_lossy())
    })
}
