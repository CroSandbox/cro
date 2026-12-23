use std::path::{Path, PathBuf};

enum LibKrunVariant {
    Krun(Option<PathBuf>),
    KrunEfi(Option<PathBuf>),
    PkgConfig,
    None,
}

fn detect_libkrun() -> LibKrunVariant {
    // 1. Explicit environment override
    if let Ok(dir) = std::env::var("LIBKRUN_DIR") {
        let p = PathBuf::from(&dir);
        if p.join("libkrun.dylib").exists() || p.join("libkrun.so").exists() {
            return LibKrunVariant::Krun(Some(p));
        }
        if p.join("libkrun-efi.dylib").exists() || p.join("libkrun-efi.so").exists() {
            return LibKrunVariant::KrunEfi(Some(p));
        }
    }

    // 2. pkg-config detection (supports /usr/local/lib/pkgconfig, Homebrew, distribution paths)
    if pkg_config::Config::new().probe("libkrun").is_ok() {
        return LibKrunVariant::PkgConfig;
    }
    if pkg_config::Config::new().probe("libkrun-efi").is_ok() {
        return LibKrunVariant::PkgConfig;
    }

    // 3. Local submodule build in workspace (e.g. libkrun/target/release)
    if let Ok(manifest_dir) = std::env::var("CARGO_MANIFEST_DIR") {
        let submodule_candidates = [
            PathBuf::from(&manifest_dir).join("../../../libkrun/target/release"),
            PathBuf::from(&manifest_dir).join("../../../libkrun/target/debug"),
            PathBuf::from(&manifest_dir).join("../../libkrun/target/release"),
            PathBuf::from(&manifest_dir).join("../../libkrun/target/debug"),
        ];
        for dir in &submodule_candidates {
            if dir.join("libkrun.dylib").exists() || dir.join("libkrun.so").exists() {
                if let Ok(canonical) = dir.canonicalize() {
                    return LibKrunVariant::Krun(Some(canonical));
                }
            }
        }
    }

    // 4. Standard filesystem candidate search paths
    let krun_candidates = [
        "/opt/homebrew/lib/libkrun.dylib",
        "/usr/local/lib/libkrun.dylib",
        "/usr/lib/libkrun.so",
        "/usr/lib64/libkrun.so",
        "/usr/local/lib/libkrun.so",
        "/usr/lib/x86_64-linux-gnu/libkrun.so",
        "/usr/lib/aarch64-linux-gnu/libkrun.so",
    ];
    for path in &krun_candidates {
        let p = Path::new(path);
        if p.exists() {
            let parent = p.parent().map(|p| p.to_path_buf());
            return LibKrunVariant::Krun(parent);
        }
    }

    let efi_candidates = [
        "/opt/homebrew/lib/libkrun-efi.dylib",
        "/usr/local/lib/libkrun-efi.dylib",
        "/usr/lib/libkrun-efi.so",
        "/usr/lib64/libkrun-efi.so",
        "/usr/local/lib/libkrun-efi.so",
    ];
    for path in &efi_candidates {
        let p = Path::new(path);
        if p.exists() {
            let parent = p.parent().map(|p| p.to_path_buf());
            return LibKrunVariant::KrunEfi(parent);
        }
    }

    LibKrunVariant::None
}

fn main() {
    println!("cargo:rustc-check-cfg=cfg(libkrun_stub)");
    // Old stub builds used the native library name. A cached libkrun.a can
    // shadow the real dynamic library after a mode switch, even with dylib=krun.
    let legacy_stub =
        PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR missing")).join("libkrun.a");
    match std::fs::remove_file(&legacy_stub) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => panic!("Failed to remove stale libkrun stub archive: {error}"),
    }
    println!("cargo:rerun-if-changed=stub.c");
    println!("cargo:rerun-if-changed=compat.c");
    println!("cargo:rerun-if-env-changed=LIBKRUN_DIR");
    println!("cargo:rerun-if-env-changed=FORCE_LIBKRUN_STUB");
    println!("cargo:rerun-if-env-changed=PKG_CONFIG_PATH");
    println!("cargo:rerun-if-env-changed=CARGO_ENCODED_RUSTFLAGS");
    println!("cargo:rerun-if-env-changed=RUSTFLAGS");

    let force_stub = match std::env::var("FORCE_LIBKRUN_STUB").as_deref() {
        Ok("1" | "true") => true,
        Ok("0" | "false" | "") | Err(_) => false,
        Ok(value) => panic!("Invalid FORCE_LIBKRUN_STUB value: {value:?}; use 1 or 0"),
    };
    if force_stub && std::env::var("PROFILE").as_deref() == Ok("release") {
        panic!("Refusing to build release binaries with the libkrun test stub");
    }
    let variant = if force_stub {
        LibKrunVariant::None
    } else {
        detect_libkrun()
    };

    match variant {
        LibKrunVariant::Krun(custom_dir) => {
            println!("cargo:rustc-link-lib=dylib=krun");
            add_search_paths(custom_dir.as_deref());
            cc::Build::new().file("compat.c").compile("krun_compat");
        }
        LibKrunVariant::KrunEfi(custom_dir) => {
            println!("cargo:rustc-link-lib=dylib=krun-efi");
            add_search_paths(custom_dir.as_deref());
            cc::Build::new().file("compat.c").compile("krun_compat");
        }
        LibKrunVariant::PkgConfig => {
            // pkg_config has already emitted link-lib and search paths.
            // Add standard rpaths to ensure runtime dlopen succeeds.
            add_standard_rpaths();
            cc::Build::new().file("compat.c").compile("krun_compat");
        }
        LibKrunVariant::None => {
            if !force_stub {
                panic!("Native libkrun library not found. Install libkrun or set LIBKRUN_DIR. For debug tests only, explicitly set FORCE_LIBKRUN_STUB=1.");
            }
            println!("cargo:warning=Explicit test mode: compiling libkrun stub; no hardware isolation is provided");
            println!("cargo:rustc-cfg=libkrun_stub");
            cc::Build::new().file("stub.c").compile("krun_test_stub");
        }
    }
}

fn workspace_cargo_config_has_flag(flag: &str) -> bool {
    let Some(manifest_dir) = std::env::var_os("CARGO_MANIFEST_DIR") else {
        return false;
    };
    for ancestor in Path::new(&manifest_dir).ancestors() {
        for rel in [".cargo/config.toml", ".cargo/config"] {
            let cfg_path = ancestor.join(rel);
            if cfg_path.exists() {
                println!("cargo:rerun-if-changed={}", cfg_path.display());
                if let Ok(contents) = std::fs::read_to_string(&cfg_path) {
                    if contents
                        .lines()
                        .any(|line| !line.trim_start().starts_with('#') && line.contains(flag))
                    {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn emit_rpath_if_needed(dir: &str, seen: &mut std::collections::HashSet<String>) {
    if !seen.insert(dir.to_string()) {
        return;
    }
    let rpath_flag = format!("-Wl,-rpath,{dir}");
    let encoded = std::env::var("CARGO_ENCODED_RUSTFLAGS").unwrap_or_default();
    let plain = std::env::var("RUSTFLAGS").unwrap_or_default();
    if encoded.split('\x1f').any(|f| f == rpath_flag)
        || plain.split_whitespace().any(|f| f == rpath_flag)
        || workspace_cargo_config_has_flag(&rpath_flag)
    {
        return;
    }
    println!("cargo:rustc-link-arg={rpath_flag}");
}

fn add_search_paths(custom_dir: Option<&Path>) {
    let mut seen_search = std::collections::HashSet::new();
    let mut seen_rpath = std::collections::HashSet::new();

    if let Some(dir) = custom_dir {
        let dir_str = dir.display().to_string();
        if seen_search.insert(dir_str.clone()) {
            println!("cargo:rustc-link-search=native={dir_str}");
        }
        emit_rpath_if_needed(&dir_str, &mut seen_rpath);
        if dir_str == "/opt/homebrew/lib" || dir_str == "/usr/local/lib" {
            return;
        }
    }

    #[cfg(target_os = "macos")]
    {
        for p in ["/opt/homebrew/lib", "/usr/local/lib"] {
            if seen_search.insert(p.to_string()) {
                println!("cargo:rustc-link-search=native={p}");
            }
            emit_rpath_if_needed(p, &mut seen_rpath);
        }
    }

    #[cfg(target_os = "linux")]
    {
        let linux_paths = [
            "/usr/local/lib",
            "/usr/lib",
            "/usr/lib64",
            "/usr/lib/x86_64-linux-gnu",
            "/usr/lib/aarch64-linux-gnu",
        ];
        for p in &linux_paths {
            if Path::new(p).exists() {
                if seen_search.insert((*p).to_string()) {
                    println!("cargo:rustc-link-search=native={p}");
                }
                emit_rpath_if_needed(p, &mut seen_rpath);
            }
        }
    }
}

fn add_standard_rpaths() {
    let mut seen_rpath = std::collections::HashSet::new();

    #[cfg(target_os = "macos")]
    {
        for p in ["/opt/homebrew/lib", "/usr/local/lib"] {
            emit_rpath_if_needed(p, &mut seen_rpath);
        }
    }

    #[cfg(target_os = "linux")]
    {
        let linux_paths = [
            "/usr/local/lib",
            "/usr/lib",
            "/usr/lib64",
            "/usr/lib/x86_64-linux-gnu",
            "/usr/lib/aarch64-linux-gnu",
        ];
        for p in &linux_paths {
            if Path::new(p).exists() {
                emit_rpath_if_needed(p, &mut seen_rpath);
            }
        }
    }
}
