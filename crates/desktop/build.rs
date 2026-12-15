//! The Win32 shell loads the icon, manifest, and product version from the executable.
//! Release builds embed `requireAdministrator`; debug/test builds embed `asInvoker`.
use std::{env, ffi::OsString, fs, path::PathBuf, process::Command};

fn parse_sdk_version(name: &str) -> Vec<u32> {
    name.split('.')
        .map(|part| part.parse::<u32>().unwrap_or(0))
        .collect()
}

fn resolve_msvc_rc() -> OsString {
    if let Some(rc) = env::var_os("RC").filter(|v| !v.is_empty()) {
        return rc;
    }
    if let Some(paths) = env::var_os("PATH") {
        for dir in env::split_paths(&paths) {
            if dir.join("rc.exe").is_file() {
                return OsString::from("rc.exe");
            }
        }
    }
    let mut roots = Vec::new();
    for key in ["ProgramFiles(x86)", "ProgramFiles"] {
        if let Some(val) = env::var_os(key).filter(|v| !v.is_empty()) {
            roots.push(PathBuf::from(val));
        }
    }
    roots.push(PathBuf::from(r"C:\Program Files (x86)"));
    roots.push(PathBuf::from(r"C:\Program Files"));

    let mut candidates: Vec<(Vec<u32>, PathBuf)> = Vec::new();
    for root in roots {
        let bin_dir = root.join("Windows Kits").join("10").join("bin");
        if let Ok(entries) = fs::read_dir(&bin_dir) {
            for entry in entries.flatten() {
                let path = entry.path().join("x64").join("rc.exe");
                if path.is_file() {
                    let version = entry
                        .file_name()
                        .to_str()
                        .map(parse_sdk_version)
                        .unwrap_or_default();
                    candidates.push((version, path));
                }
            }
        }
        let legacy = bin_dir.join("x64").join("rc.exe");
        if legacy.is_file() {
            candidates.push((Vec::new(), legacy));
        }
    }
    candidates.sort_by(|a, b| b.0.cmp(&a.0));
    candidates
        .into_iter()
        .next()
        .map(|(_, path)| path.into_os_string())
        .unwrap_or_else(|| OsString::from("rc.exe"))
}

fn main() {
    println!("cargo:rerun-if-changed=assets/ProtocolAnalyzer.rc");
    println!("cargo:rerun-if-changed=assets/ProtocolAnalyzer.ico");
    println!("cargo:rerun-if-changed=assets/ProtocolAnalyzer.manifest");
    println!("cargo:rerun-if-changed=assets/ProtocolAnalyzer.dev.manifest");
    println!("cargo:rerun-if-env-changed=WINDRES");
    println!("cargo:rerun-if-env-changed=RC");
    println!("cargo:rerun-if-env-changed=PROFILE");
    println!("cargo:rerun-if-env-changed=PAKT_WIN_EXECUTION_LEVEL");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let require_admin = match env::var("PAKT_WIN_EXECUTION_LEVEL")
        .ok()
        .filter(|v| !v.is_empty())
    {
        Some(level) => level == "requireAdministrator",
        None => env::var("PROFILE").as_deref() == Ok("release"),
    };

    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let (mut command, resource) = if env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        let path = out.join("app.res");
        let mut rc = Command::new(resolve_msvc_rc());
        rc.args(["/nologo", "/c65001"]);
        if require_admin {
            rc.arg("/DPAKT_REQUIRE_ADMIN");
        }
        rc.arg("/fo").arg(&path).arg("ProtocolAnalyzer.rc");
        (rc, path)
    } else {
        let path = out.join("app.o");
        let default = match env::var("TARGET").as_deref() {
            Ok("x86_64-pc-windows-gnu") if !cfg!(windows) => "x86_64-w64-mingw32-windres",
            _ => "windres",
        };
        let mut rc = Command::new(env::var_os("WINDRES").unwrap_or_else(|| default.into()));
        rc.args(["-c", "65001", "-O", "coff"]);
        if require_admin {
            rc.arg("-DPAKT_REQUIRE_ADMIN");
        }
        rc.args(["-i", "ProtocolAnalyzer.rc", "-o"]).arg(&path);
        (rc, path)
    };
    match command.current_dir("assets").status() {
        Ok(status) if status.success() => println!("cargo:rustc-link-arg-bins={}", resource.display()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound =>
            println!("cargo:warning=Windows resource compiler is missing. The executable will have no version or icon."),
        result => panic!("could not compile Windows resources: {result:?}"),
    }
}
