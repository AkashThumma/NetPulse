use std::env;
use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-env-changed=NPCAP_SDK");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let lib_subpath = match arch.as_str() {
        "x86_64" => "Lib/x64",
        "aarch64" => "Lib/ARM64",
        _ => "Lib",
    };

    if let Ok(sdk_dir) = env::var("NPCAP_SDK") {
        let candidate = PathBuf::from(sdk_dir).join(lib_subpath);
        if candidate.is_dir() {
            println!("cargo:rustc-link-search=native={}", candidate.display());
            return;
        }
    }

    let default_sdk = PathBuf::from("C:/npcap-sdk").join(lib_subpath);
    if default_sdk.is_dir() {
        println!("cargo:rustc-link-search=native={}", default_sdk.display());
    }
}
