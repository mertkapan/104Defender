fn main() {
    tauri_build::build();

    #[cfg(windows)]
    if let Ok(out_dir) = std::env::var("OUT_DIR") {
        let gnu_res = std::path::Path::new(&out_dir).join("libresource.a");
        if gnu_res.exists() {
            println!("cargo:rustc-link-arg-tests={}", gnu_res.display());
        }
    }
}
