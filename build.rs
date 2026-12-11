use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=assets/icon.ico");
    println!("cargo:rerun-if-changed=assets/icon.png");
    println!("cargo:rerun-if-env-changed=YY_THUNKS_OBJ");
    if env::var("CARGO_CFG_WINDOWS").is_err() {
        return;
    }

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR not set"));
    let icon_path = manifest_dir.join("assets").join("icon.ico");
    assert!(icon_path.is_file(), "Missing icon file: {}", icon_path.display());

    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_env == "gnu" {
        compile_gnu_resource(&icon_path);
    } else {
        let mut res = winres::WindowsResource::new();
        res.set_icon(icon_path.to_str().expect("Invalid UTF-8 icon path"));
        res.compile().expect("Failed to compile Windows resources");
    }

    if let Ok(thunks_obj) = env::var("YY_THUNKS_OBJ") {
        let trimmed = thunks_obj.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            assert!(p.is_file(), "YY_THUNKS_OBJ not found: {}", p.display());
            println!("cargo:rustc-link-arg={}", p.display());
            if target_env == "msvc" {
                println!("cargo:rustc-link-arg=/SUBSYSTEM:WINDOWS,6.01");
            }
        }
    }
}

fn compile_gnu_resource(icon_path: &PathBuf) {
    // Dùng thư mục tạm để tránh lỗi windres.exe khi đường dẫn workspace chứa ký tự '&'
    let tmp = env::temp_dir().join("tax_updater_winres");
    fs::create_dir_all(&tmp).expect("Failed to create temp dir for windres");

    let icon_dst = tmp.join("icon.ico");
    fs::copy(icon_path, &icon_dst).expect("Failed to copy icon.ico to temp dir");

    let rc_path = tmp.join("resource.rc");
    fs::write(&rc_path, "1 ICON \"icon.ico\"\n").expect("Failed to write resource.rc");

    let tmp_obj = tmp.join("resource.o");
    let status = Command::new("windres.exe")
        .current_dir(&tmp)
        .args(["resource.rc", "-O", "coff", "-o", "resource.o"])
        .status()
        .expect("Failed to run windres.exe");
    assert!(status.success(), "windres.exe failed");

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR not set"));
    let out_obj = out_dir.join("tax_updater_res.o");
    fs::copy(&tmp_obj, &out_obj).expect("Failed to copy resource.o to OUT_DIR");

    // Truyền trực tiếp file .o cho linker để giữ nguyên section .rsrc (RT_GROUP_ICON)
    println!("cargo:rustc-link-arg={}", out_obj.display());
}
