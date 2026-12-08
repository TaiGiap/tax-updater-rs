use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=assets/icon.ico");
    if env::var("CARGO_CFG_WINDOWS").is_err() {
        return;
    }

    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_env == "gnu" {
        compile_gnu_resource();
    } else {
        let mut res = winres::WindowsResource::new();
        res.set_icon("assets/icon.ico");
        res.compile().expect("Failed to compile Windows resources");
    }
}

fn compile_gnu_resource() {
    // Dùng thư mục tạm để tránh lỗi windres.exe khi đường dẫn workspace chứa ký tự '&'
    let tmp = env::temp_dir().join("tax_updater_winres");
    fs::create_dir_all(&tmp).expect("Failed to create temp dir for windres");

    let icon_dst = tmp.join("icon.ico");
    fs::copy("assets/icon.ico", &icon_dst).expect("Failed to copy icon.ico to temp dir");

    let rc_path = tmp.join("resource.rc");
    fs::write(&rc_path, "1 ICON \"icon.ico\"\n").expect("Failed to write resource.rc");

    let obj_path = tmp.join("resource.o");
    let status = Command::new("windres.exe")
        .current_dir(&tmp)
        .args(["resource.rc", "-O", "coff", "-o", "resource.o"])
        .status()
        .expect("Failed to run windres.exe");
    assert!(status.success(), "windres.exe failed");

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR not set"));
    let lib_path = out_dir.join("libtax_updater_res.a");
    let ar_status = Command::new("ar.exe")
        .arg("rcs")
        .arg(&lib_path)
        .arg(&obj_path)
        .status()
        .expect("Failed to run ar.exe");
    assert!(ar_status.success(), "ar.exe failed");

    println!("cargo:rustc-link-search=native={}", out_dir.display());
    println!("cargo:rustc-link-lib=static=tax_updater_res");
}
