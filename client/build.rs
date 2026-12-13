use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=csrc/media_decoder.c");
    println!("cargo:rerun-if-env-changed=FFMPEG_DIR");
    println!("cargo:rerun-if-changed=../.git/HEAD");

    let git_sha = Command::new("git")
        .args(["rev-parse", "--short=7", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "dev".to_owned());
    println!("cargo:rustc-env=PINNACE_GIT_SHA={git_sha}");

    let mut build = cc::Build::new();
    build.file("csrc/media_decoder.c");
    build.warnings(true);

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();

    if target_os == "windows" {
        let ffmpeg_dir = env::var("FFMPEG_DIR")
            .map(PathBuf::from)
            .expect("FFMPEG_DIR must be set on Windows (pointing to FFmpeg dev root with include/ and lib/)");
        let include_dir = ffmpeg_dir.join("include");
        let lib_dir = ffmpeg_dir.join("lib");
        build.include(&include_dir);
        build.compile("pinnace_media_shim");

        println!("cargo:rustc-link-search=native={}", lib_dir.display());
        println!("cargo:rustc-link-lib=avcodec");
        println!("cargo:rustc-link-lib=swscale");
        println!("cargo:rustc-link-lib=swresample");
        println!("cargo:rustc-link-lib=avutil");
        println!("cargo:rustc-link-lib=bcrypt");
        println!("cargo:rustc-link-lib=ole32");
        println!("cargo:rustc-link-lib=uuid");
        println!("cargo:rustc-link-lib=user32");
    } else {
        let libs = ["libavcodec", "libswscale", "libavutil", "libswresample"];
        for lib_name in libs {
            let lib = pkg_config::Config::new()
                .probe(lib_name)
                .unwrap_or_else(|e| panic!("pkg-config failed to find {lib_name}: {e}"));
            for path in &lib.include_paths {
                build.include(path);
            }
        }
        build.compile("pinnace_media_shim");
    }
}
