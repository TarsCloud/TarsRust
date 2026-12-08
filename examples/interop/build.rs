use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let repo_root = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root")
        .to_path_buf();
    let protoc_dir = repo_root.join("protoc");
    let idl_path = manifest_dir.join("idl").join("interop.tars");
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));

    println!("cargo:rerun-if-changed={}", idl_path.display());
    println!(
        "cargo:rerun-if-changed={}",
        protoc_dir
            .join("pkg/generator/rust/generator.go")
            .display()
    );
    println!(
        "cargo:rerun-if-changed={}",
        protoc_dir.join("cmd/tarsc/main.go").display()
    );

    let out_arg = format!("rust:{}", out_dir.display());
    let output = Command::new("go")
        .current_dir(&protoc_dir)
        .args(["run", "./cmd/tarsc", "-o", &out_arg])
        .arg(&idl_path)
        .output()
        .expect("failed to invoke `go run ./cmd/tarsc` to generate Rust bindings");

    if !output.status.success() {
        panic!(
            "tarsc failed generating Rust bindings:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    let generated_path = out_dir.join("interop.rs");
    let generated = fs::read_to_string(&generated_path).expect("read generated interop.rs");

    // Strip file-level inner `#![allow(...)]` attribute so the generated file can be
    // included cleanly inside `pub mod interop { include!(...); }` in src/lib.rs.
    let mut sanitized = String::with_capacity(generated.len());
    for line in generated.lines() {
        if line.trim_start().starts_with("#![allow(") {
            sanitized.push_str("// stripped inner allow attribute for include!\n");
        } else {
            sanitized.push_str(line);
            sanitized.push('\n');
        }
    }
    fs::write(out_dir.join("interop_inc.rs"), sanitized).expect("write interop_inc.rs");
}
