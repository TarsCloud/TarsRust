use std::env;
use std::fs;
use std::path::PathBuf;
mod compiler;

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let repo_root = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root")
        .to_path_buf();
    let idl_dir = manifest_dir.join("idl");
    let inputs = compiler::inputs(&idl_dir);
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));

    println!("cargo:rerun-if-changed=compiler.rs");
    println!("cargo:rerun-if-changed=idl");

    let mut modules = String::new();
    let mut names = std::collections::HashSet::new();
    for file in &inputs {
        let name = file.file_stem().unwrap().to_str().expect("UTF-8 IDL name");
        assert!(
            name.starts_with(|c: char| c.is_ascii_lowercase())
                && name
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'),
            "use snake_case IDL filenames in this example: {}",
            file.display()
        );
        assert!(names.insert(name), "duplicate IDL basename: {name}");
        let generated = out_dir.join(format!("{name}.rs"));
        modules.push_str(&format!("#[path = {generated:?}] pub mod {name};\n"));
    }

    let out_arg = format!("rust:{}", out_dir.display());
    let output = compiler::command(&repo_root, true)
        .args(["-o", &out_arg])
        .arg("-I")
        .arg(&idl_dir)
        .args(&inputs)
        .output()
        .expect("failed to execute the selected Tars compiler");

    if !output.status.success() {
        panic!(
            "tarsc failed generating Rust bindings:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    // Path modules retain tarsc's inner attributes and support super::peer imports.
    fs::write(out_dir.join("generated_modules.inc"), modules).expect("write module list");
}
