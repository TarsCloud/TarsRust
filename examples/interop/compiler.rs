// Shared by the build script and the cross-language runner. Use the same
// absolute executable even when child processes change working directory.
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

pub fn command(repo: &Path, track: bool) -> Command {
    let mut resolver = if cfg!(windows) {
        let mut cmd = Command::new("powershell.exe");
        cmd.args(["-NoProfile", "-NonInteractive", "-File"])
            .arg(repo.join("scripts/install-tarsc.ps1"))
            .arg("-Ensure");
        cmd
    } else {
        let mut cmd = Command::new("sh");
        cmd.arg(repo.join("scripts/install-tarsc.sh"))
            .arg("--ensure");
        cmd
    };
    if matches!(
        std::env::var("CARGO_NET_OFFLINE").as_deref(),
        Ok("true" | "1")
    ) {
        resolver.env("TARSC_OFFLINE", "1");
    }
    let output = resolver.output().expect("run tarsc resolver");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let tool = PathBuf::from(
        String::from_utf8(output.stdout)
            .expect("compiler path")
            .trim_end(),
    );
    assert!(tool.is_absolute() && tool.is_file(), "Invalid tarsc path");
    if track {
        for key in [
            "TARSC_EXECUTABLE",
            "TARSC_BIN",
            "TARSC_CACHE_DIR",
            "TARSC_ASSETS_DIR",
            "TARSC_AUTO_INSTALL",
            "TARSC_OFFLINE",
            "TARSC_MIRROR",
            "CARGO_NET_OFFLINE",
            "PATH",
        ] {
            println!("cargo:rerun-if-env-changed={key}");
        }
        for path in [
            repo.join("tarsc.lock"),
            repo.join("scripts/install-tarsc.sh"),
            repo.join("scripts/install-tarsc.ps1"),
            tool.clone(),
        ] {
            println!("cargo:rerun-if-changed={}", path.display());
        }
    }
    Command::new(tool)
}

// All IDLs under this example's idl/ directory belong to one generation unit.
fn collect(dir: &Path, inputs: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("read IDL directory") {
        let entry = entry.expect("read IDL entry");
        let path = entry.path();
        if entry.file_type().expect("IDL file type").is_dir() {
            collect(&path, inputs);
        } else if path.extension().is_some_and(|ext| ext == "tars") {
            inputs.push(path);
        }
    }
}

pub fn inputs(dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    collect(dir, &mut files);
    files.sort();
    assert!(
        files.contains(&dir.join("interop.tars")),
        "missing idl/interop.tars"
    );
    files
}
