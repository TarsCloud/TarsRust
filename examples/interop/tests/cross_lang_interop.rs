use std::env;
use std::fs;
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

struct ChildGuard {
    name: String,
    child: Child,
}

impl ChildGuard {
    fn new(name: impl Into<String>, child: Child) -> Self {
        Self {
            name: name.into(),
            child,
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        eprintln!("[interop] stopped {} server", self.name);
    }
}

fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().expect("local_addr").port()
}

fn wait_for_port(port: u16, guard: &mut ChildGuard, timeout: Duration, log_file: &Path) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok(Some(status)) = guard.child.try_wait() {
            let log_text = fs::read_to_string(log_file).unwrap_or_default();
            panic!(
                "{} server exited prematurely with {} before listening on 127.0.0.1:{}\n--- log ---\n{}",
                guard.name, status, port, log_text
            );
        }
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            // Brief settle time so servant adapter finishes binding/accept loop init.
            thread::sleep(Duration::from_millis(100));
            return;
        }
        thread::sleep(Duration::from_millis(50));
    }
    let log_text = fs::read_to_string(log_file).unwrap_or_default();
    panic!(
        "timed out waiting for {} server on 127.0.0.1:{}\n--- log ---\n{}",
        guard.name, port, log_text
    );
}

fn run_checked(cmd: &mut Command, label: &str) -> String {
    let output = cmd
        .output()
        .unwrap_or_else(|e| panic!("failed to spawn {}: {}", label, e));
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    if !output.status.success() {
        panic!(
            "{} failed with status {}\n--- stdout ---\n{}\n--- stderr ---\n{}",
            label, output.status, stdout, stderr
        );
    }
    stdout
}

fn git_common_repo_root(repo_root: &Path) -> Option<PathBuf> {
    let out = Command::new("git")
        .current_dir(repo_root)
        .args(["rev-parse", "--git-common-dir"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let raw = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if raw.is_empty() {
        return None;
    }
    let git_dir = PathBuf::from(&raw);
    let abs = if git_dir.is_absolute() {
        git_dir
    } else {
        repo_root.join(git_dir)
    };
    abs.parent().map(|p| p.to_path_buf())
}

fn resolve_deps(repo_root: &Path, manifest_dir: &Path) -> (PathBuf, PathBuf) {
    let mut candidate_deps_dirs = vec![repo_root.join("target").join("interop-deps")];
    if let Some(common_root) = git_common_repo_root(repo_root) {
        let common_deps = common_root.join("target").join("interop-deps");
        if !candidate_deps_dirs.contains(&common_deps) {
            candidate_deps_dirs.push(common_deps);
        }
    }

    let find_tarsgo = || -> Option<PathBuf> {
        if let Ok(v) = env::var("TARSGO_DIR") {
            let p = PathBuf::from(v);
            if p.join("go.mod").is_file() {
                return Some(p);
            }
        }
        for dir in &candidate_deps_dirs {
            let p = dir.join("TarsGo");
            if p.join("go.mod").is_file() {
                return Some(p);
            }
        }
        None
    };

    let find_tarscpp = || -> Option<PathBuf> {
        if let Ok(v) = env::var("TARSCPP_INSTALL_DIR") {
            let p = PathBuf::from(v);
            if p.join("lib/libtarsservant.a").is_file() {
                return Some(p);
            }
        }
        for dir in &candidate_deps_dirs {
            let p = dir.join("tarscpp-install");
            if p.join("lib/libtarsservant.a").is_file() {
                return Some(p);
            }
        }
        None
    };

    if let (Some(go_dir), Some(cpp_dir)) = (find_tarsgo(), find_tarscpp()) {
        return (go_dir, cpp_dir);
    }

    // Auto-bootstrap deps via prepare_deps.sh into local target/interop-deps/
    let script = manifest_dir.join("prepare_deps.sh");
    eprintln!(
        "[interop] deps not found locally; running {} ...",
        script.display()
    );
    let mut cmd = Command::new("bash");
    cmd.arg(&script).current_dir(repo_root);
    run_checked(&mut cmd, "prepare_deps.sh");

    let go_dir = find_tarsgo().expect("TarsGo not found even after prepare_deps.sh");
    let cpp_dir = find_tarscpp().expect("TarsCpp install not found even after prepare_deps.sh");
    (go_dir, cpp_dir)
}

fn copy_file(src: &Path, dst: &Path) {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::copy(src, dst)
        .unwrap_or_else(|e| panic!("copy {} -> {}: {}", src.display(), dst.display(), e));
}

fn build_go_binaries(
    manifest_dir: &Path,
    go_build_dir: &Path,
    bin_dir: &Path,
    tarsgo_dir: &Path,
) -> (PathBuf, PathBuf) {
    copy_file(
        &manifest_dir.join("go/server/main.go"),
        &go_build_dir.join("server/main.go"),
    );
    copy_file(
        &manifest_dir.join("go/client/main.go"),
        &go_build_dir.join("client/main.go"),
    );

    let go_mod = format!(
        "module tars-interop-go\n\ngo 1.21\n\nrequire github.com/TarsCloud/TarsGo v1.4.6\n\nreplace github.com/TarsCloud/TarsGo => {}\n",
        tarsgo_dir.display()
    );
    fs::write(go_build_dir.join("go.mod"), go_mod).expect("write go.mod");

    let tarsgo_sum = tarsgo_dir.join("go.sum");
    if tarsgo_sum.is_file() {
        copy_file(&tarsgo_sum, &go_build_dir.join("go.sum"));
    }

    // Ensure go.mod/go.sum indirect deps from local TarsGo are resolved cleanly.
    run_checked(
        Command::new("go")
            .current_dir(go_build_dir)
            .args(["mod", "tidy"]),
        "go mod tidy",
    );

    let go_server_bin = bin_dir.join("interop-go-server");
    let go_client_bin = bin_dir.join("interop-go-client");

    run_checked(
        Command::new("go")
            .current_dir(go_build_dir)
            .args(["build", "-o"])
            .arg(&go_server_bin)
            .arg("./server"),
        "go build interop-go-server",
    );
    run_checked(
        Command::new("go")
            .current_dir(go_build_dir)
            .args(["build", "-o"])
            .arg(&go_client_bin)
            .arg("./client"),
        "go build interop-go-client",
    );

    (go_server_bin, go_client_bin)
}

fn build_cpp_binaries(
    manifest_dir: &Path,
    cpp_gen_dir: &Path,
    bin_dir: &Path,
    tarscpp_install_dir: &Path,
) -> (PathBuf, PathBuf) {
    let compiler = if cfg!(target_os = "macos") {
        "clang++"
    } else {
        "c++"
    };

    let include_tarscpp = tarscpp_install_dir.join("include");
    let lib_tarscpp = tarscpp_install_dir.join("lib");

    let compile_one = |src: &Path, out_bin: &Path, label: &str| {
        let mut cmd = Command::new(compiler);
        cmd.args([
            "-std=c++17",
            "-fsigned-char",
            "-Wno-deprecated-declarations",
        ])
        .arg(format!("-I{}", include_tarscpp.display()))
        .arg(format!("-I{}", cpp_gen_dir.display()))
        .arg(src)
        .arg(format!("-L{}", lib_tarscpp.display()))
        .args(["-ltarsservant", "-ltarsutil"]);
        if cfg!(target_os = "macos") {
            cmd.arg("-liconv");
        }
        cmd.args(["-lpthread", "-ldl", "-o"]).arg(out_bin);
        run_checked(&mut cmd, label);
    };

    let cpp_server_bin = bin_dir.join("interop-cpp-server");
    let cpp_client_bin = bin_dir.join("interop-cpp-client");
    compile_one(
        &manifest_dir.join("cpp/server.cpp"),
        &cpp_server_bin,
        "compile interop-cpp-server",
    );
    compile_one(
        &manifest_dir.join("cpp/client.cpp"),
        &cpp_client_bin,
        "compile interop-cpp-client",
    );

    (cpp_server_bin, cpp_client_bin)
}

#[test]
fn cross_language_3x3_rpc_matrix() {
    if env::var("TARS_SKIP_CROSS_LANG").as_deref() == Ok("1") {
        eprintln!("[interop] TARS_SKIP_CROSS_LANG=1 set; skipping 3x3 cross-language test");
        return;
    }

    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let repo_root = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root")
        .to_path_buf();
    let protoc_dir = repo_root.join("protoc");
    let idl_path = manifest_dir.join("idl/interop.tars");

    let (tarsgo_dir, tarscpp_install_dir) = resolve_deps(&repo_root, &manifest_dir);
    eprintln!(
        "[interop] deps resolved:\n  TARSGO_DIR={}\n  TARSCPP_INSTALL_DIR={}",
        tarsgo_dir.display(),
        tarscpp_install_dir.display()
    );

    // Fresh build directory inside gitignored target/
    let build_root = repo_root.join("target/interop-build");
    let gen_rust_dir = build_root.join("gen/rust");
    let gen_cpp_dir = build_root.join("gen/cpp");
    let go_build_dir = build_root.join("go");
    let gen_go_dir = go_build_dir.join("gen");
    let bin_dir = build_root.join("bin");
    let runtime_dir = build_root.join("runtime");

    let _ = fs::remove_dir_all(&build_root);
    fs::create_dir_all(&bin_dir).expect("create bin dir");
    fs::create_dir_all(&runtime_dir).expect("create runtime dir");

    // 1. Generate fresh Rust, Go, and C++ bindings using OUR OWN tarsc!
    eprintln!("[interop] generating Rust, Go, and C++ code via tarsc ...");
    run_checked(
        Command::new("go")
            .current_dir(&protoc_dir)
            .args([
                "run",
                "./cmd/tarsc",
                "-o",
                &format!("rust:{}", gen_rust_dir.display()),
                "-o",
                &format!("go:{}", gen_go_dir.display()),
                "-o",
                &format!("cpp:{}", gen_cpp_dir.display()),
            ])
            .arg(&idl_path),
        "tarsc codegen (rust + go + cpp)",
    );

    assert!(
        gen_rust_dir.join("interop.rs").is_file(),
        "tarsc did not generate interop.rs"
    );
    assert!(
        gen_go_dir.join("interopapp/interop.go").is_file(),
        "tarsc did not generate interopapp/interop.go"
    );
    assert!(
        gen_cpp_dir.join("interop.h").is_file(),
        "tarsc did not generate interop.h"
    );

    // 2. Build Go and C++ server & client binaries against freshly generated bindings.
    eprintln!("[interop] building Go server & client ...");
    let (go_server_bin, go_client_bin) =
        build_go_binaries(&manifest_dir, &go_build_dir, &bin_dir, &tarsgo_dir);

    eprintln!("[interop] building C++ server & client ...");
    let (cpp_server_bin, cpp_client_bin) =
        build_cpp_binaries(&manifest_dir, &gen_cpp_dir, &bin_dir, &tarscpp_install_dir);

    let rust_server_bin = PathBuf::from(env!("CARGO_BIN_EXE_interop-rust-server"));
    let rust_client_bin = PathBuf::from(env!("CARGO_BIN_EXE_interop-rust-client"));

    // 3. Allocate ephemeral ports and start all 3 servers.
    let rust_port = free_port();
    let go_port = free_port();
    let go_local_port = free_port();
    let cpp_port = free_port();

    // 3a. Spawn Rust server
    let rust_log = runtime_dir.join("rust_server.log");
    let rust_log_file = fs::File::create(&rust_log).expect("create rust log");
    let rust_log_err = rust_log_file.try_clone().expect("clone log");
    let mut rust_server = ChildGuard::new(
        "Rust",
        Command::new(&rust_server_bin)
            .arg(format!("127.0.0.1:{}", rust_port))
            .stdout(Stdio::from(rust_log_file))
            .stderr(Stdio::from(rust_log_err))
            .spawn()
            .expect("spawn Rust server"),
    );

    // 3b. Spawn Go server
    let go_logs_dir = runtime_dir.join("go-logs");
    fs::create_dir_all(&go_logs_dir).expect("create go logs dir");
    let go_conf_path = runtime_dir.join("go_server.conf");
    let go_conf = format!(
        r#"<tars>
  <application>
    <server>
      app=InteropApp
      server=InteropServer
      local=tcp -h 127.0.0.1 -p {go_local_port} -t 10000
      logpath={log_dir}
      <InteropApp.InteropServer.InteropObjAdapter>
        allow
        endpoint=tcp -h 127.0.0.1 -p {go_port} -t 60000
        handlegroup=InteropApp.InteropServer.InteropObjAdapter
        maxconns=1000
        protocol=tars
        queuecap=10000
        queuetimeout=60000
        servant=InteropApp.InteropServer.InteropObj
        shmcap=0
        shmkey=0
        threads=4
      </InteropApp.InteropServer.InteropObjAdapter>
    </server>
  </application>
</tars>
"#,
        go_local_port = go_local_port,
        go_port = go_port,
        log_dir = go_logs_dir.display(),
    );
    fs::write(&go_conf_path, go_conf).expect("write go_server.conf");

    let go_log = runtime_dir.join("go_server.log");
    let go_log_file = fs::File::create(&go_log).expect("create go log");
    let go_log_err = go_log_file.try_clone().expect("clone go log");
    let mut go_server = ChildGuard::new(
        "Go",
        Command::new(&go_server_bin)
            .arg(format!("--config={}", go_conf_path.display()))
            .stdout(Stdio::from(go_log_file))
            .stderr(Stdio::from(go_log_err))
            .spawn()
            .expect("spawn Go server"),
    );

    // 3c. Spawn C++ server
    let cpp_logs_dir = runtime_dir.join("cpp-logs");
    fs::create_dir_all(&cpp_logs_dir).expect("create cpp logs dir");
    let cpp_conf_path = runtime_dir.join("cpp_server.conf");
    let cpp_conf = format!(
        r#"<tars>
  <application>
    <client>
      sync-invoke-timeout=5000
      sendqueuelimit=100000
      asyncqueuecap=100000
      asyncthread=2
      netthread=1
      modulename=InteropApp.InteropServer
    </client>
    <server>
      closecout=0
      app=InteropApp
      server=InteropServer
      basepath={cpp_dir}
      datapath={cpp_dir}
      logpath={cpp_dir}
      netthread=2
      <InteropAdapter>
        endpoint=tcp -h 127.0.0.1 -p {cpp_port} -t 60000
        allow=
        maxconns=1000
        threads=4
        servant=InteropApp.InteropServer.InteropObj
        queuecap=10000
        protocol=tars
      </InteropAdapter>
    </server>
  </application>
</tars>
"#,
        cpp_dir = cpp_logs_dir.display(),
        cpp_port = cpp_port,
    );
    fs::write(&cpp_conf_path, cpp_conf).expect("write cpp_server.conf");

    let cpp_log = runtime_dir.join("cpp_server.log");
    let cpp_log_file = fs::File::create(&cpp_log).expect("create cpp log");
    let cpp_log_err = cpp_log_file.try_clone().expect("clone cpp log");
    let mut cpp_server = ChildGuard::new(
        "C++",
        Command::new(&cpp_server_bin)
            .arg(format!("--config={}", cpp_conf_path.display()))
            .stdout(Stdio::from(cpp_log_file))
            .stderr(Stdio::from(cpp_log_err))
            .spawn()
            .expect("spawn C++ server"),
    );

    wait_for_port(rust_port, &mut rust_server, Duration::from_secs(10), &rust_log);
    wait_for_port(go_port, &mut go_server, Duration::from_secs(10), &go_log);
    wait_for_port(cpp_port, &mut cpp_server, Duration::from_secs(10), &cpp_log);

    eprintln!(
        "[interop] all 3 servers ready: Rust=127.0.0.1:{}, Go=127.0.0.1:{}, C++=127.0.0.1:{}",
        rust_port, go_port, cpp_port
    );

    // 4. Execute ALL 3x3 = 9 cross-language RPC matrix pairs!
    let clients: [(&str, &Path, &str); 3] = [
        ("Rust", &rust_client_bin, "RUST_CLIENT_OK"),
        ("Go", &go_client_bin, "GO_CLIENT_OK"),
        ("C++", &cpp_client_bin, "CPP_CLIENT_OK"),
    ];
    let servers: [(&str, u16); 3] = [
        ("Rust", rust_port),
        ("Go", go_port),
        ("C++", cpp_port),
    ];

    let mut passed = 0;
    for (client_name, client_bin, ok_marker) in &clients {
        for (server_name, port) in &servers {
            let pair = format!("{} Client -> {} Server", client_name, server_name);
            let target = format!("127.0.0.1:{}", port);
            eprintln!("[interop] running [{}/9] {} ({}) ...", passed + 1, pair, target);
            let stdout = run_checked(Command::new(client_bin).arg(&target), &pair);
            assert!(
                stdout.contains(ok_marker),
                "{} did not print expected marker '{}'; stdout:\n{}",
                pair,
                ok_marker,
                stdout
            );
            passed += 1;
            eprintln!("[interop] PASS [{}/9] {}", passed, pair);
        }
    }

    assert_eq!(passed, 9, "expected all 9 cross-language pairs to pass");
    eprintln!("[interop] ALL 9/9 CROSS-LANGUAGE PAIRS PASSED!");

    // Explicitly drop server guards at end of test
    drop(cpp_server);
    drop(go_server);
    drop(rust_server);
}
