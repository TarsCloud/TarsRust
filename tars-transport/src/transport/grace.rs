//! Graceful restart and Unix file-descriptor inheritance utilities
//!
//! Aligns with `TarsGo/tars/util/grace/` (`grace.go`, `signal_unix.go`, `signal_windows.go`)
//! and `TarsGo/tars/application.go` (`graceRestart`).
//!
//! On Unix systems, listening TCP/UDP socket file descriptors can be inherited across
//! `exec` via environment variables `LISTEN_FD_INHERIT_<proto>_<addr>=<fd>` and
//! `GRACE_RESTART=1`, coordinated with `SIGUSR1` (trigger restart) and `SIGUSR2`
//! (graceful shutdown of parent).
//!
//! On non-Unix platforms, clean no-op stubs are provided.

use std::collections::HashMap;
use std::sync::OnceLock;
use parking_lot::Mutex;
use tars_core::{Result, TarsError};

/// Environment variable prefix marking inherited listening file descriptors.
pub const INHERIT_FD_PREFIX: &str = "LISTEN_FD_INHERIT";

/// Environment variable set to `"1"` in the child process during a graceful restart.
pub const GRACE_RESTART_ENV: &str = "GRACE_RESTART";

/// Global registry of active listening file descriptors: `key -> raw_fd`.
static LISTEN_FDS: OnceLock<Mutex<HashMap<String, i32>>> = OnceLock::new();

fn listen_fds() -> &'static Mutex<HashMap<String, i32>> {
    LISTEN_FDS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Build the environment variable key for an inherited socket FD.
pub fn inherit_fd_key(proto: &str, addr: &str) -> String {
    format!("{}_{}_{}", INHERIT_FD_PREFIX, proto, addr)
}

/// Returns `true` if the current process was started as part of a graceful restart
/// (`GRACE_RESTART=1`).
pub fn is_grace_restart() -> bool {
    std::env::var(GRACE_RESTART_ENV).ok().as_deref() == Some("1")
}

/// Return all inherited listen FDs advertised in the process environment
/// (`LISTEN_FD_INHERIT_<proto>_<addr>=<fd>`).
pub fn inherit_fds() -> HashMap<String, i32> {
    let prefix = format!("{}_", INHERIT_FD_PREFIX);
    let mut map = HashMap::new();
    for (k, v) in std::env::vars() {
        if k.starts_with(&prefix) {
            if let Ok(fd) = v.parse::<i32>() {
                if fd >= 0 {
                    map.insert(k, fd);
                }
            }
        }
    }
    map
}

/// Return a snapshot of all currently registered listening FDs.
pub fn get_all_listen_fds() -> HashMap<String, i32> {
    listen_fds().lock().clone()
}

/// Register an active listening file descriptor under `(proto, addr)`.
pub fn register_listen_fd(proto: &str, addr: &str, fd: i32) {
    #[cfg(unix)]
    {
        listen_fds().lock().insert(inherit_fd_key(proto, addr), fd);
    }
    #[cfg(not(unix))]
    {
        let _ = (proto, addr, fd);
    }
}

/// Unregister a listening file descriptor when its listener/socket is closed.
pub fn unregister_listen_fd(proto: &str, addr: &str) {
    listen_fds().lock().remove(&inherit_fd_key(proto, addr));
}

#[cfg(unix)]
mod unix_sys {
    use std::ffi::c_int;
    use std::io;
    use std::os::unix::io::RawFd;

    pub const F_GETFD: c_int = 1;
    pub const F_SETFD: c_int = 2;
    pub const FD_CLOEXEC: c_int = 1;

    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    pub const SIGUSR2: c_int = 31;

    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub const SIGUSR2: c_int = 12;

    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "linux",
        target_os = "android"
    )))]
    pub const SIGUSR2: c_int = 12;

    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    pub mod sockopt {
        use std::ffi::c_int;
        pub const SOL_SOCKET: c_int = 0xffff;
        pub const SO_KEEPALIVE: c_int = 0x0008;
        pub const SO_SNDBUF: c_int = 0x1001;
        pub const SO_RCVBUF: c_int = 0x1002;
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub mod sockopt {
        use std::ffi::c_int;
        pub const SOL_SOCKET: c_int = 1;
        pub const SO_SNDBUF: c_int = 7;
        pub const SO_RCVBUF: c_int = 8;
        pub const SO_KEEPALIVE: c_int = 9;
    }

    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "linux",
        target_os = "android"
    )))]
    pub mod sockopt {
        use std::ffi::c_int;
        pub const SOL_SOCKET: c_int = 1;
        pub const SO_SNDBUF: c_int = 7;
        pub const SO_RCVBUF: c_int = 8;
        pub const SO_KEEPALIVE: c_int = 9;
    }

    extern "C" {
        pub fn dup(oldfd: RawFd) -> RawFd;
        pub fn dup2(oldfd: RawFd, newfd: RawFd) -> RawFd;
        pub fn close(fd: RawFd) -> c_int;
        pub fn fcntl(fd: RawFd, cmd: c_int, ...) -> c_int;
        pub fn kill(pid: i32, sig: c_int) -> c_int;
        pub fn getppid() -> i32;
        pub fn setsockopt(
            socket: RawFd,
            level: c_int,
            name: c_int,
            value: *const std::ffi::c_void,
            option_len: u32,
        ) -> c_int;
        #[cfg(test)]
        pub fn getsockopt(
            socket: RawFd,
            level: c_int,
            name: c_int,
            value: *mut std::ffi::c_void,
            option_len: *mut u32,
        ) -> c_int;
    }

    pub fn set_sockopt_i32(fd: RawFd, level: c_int, optname: c_int, val: c_int) -> io::Result<()> {
        let ret = unsafe {
            setsockopt(
                fd,
                level,
                optname,
                (&val as *const c_int).cast(),
                std::mem::size_of::<c_int>() as u32,
            )
        };
        if ret == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    #[cfg(test)]
    pub fn get_sockopt_i32(fd: RawFd, level: c_int, optname: c_int) -> io::Result<c_int> {
        let mut val: c_int = 0;
        let mut len: u32 = std::mem::size_of::<c_int>() as u32;
        let ret = unsafe {
            getsockopt(
                fd,
                level,
                optname,
                (&mut val as *mut c_int).cast(),
                &mut len,
            )
        };
        if ret == 0 {
            Ok(val)
        } else {
            Err(io::Error::last_os_error())
        }
    }
}

/// Apply TCP socket options (`SO_RCVBUF`, `SO_SNDBUF`, `SO_KEEPALIVE`, `TCP_NODELAY`)
/// to an accepted or connected `TcpStream`.
pub(crate) fn apply_tcp_socket_options(
    stream: &tokio::net::TcpStream,
    read_buffer: usize,
    write_buffer: usize,
    no_delay: bool,
    keep_alive: bool,
) {
    if let Err(e) = stream.set_nodelay(no_delay) {
        tracing::debug!("Failed to set TCP_NODELAY={}: {}", no_delay, e);
    }

    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        let fd = stream.as_raw_fd();
        if read_buffer > 0 {
            let sz = read_buffer.min(i32::MAX as usize) as std::ffi::c_int;
            if let Err(e) = unix_sys::set_sockopt_i32(
                fd,
                unix_sys::sockopt::SOL_SOCKET,
                unix_sys::sockopt::SO_RCVBUF,
                sz,
            ) {
                tracing::debug!("Failed to set SO_RCVBUF={}: {}", sz, e);
            }
        }
        if write_buffer > 0 {
            let sz = write_buffer.min(i32::MAX as usize) as std::ffi::c_int;
            if let Err(e) = unix_sys::set_sockopt_i32(
                fd,
                unix_sys::sockopt::SOL_SOCKET,
                unix_sys::sockopt::SO_SNDBUF,
                sz,
            ) {
                tracing::debug!("Failed to set SO_SNDBUF={}: {}", sz, e);
            }
        }
        if keep_alive {
            if let Err(e) = unix_sys::set_sockopt_i32(
                fd,
                unix_sys::sockopt::SOL_SOCKET,
                unix_sys::sockopt::SO_KEEPALIVE,
                1,
            ) {
                tracing::debug!("Failed to set SO_KEEPALIVE: {}", e);
            }
        }
    }

    #[cfg(not(unix))]
    {
        let _ = (read_buffer, write_buffer, keep_alive);
    }
}

/// Create a `tokio::net::TcpListener`, inheriting an existing listening FD from
/// `LISTEN_FD_INHERIT_tcp_<addr>` if present on Unix, or binding a new listener otherwise.
pub async fn create_tcp_listener(addr: &str) -> Result<tokio::net::TcpListener> {
    let key = inherit_fd_key("tcp", addr);

    #[cfg(unix)]
    {
        use std::os::unix::io::{AsRawFd, FromRawFd};

        if let Ok(val) = std::env::var(&key) {
            if let Ok(fd) = val.parse::<i32>() {
                if fd >= 3 {
                    // Duplicate the inherited FD so we can safely attempt conversion without
                    // closing an unexpected descriptor on error, and mark CLOEXEC on the live one.
                    let dup_fd = unsafe { unix_sys::dup(fd) };
                    if dup_fd >= 0 {
                        let _ = unsafe { unix_sys::fcntl(dup_fd, unix_sys::F_SETFD, unix_sys::FD_CLOEXEC) };
                        let std_listener = unsafe { std::net::TcpListener::from_raw_fd(dup_fd) };
                        if std_listener.set_nonblocking(true).is_ok() {
                            if let Ok(listener) = tokio::net::TcpListener::from_std(std_listener) {
                                // Close the original inherited fd now that we hold the dup'd listener
                                let _ = unsafe { unix_sys::close(fd) };
                                listen_fds().lock().insert(key, listener.as_raw_fd());
                                return Ok(listener);
                            }
                        }
                    }
                }
            }
        }

        let listener = tokio::net::TcpListener::bind(addr).await?;
        listen_fds().lock().insert(key, listener.as_raw_fd());
        Ok(listener)
    }

    #[cfg(not(unix))]
    {
        let _ = key;
        let listener = tokio::net::TcpListener::bind(addr).await?;
        Ok(listener)
    }
}

/// Create a `tokio::net::UdpSocket`, inheriting an existing bound FD from
/// `LISTEN_FD_INHERIT_udp_<addr>` if present on Unix, or binding a new socket otherwise.
pub async fn create_udp_socket(addr: &str) -> Result<tokio::net::UdpSocket> {
    let key = inherit_fd_key("udp", addr);

    #[cfg(unix)]
    {
        use std::os::unix::io::{AsRawFd, FromRawFd};

        if let Ok(val) = std::env::var(&key) {
            if let Ok(fd) = val.parse::<i32>() {
                if fd >= 3 {
                    let dup_fd = unsafe { unix_sys::dup(fd) };
                    if dup_fd >= 0 {
                        let _ = unsafe { unix_sys::fcntl(dup_fd, unix_sys::F_SETFD, unix_sys::FD_CLOEXEC) };
                        let std_socket = unsafe { std::net::UdpSocket::from_raw_fd(dup_fd) };
                        if std_socket.set_nonblocking(true).is_ok() {
                            if let Ok(socket) = tokio::net::UdpSocket::from_std(std_socket) {
                                let _ = unsafe { unix_sys::close(fd) };
                                listen_fds().lock().insert(key, socket.as_raw_fd());
                                return Ok(socket);
                            }
                        }
                    }
                }
            }
        }

        let socket = tokio::net::UdpSocket::bind(addr).await?;
        listen_fds().lock().insert(key, socket.as_raw_fd());
        Ok(socket)
    }

    #[cfg(not(unix))]
    {
        let _ = key;
        let socket = tokio::net::UdpSocket::bind(addr).await?;
        Ok(socket)
    }
}

/// Send `SIGUSR2` to the given process ID (typically the parent process after the
/// gracefully restarted child has bound/inherited all listeners).
///
/// No-op on non-Unix platforms.
pub fn signal_usr2(pid: i32) -> Result<()> {
    #[cfg(unix)]
    {
        if pid <= 0 {
            return Err(TarsError::Config(format!("Invalid PID for SIGUSR2: {}", pid)));
        }
        let ret = unsafe { unix_sys::kill(pid, unix_sys::SIGUSR2) };
        if ret == 0 {
            Ok(())
        } else {
            Err(TarsError::Transport(std::io::Error::last_os_error()))
        }
    }

    #[cfg(not(unix))]
    {
        let _ = pid;
        Ok(())
    }
}

/// If the current process was spawned via graceful restart (`GRACE_RESTART=1`),
/// send `SIGUSR2` to the parent process (`ppid > 1`) so it can begin graceful shutdown.
pub fn notify_parent_shutdown() -> Result<()> {
    #[cfg(unix)]
    {
        if is_grace_restart() {
            let ppid = unsafe { unix_sys::getppid() };
            if ppid > 1 {
                tracing::info!("Grace restart child notifying parent pid {} with SIGUSR2", ppid);
                return signal_usr2(ppid);
            }
        }
        Ok(())
    }

    #[cfg(not(unix))]
    {
        Ok(())
    }
}

/// Trigger a graceful restart by re-executing the current binary with `GRACE_RESTART=1`
/// and passing all currently registered listening FDs via `LISTEN_FD_INHERIT_<proto>_<addr>`.
///
/// Returns the spawned child process ID on Unix.
/// On non-Unix platforms, returns an unsupported configuration error.
pub fn grace_restart() -> Result<u32> {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;

        let exe = std::env::current_exe()
            .map_err(|e| TarsError::Config(format!("Failed to locate current executable: {}", e)))?;
        let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();

        // Snapshot registered listen FDs and duplicate them so the parent can safely keep running
        let registered: Vec<(String, i32)> = listen_fds()
            .lock()
            .iter()
            .map(|(k, &fd)| (k.clone(), fd))
            .collect();

        let mut duped: Vec<(String, i32, i32)> = Vec::with_capacity(registered.len());
        for (idx, (key, orig_fd)) in registered.into_iter().enumerate() {
            let d = unsafe { unix_sys::dup(orig_fd) };
            if d < 0 {
                // Clean up already-duped fds before returning
                for (_, dfd, _) in duped {
                    let _ = unsafe { unix_sys::close(dfd) };
                }
                return Err(TarsError::Transport(std::io::Error::last_os_error()));
            }
            // Mark CLOEXEC on our temporary parent copy so unrelated spawns don't inherit it
            let _ = unsafe { unix_sys::fcntl(d, unix_sys::F_SETFD, unix_sys::FD_CLOEXEC) };
            let target_fd = 3 + idx as i32;
            duped.push((key, d, target_fd));
        }

        // Build child environment: preserve existing env minus old LISTEN_FD_INHERIT_* and GRACE_RESTART
        let inherit_prefix = format!("{}_", INHERIT_FD_PREFIX);
        let mut child_envs: Vec<(std::ffi::OsString, std::ffi::OsString)> = std::env::vars_os()
            .filter(|(k, _)| {
                let ks = k.to_string_lossy();
                !ks.starts_with(&inherit_prefix) && ks != GRACE_RESTART_ENV
            })
            .collect();

        child_envs.push((GRACE_RESTART_ENV.into(), "1".into()));
        for (key, _, target_fd) in &duped {
            child_envs.push((key.into(), target_fd.to_string().into()));
        }

        let fd_pairs: Vec<(i32, i32)> = duped.iter().map(|(_, d, t)| (*d, *t)).collect();
        let parent_cleanup_fds: Vec<i32> = duped.iter().map(|(_, d, _)| *d).collect();

        let mut cmd = std::process::Command::new(&exe);
        cmd.args(&args).env_clear().envs(child_envs);

        // In the child (post-fork, pre-exec), remap all duplicated listen FDs to target FDs
        // 3..3+N without clobbering any source FD, and clear FD_CLOEXEC so they survive exec.
        unsafe {
            cmd.pre_exec(move || {
                let count = fd_pairs.len();
                if count == 0 {
                    return Ok(());
                }
                let max_target = 3 + count as i32;
                let mut staged: Vec<(i32, i32)> = Vec::with_capacity(count);

                // Pass 1: move any source FD that lies inside [3, max_target) above max_target
                for &(src, target) in &fd_pairs {
                    let mut safe_src = src;
                    if safe_src < max_target {
                        // Repeatedly dup until we get a descriptor >= max_target
                        let mut temps = Vec::new();
                        loop {
                            let next = unix_sys::dup(safe_src);
                            if next < 0 {
                                return Err(std::io::Error::last_os_error());
                            }
                            if next >= max_target {
                                safe_src = next;
                                break;
                            }
                            temps.push(next);
                        }
                        for t in temps {
                            let _ = unix_sys::close(t);
                        }
                    }
                    staged.push((safe_src, target));
                }

                // Pass 2: dup2 each staged FD onto its exact target FD and clear FD_CLOEXEC
                for &(safe_src, target) in &staged {
                    if safe_src != target {
                        if unix_sys::dup2(safe_src, target) < 0 {
                            return Err(std::io::Error::last_os_error());
                        }
                    }
                    let flags = unix_sys::fcntl(target, unix_sys::F_GETFD);
                    if flags >= 0 {
                        let _ = unix_sys::fcntl(target, unix_sys::F_SETFD, flags & !unix_sys::FD_CLOEXEC);
                    }
                }

                Ok(())
            });
        }

        let spawn_res = cmd.spawn();

        // Always close parent's temporary duped copies
        for fd in parent_cleanup_fds {
            let _ = unsafe { unix_sys::close(fd) };
        }

        let child = spawn_res.map_err(TarsError::Transport)?;
        tracing::info!("Grace restart spawned child pid {}", child.id());
        Ok(child.id())
    }

    #[cfg(not(unix))]
    {
        Err(TarsError::Config(
            "Graceful restart is only supported on Unix platforms".into(),
        ))
    }
}

/// Async signal handler for graceful restart (`SIGUSR1`) and graceful shutdown
/// (`SIGUSR2`, `SIGTERM`, `SIGINT`), matching `TarsGo/tars/util/grace/signal_unix.go`.
///
/// - On `SIGUSR1`: invokes `on_restart()` and continues listening for signals.
/// - On `SIGUSR2`, `SIGTERM`, or `SIGINT`: invokes `on_shutdown()` and returns.
/// - On non-Unix platforms: waits for `Ctrl-C` and invokes `on_shutdown()`.
pub async fn grace_signal_handler<F1, F2>(mut on_restart: F1, mut on_shutdown: F2)
where
    F1: FnMut(),
    F2: FnMut(),
{
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};

        let mut sig_usr1 = match signal(SignalKind::user_defined1()) {
            Ok(s) => s,
            Err(e) => {
                tracing::error!("Failed to install SIGUSR1 handler: {}", e);
                return;
            }
        };
        let mut sig_usr2 = match signal(SignalKind::user_defined2()) {
            Ok(s) => s,
            Err(e) => {
                tracing::error!("Failed to install SIGUSR2 handler: {}", e);
                return;
            }
        };
        let mut sig_term = match signal(SignalKind::terminate()) {
            Ok(s) => s,
            Err(e) => {
                tracing::error!("Failed to install SIGTERM handler: {}", e);
                return;
            }
        };
        let mut sig_int = match signal(SignalKind::interrupt()) {
            Ok(s) => s,
            Err(e) => {
                tracing::error!("Failed to install SIGINT handler: {}", e);
                return;
            }
        };

        loop {
            tokio::select! {
                _ = sig_usr1.recv() => {
                    on_restart();
                }
                _ = sig_usr2.recv() => {
                    on_shutdown();
                    break;
                }
                _ = sig_term.recv() => {
                    on_shutdown();
                    break;
                }
                _ = sig_int.recv() => {
                    on_shutdown();
                    break;
                }
            }
        }
    }

    #[cfg(not(unix))]
    {
        let _ = &mut on_restart;
        let _ = tokio::signal::ctrl_c().await;
        on_shutdown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_inherit_fd_key() {
        assert_eq!(
            inherit_fd_key("tcp", "0.0.0.0:10000"),
            "LISTEN_FD_INHERIT_tcp_0.0.0.0:10000"
        );
        assert_eq!(
            inherit_fd_key("udp", "127.0.0.1:9000"),
            "LISTEN_FD_INHERIT_udp_127.0.0.1:9000"
        );
    }

    #[tokio::test]
    async fn test_create_tcp_and_udp_and_sockopt() {
        let tcp = create_tcp_listener("127.0.0.1:0").await.unwrap();
        let addr = tcp.local_addr().unwrap();
        unregister_listen_fd("tcp", "127.0.0.1:0");

        let udp = create_udp_socket("127.0.0.1:0").await.unwrap();
        assert!(udp.local_addr().is_ok());
        unregister_listen_fd("udp", "127.0.0.1:0");

        // Verify socket options helper runs cleanly on a live TCP stream
        let accept_task = tokio::spawn(async move { tcp.accept().await.unwrap().0 });
        let client_stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let server_stream = accept_task.await.unwrap();
        apply_tcp_socket_options(&server_stream, 256 * 1024, 256 * 1024, true, true);
        assert!(server_stream.nodelay().unwrap());

        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            let ka = unix_sys::get_sockopt_i32(
                server_stream.as_raw_fd(),
                unix_sys::sockopt::SOL_SOCKET,
                unix_sys::sockopt::SO_KEEPALIVE,
            )
            .unwrap();
            assert_ne!(ka, 0, "SO_KEEPALIVE should be enabled");
        }
        drop(client_stream);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_tcp_listener_fd_inheritance() {
        use std::os::unix::io::AsRawFd;

        // Bind a real TCP listener and simulate passing its dup'd FD through env
        let orig = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let bound_addr = orig.local_addr().unwrap();
        let dup_fd = unsafe { unix_sys::dup(orig.as_raw_fd()) };
        assert!(dup_fd >= 3);

        let key = inherit_fd_key("tcp", &bound_addr.to_string());
        std::env::set_var(&key, dup_fd.to_string());

        let inherited = create_tcp_listener(&bound_addr.to_string()).await.unwrap();
        std::env::remove_var(&key);
        unregister_listen_fd("tcp", &bound_addr.to_string());

        assert_eq!(inherited.local_addr().unwrap(), bound_addr);
        drop(inherited);
        drop(orig);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_udp_socket_fd_inheritance() {
        use std::os::unix::io::AsRawFd;

        let orig = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let bound_addr = orig.local_addr().unwrap();
        let dup_fd = unsafe { unix_sys::dup(orig.as_raw_fd()) };
        assert!(dup_fd >= 3);

        let key = inherit_fd_key("udp", &bound_addr.to_string());
        std::env::set_var(&key, dup_fd.to_string());

        let inherited = create_udp_socket(&bound_addr.to_string()).await.unwrap();
        std::env::remove_var(&key);
        unregister_listen_fd("udp", &bound_addr.to_string());

        assert_eq!(inherited.local_addr().unwrap(), bound_addr);
        drop(inherited);
        drop(orig);
    }
}
