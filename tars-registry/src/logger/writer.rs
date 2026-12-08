//! Local log writers (`ConsoleWriter`, `RollFileWriter`, `DateWriter`),
//! aligned with `TarsGo/tars/util/rogger/logwriter.go`.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use chrono::{DateTime, Duration as ChronoDuration, Local};
use parking_lot::Mutex;

/// Date rotation granularity for [`DateWriter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DateType {
    /// Rotate logs daily (`YYYYMMDD`).
    Day,
    /// Rotate logs hourly (`YYYYMMDDHH`).
    Hour,
}

/// Destination sink interface for `TarsLogger` (aligned with `rogger.LogWriter`).
pub trait LogWriter: Send + Sync {
    /// Write formatted log bytes to the sink.
    fn write(&self, data: &[u8]);

    /// Whether the logger should prepend timestamp/level prefix and append newline.
    fn need_prefix(&self) -> bool {
        true
    }

    /// Whether this writer is the default console writer.
    fn is_console(&self) -> bool {
        false
    }

    /// Flush buffered data to the underlying destination.
    fn flush(&self) {}
}

/// Writes logs to standard output (aligned with `rogger.ConsoleWriter`).
#[derive(Debug, Default)]
pub struct ConsoleWriter;

impl LogWriter for ConsoleWriter {
    fn write(&self, data: &[u8]) {
        let mut stdout = std::io::stdout();
        let _ = stdout.write_all(data);
    }

    fn need_prefix(&self) -> bool {
        true
    }

    fn is_console(&self) -> bool {
        true
    }

    fn flush(&self) {
        let _ = std::io::stdout().flush();
    }
}

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

fn reopen_file(path: &Path, curr_file: &mut Option<File>, open_time: &mut i64, now: i64) {
    *open_time = now;
    *curr_file = None;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = fs::create_dir_all(parent);
        }
    }
    match OpenOptions::new().create(true).append(true).open(path) {
        Ok(f) => *curr_file = Some(f),
        Err(e) => {
            eprintln!("open log file {} error: {}", path.display(), e);
        }
    }
}

struct RollFileState {
    curr_size: u64,
    curr_file: Option<File>,
    open_time: i64,
}

/// Size-based rotating file writer (aligned with `rogger.RollFileWriter`).
///
/// Writes to `<log_path>/<name>.log` and rotates into `<name>1.log` .. `<name><num-1>.log`
/// whenever the current file reaches `max_size` bytes. Periodically reopens the file every
/// 10 seconds to stay resilient against external file deletion/rotation.
pub struct RollFileWriter {
    log_path: PathBuf,
    name: String,
    num: usize,
    max_size: u64,
    state: Mutex<RollFileState>,
}

impl RollFileWriter {
    /// Create a new `RollFileWriter` rotating at `size_mb` megabytes and retaining `num` files.
    pub fn new(log_path: impl AsRef<Path>, name: &str, num: usize, size_mb: usize) -> Self {
        let max_bytes = (size_mb as u64).saturating_mul(1024 * 1024);
        Self::with_max_bytes(log_path, name, num, max_bytes)
    }

    /// Create a new `RollFileWriter` rotating at an explicit byte threshold `max_bytes`.
    pub fn with_max_bytes(
        log_path: impl AsRef<Path>,
        name: &str,
        num: usize,
        max_bytes: u64,
    ) -> Self {
        let log_path = log_path.as_ref().to_path_buf();
        let _ = fs::create_dir_all(&log_path);
        let full_path = log_path.join(format!("{}.log", name));
        let curr_size = fs::metadata(&full_path).map(|m| m.len()).unwrap_or(0);

        Self {
            log_path,
            name: name.to_string(),
            num: num.max(1),
            max_size: max_bytes,
            state: Mutex::new(RollFileState {
                curr_size,
                curr_file: None,
                open_time: 0,
            }),
        }
    }

    fn base_file_path(&self) -> PathBuf {
        self.log_path.join(format!("{}.log", self.name))
    }

    fn rotate(&self, state: &mut RollFileState, now: i64) {
        // Drop/close current handle before renaming
        state.curr_file = None;
        state.curr_size = 0;

        if self.num <= 1 {
            let full_path = self.base_file_path();
            let _ = fs::remove_file(&full_path);
            reopen_file(&full_path, &mut state.curr_file, &mut state.open_time, now);
            return;
        }

        for i in (1..self.num).rev() {
            let p1 = if i > 1 {
                self.log_path.join(format!("{}{}.log", self.name, i - 1))
            } else {
                self.base_file_path()
            };
            let p2 = self.log_path.join(format!("{}{}.log", self.name, i));
            if p1.exists() {
                let _ = fs::rename(&p1, &p2);
            }
        }

        let full_path = self.base_file_path();
        reopen_file(&full_path, &mut state.curr_file, &mut state.open_time, now);
    }
}

impl LogWriter for RollFileWriter {
    fn write(&self, data: &[u8]) {
        let now = now_secs();
        let mut guard = self.state.lock();
        let state = &mut *guard;

        if state.curr_file.is_none() || state.open_time + 10 < now {
            let full_path = self.base_file_path();
            reopen_file(&full_path, &mut state.curr_file, &mut state.open_time, now);
        }

        let written = if let Some(ref mut f) = state.curr_file {
            match f.write(data) {
                Ok(n) => n as u64,
                Err(_) => 0,
            }
        } else {
            return;
        };

        state.curr_size = state.curr_size.saturating_add(written);
        if self.max_size > 0 && state.curr_size >= self.max_size {
            self.rotate(state, now);
        }
    }

    fn need_prefix(&self) -> bool {
        true
    }

    fn flush(&self) {
        let mut state = self.state.lock();
        if let Some(ref mut f) = state.curr_file {
            let _ = f.flush();
        }
    }
}

struct DateWriterState {
    curr_date: String,
    curr_file: Option<File>,
    open_time: i64,
}

/// Date/hour-based rotating file writer with automatic expired-file cleanup
/// (aligned with `rogger.DateWriter`).
pub struct DateWriter {
    log_path: PathBuf,
    name: String,
    date_type: DateType,
    num: usize,
    has_prefix: AtomicBool,
    state: Mutex<DateWriterState>,
}

impl DateWriter {
    /// Create a new `DateWriter` rotating by `Day` or `Hour`, keeping up to `num` periods.
    pub fn new(log_path: impl AsRef<Path>, name: &str, date_type: DateType, num: usize) -> Self {
        let log_path = log_path.as_ref().to_path_buf();
        let _ = fs::create_dir_all(&log_path);
        let curr_date = Self::format_date(date_type, Local::now());

        Self {
            log_path,
            name: name.to_string(),
            date_type,
            num,
            has_prefix: AtomicBool::new(true),
            state: Mutex::new(DateWriterState {
                curr_date,
                curr_file: None,
                open_time: 0,
            }),
        }
    }

    /// Enable or disable log prefix formatting.
    pub fn set_prefix(&self, enable: bool) {
        self.has_prefix.store(enable, Ordering::Release);
    }

    fn format_date(date_type: DateType, dt: DateTime<Local>) -> String {
        match date_type {
            DateType::Day => dt.format("%Y%m%d").to_string(),
            DateType::Hour => dt.format("%Y%m%d%H").to_string(),
        }
    }

    fn file_path_for_date(&self, date_str: &str) -> PathBuf {
        self.log_path.join(format!("{}_{}.log", self.name, date_str))
    }

    /// Remove expired log files older than `self.num` periods relative to `now`
    /// (matching `TarsGo/tars/util/rogger/logwriter.go:177-195`).
    pub fn clean_old_logs_at(&self, now: DateTime<Local>) {
        let step = match self.date_type {
            DateType::Day => ChronoDuration::days(1),
            DateType::Hour => ChronoDuration::hours(1),
        };
        let mut cursor = now - step * (self.num as i32);
        for _ in 0..30 {
            cursor -= step;
            let date_str = Self::format_date(self.date_type, cursor);
            let path = self.file_path_for_date(&date_str);
            if path.exists() {
                let _ = fs::remove_file(&path);
            }
        }
    }

    /// Remove expired log files relative to current local time.
    pub fn clean_old_logs(&self) {
        self.clean_old_logs_at(Local::now());
    }

    /// Write bytes using an explicit timestamp (useful for deterministic rollover testing).
    pub fn write_at(&self, data: &[u8], now_dt: DateTime<Local>) {
        let now_s = now_dt.timestamp();
        let target_date = Self::format_date(self.date_type, now_dt);
        let mut guard = self.state.lock();
        let state = &mut *guard;

        if state.curr_date != target_date {
            state.curr_date = target_date.clone();
            self.clean_old_logs_at(now_dt);
            let path = self.file_path_for_date(&state.curr_date);
            reopen_file(&path, &mut state.curr_file, &mut state.open_time, now_s);
        } else if state.curr_file.is_none() || state.open_time + 10 < now_s {
            let path = self.file_path_for_date(&state.curr_date);
            reopen_file(&path, &mut state.curr_file, &mut state.open_time, now_s);
        }

        if let Some(ref mut f) = state.curr_file {
            let _ = f.write_all(data);
        }
    }
}

impl LogWriter for DateWriter {
    fn write(&self, data: &[u8]) {
        self.write_at(data, Local::now());
    }

    fn need_prefix(&self) -> bool {
        self.has_prefix.load(Ordering::Acquire)
    }

    fn flush(&self) {
        let mut state = self.state.lock();
        if let Some(ref mut f) = state.curr_file {
            let _ = f.flush();
        }
    }
}
