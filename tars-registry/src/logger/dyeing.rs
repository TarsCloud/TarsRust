//! Dyeing log subsystem (aligned with `TarsGo/tars/util/rogger/dyeing.go`).

use std::collections::{HashSet, VecDeque};
use std::sync::Arc;

use once_cell::sync::Lazy;
use parking_lot::{Mutex, RwLock};
use tars_core::{Result, TarsError};

use super::writer::LogWriter;
use super::LogLevel;

/// Admin command name for managing dyeing users (aligned with `rogger.Admin`).
pub const DYE_USER_MANAGE_CMD: &str = "dyeUserManage";

/// Maximum entries buffered in the global dyeing log queue.
const DYEING_LOG_QUEUE_CAP: usize = 10_000;

/// Single dyeing log record pushed to the dyeing log queue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DyeingLogValue {
    pub level: LogLevel,
    pub value: Vec<u8>,
    pub dyeing_key: String,
    pub ext_info: Option<String>,
}

static DYEING_USERS: Lazy<RwLock<HashSet<String>>> = Lazy::new(|| RwLock::new(HashSet::new()));
static DYEING_QUEUE: Lazy<Mutex<VecDeque<DyeingLogValue>>> =
    Lazy::new(|| Mutex::new(VecDeque::with_capacity(256)));
static DYEING_WRITER: Lazy<RwLock<Option<Arc<dyn LogWriter>>>> = Lazy::new(|| RwLock::new(None));

/// Add one or more comma-separated dyeing keys to the global dyeing user set.
pub fn add_dyeing_user(keys: &str) -> Result<()> {
    let items: Vec<&str> = keys
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if items.is_empty() {
        return Err(TarsError::InvalidArgument(
            "add dyeingkey, but no dyeingkey found".to_string(),
        ));
    }

    let mut users = DYEING_USERS.write();
    for k in items {
        users.insert(k.to_string());
    }
    Ok(())
}

/// Remove one or more comma-separated dyeing keys from the global dyeing user set.
pub fn remove_dyeing_user(keys: &str) -> Result<()> {
    let mut users = DYEING_USERS.write();
    for k in keys.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        users.remove(k);
    }
    Ok(())
}

/// Replace the entire dyeing user set (overwrite).
pub fn set_dyeing_user(users: Vec<String>) {
    let mut guard = DYEING_USERS.write();
    guard.clear();
    for u in users {
        let trimmed = u.trim();
        if !trimmed.is_empty() {
            guard.insert(trimmed.to_string());
        }
    }
}

/// Return all currently registered dyeing keys (sorted for deterministic output).
pub fn get_dyeing_users() -> Vec<String> {
    let mut list: Vec<String> = DYEING_USERS.read().iter().cloned().collect();
    list.sort();
    list
}

/// Check whether `key` is currently in the dyeing user set.
pub fn is_dyeing_user(key: &str) -> bool {
    DYEING_USERS.read().contains(key)
}

/// Handle `dyeUserManage` admin commands (aligned with `rogger.HandleDyeingAdmin`).
///
/// Supported subcommands:
/// - `dyeUserManage help`
/// - `dyeUserManage add <key>`
/// - `dyeUserManage adds <k1,k2,...>`
/// - `dyeUserManage remove <key>`
/// - `dyeUserManage removes <k1,k2,...>`
/// - `dyeUserManage removeall`
/// - `dyeUserManage getall`
pub fn dye_user_manage(command: &str) -> Result<String> {
    let cmd: Vec<&str> = command.split_whitespace().collect();
    if cmd.len() <= 1 {
        return Err(TarsError::InvalidArgument(
            "dyeing param error see help".to_string(),
        ));
    }
    if cmd[0] != DYE_USER_MANAGE_CMD {
        return Err(TarsError::InvalidArgument("taf frame err".to_string()));
    }

    match cmd[1] {
        "help" => Ok(concat!(
            "command format : dyeUserManage sub command [parameter]\n",
            "sub command and parameter:\n",
            "add dyeinguser                 : add single dyeing key\n",
            "adds dyeinguser1,dyeinguser2...      : add multi dyeing keys\n",
            "remove dyeinguser              : delete single dyeing key\n",
            "removes dyeinguser1,dyeinguser2...   : delete multi dyeing keys\n",
            "removeall                : delete all dyeing key\n",
            "getall                   : get all dyeing key\n",
        )
        .to_string()),
        "add" | "adds" => {
            if cmd.len() != 3 {
                return Err(TarsError::InvalidArgument(
                    "dyeing param err see help".to_string(),
                ));
            }
            add_dyeing_user(cmd[2])?;
            Ok("OK".to_string())
        }
        "remove" | "removes" => {
            if cmd.len() != 3 {
                return Err(TarsError::InvalidArgument(
                    "dyeing param err see help".to_string(),
                ));
            }
            remove_dyeing_user(cmd[2])?;
            Ok("OK".to_string())
        }
        "removeall" => {
            set_dyeing_user(Vec::new());
            Ok("OK".to_string())
        }
        "getall" => Ok(get_dyeing_users().join(",")),
        _ => Err(TarsError::InvalidArgument(
            "param error see help".to_string(),
        )),
    }
}

/// Configure an optional sink [`LogWriter`] that receives all dyeing log bytes immediately.
pub fn set_dyeing_writer(writer: Option<Arc<dyn LogWriter>>) {
    *DYEING_WRITER.write() = writer;
}

/// Push a dyeing log entry into the global dyeing log queue (and configured dyeing writer).
pub fn push_dyeing_log(entry: DyeingLogValue) {
    if let Some(ref writer) = *DYEING_WRITER.read() {
        writer.write(&entry.value);
    }

    let mut queue = DYEING_QUEUE.lock();
    if queue.len() < DYEING_LOG_QUEUE_CAP {
        queue.push_back(entry);
    } else {
        eprintln!("dyeingLogQueue is full");
    }
}

/// Pop the oldest dyeing log entry from the global dyeing queue.
pub fn pop_dyeing_log() -> Option<DyeingLogValue> {
    DYEING_QUEUE.lock().pop_front()
}

/// Drain all currently buffered dyeing log entries from the global dyeing queue.
pub fn drain_dyeing_logs() -> Vec<DyeingLogValue> {
    DYEING_QUEUE.lock().drain(..).collect()
}

/// Return the number of entries currently queued in the global dyeing log queue.
pub fn dyeing_log_queue_len() -> usize {
    DYEING_QUEUE.lock().len()
}

/// Flush the configured dyeing log writer, if any.
pub fn flush_dyeing_writer() {
    if let Some(ref writer) = *DYEING_WRITER.read() {
        writer.flush();
    }
}
