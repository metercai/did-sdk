//! 文件系统工具：原子写、私有文件创建、时间戳。
//!
//! 仅 crate 内部使用；对外不暴露。

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// 密码文件最大允许长度，避免读取任意大小的文件。
const MAX_PASSWORD_FILE_BYTES: u64 = 64 * 1024;
/// 索引锁的 stale 判定时间；锁只在重载/保存索引期间短暂持有。
const LOCK_STALE_AFTER: Duration = Duration::from_secs(10);
/// 等待索引锁的总超时。
const LOCK_TIMEOUT: Duration = Duration::from_secs(15);
/// 索引锁重试间隔。
const LOCK_RETRY_INTERVAL: Duration = Duration::from_millis(10);

fn temp_path(path: &Path) -> io::Result<std::path::PathBuf> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("did-sdk");
    Ok(parent.join(format!(
        ".{file_name}.tmp.{}.{}",
        std::process::id(),
        TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
    )))
}

fn open_private(path: &Path, create_new: bool) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(create_new);
    if !create_new {
        options.truncate(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

/// 原子写入：同目录临时文件 + `fsync` + `rename`。
///
/// Unix 下临时文件权限为 `0600`；父目录不存在时自动创建。
pub(crate) fn atomic_write(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let tmp = temp_path(path)?;
    let result = (|| {
        let mut file = open_private(&tmp, true)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, path)?;
        #[cfg(unix)]
        {
            // 尽力而为地同步目录项；某些文件系统不支持对目录 fsync。
            if let Ok(dir) = File::open(parent) {
                let _ = dir.sync_all();
            }
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// 以 `create_new` 方式创建私有文件。
///
/// 返回 `Ok(true)` 表示本次创建成功；`Ok(false)` 表示文件已存在（不会覆盖）。
pub(crate) fn create_private_file(path: &Path, bytes: &[u8]) -> io::Result<bool> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    match open_private(path, true) {
        Ok(mut file) => {
            file.write_all(bytes)?;
            file.sync_all()?;
            Ok(true)
        }
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => Ok(false),
        Err(err) => Err(err),
    }
}

/// 进程间索引锁。使用 `create_new` 原子创建锁文件，配合 stale 超时清理。
///
/// 锁文件内容包含创建者 token；Drop 时只有内容仍匹配才删除，避免误删
/// 已被其他进程判定为 stale 并重新创建的锁。
pub(crate) struct FileLock {
    path: PathBuf,
    token: String,
}

impl Drop for FileLock {
    fn drop(&mut self) {
        if let Ok(contents) = fs::read_to_string(&self.path) {
            if contents == self.token {
                let _ = fs::remove_file(&self.path);
            }
        }
    }
}

/// 获取 `path` 对应的锁文件。
pub(crate) fn acquire_lock(path: &Path) -> io::Result<FileLock> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let token = format!(
        "{}:{}:{}",
        std::process::id(),
        TEMP_COUNTER.fetch_add(1, Ordering::Relaxed),
        now_unix()
    );
    let deadline = Instant::now() + LOCK_TIMEOUT;
    loop {
        match open_private(path, true) {
            Ok(mut file) => {
                if let Err(error) = file.write_all(token.as_bytes()) {
                    drop(file);
                    let _ = fs::remove_file(path);
                    return Err(error);
                }
                if let Err(error) = file.sync_all() {
                    drop(file);
                    let _ = fs::remove_file(path);
                    return Err(error);
                }
                return Ok(FileLock {
                    path: path.to_path_buf(),
                    token,
                });
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                if remove_stale_lock(path) {
                    continue;
                }
                if Instant::now() >= deadline {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "timed out waiting for keystore index lock",
                    ));
                }
                std::thread::sleep(LOCK_RETRY_INTERVAL);
            }
            Err(error) => return Err(error),
        }
    }
}

fn remove_stale_lock(path: &Path) -> bool {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(_) => return false,
    };
    let modified = match metadata.modified() {
        Ok(modified) => modified,
        Err(_) => return false,
    };
    let Ok(age) = SystemTime::now().duration_since(modified) else {
        return false;
    };
    if age < LOCK_STALE_AFTER {
        return false;
    }
    // 删除前再次确认仍是同一个 stale 文件，尽量缩小误删竞争窗口。
    let before = fs::read(path).ok();
    let still_stale = fs::symlink_metadata(path)
        .ok()
        .and_then(|metadata| metadata.modified().ok())
        .and_then(|modified| SystemTime::now().duration_since(modified).ok())
        .is_some_and(|age| age >= LOCK_STALE_AFTER);
    if !still_stale {
        return false;
    }
    if let Some(before) = before {
        if fs::read(path).ok().as_ref() != Some(&before) {
            return false;
        }
    }
    fs::remove_file(path).is_ok()
}

/// 读取文本文件并去掉行尾的 `\r` / `\n`。
///
/// 密码文件必须不可被同组或其他用户读取（Unix），且大小有上限。
pub(crate) fn read_trimmed(path: &Path) -> io::Result<String> {
    let metadata = fs::metadata(path)?;
    if metadata.len() > MAX_PASSWORD_FILE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "password file is too large",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "password file is accessible by group or others; expected mode 0600",
            ));
        }
    }
    let mut raw = Zeroizing::new(fs::read_to_string(path)?);
    while raw.ends_with(['\r', '\n']) {
        raw.pop();
    }
    if raw.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "password file is empty",
        ));
    }
    Ok(std::mem::take(&mut *raw))
}

/// 当前 Unix 时间戳（秒）。时间早于 epoch 时返回 0。
pub(crate) fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}
