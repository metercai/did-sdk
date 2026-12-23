//! 文件系统工具：原子写、私有文件创建、时间戳。
//!
//! 仅 crate 内部使用；对外不暴露。

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// 密码文件最大允许长度，避免读取任意大小的文件。
const MAX_PASSWORD_FILE_BYTES: u64 = 64 * 1024;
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

/// 锁模式。Unix 下映射到 `flock` 的共享/排他锁；Windows 下
/// `share_mode(0)` 只有排他语义，因此 Shared 在 Windows 也会独占。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LockMode {
    /// 读锁：允许其他读者并发，阻止写者。
    Shared,
    /// 写锁：阻止其他读者和写者。
    Exclusive,
}

/// 进程间索引锁。锁由 OS 内核持有，进程退出或文件句柄关闭时自动释放。
pub(crate) struct FileLock {
    _file: File,
    #[cfg(not(any(unix, windows)))]
    _path: std::path::PathBuf,
}

#[cfg(not(any(unix, windows)))]
impl Drop for FileLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self._path);
    }
}

/// 获取 `path` 对应的 OS advisory lock，超时后返回 `TimedOut`。
pub(crate) fn acquire_lock(path: &Path, mode: LockMode) -> io::Result<FileLock> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let deadline = Instant::now() + LOCK_TIMEOUT;
    loop {
        if let Some(lock) = try_acquire(path, mode)? {
            return Ok(lock);
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "timed out waiting for keystore index lock",
            ));
        }
        std::thread::sleep(LOCK_RETRY_INTERVAL);
    }
}

/// Try to acquire an OS advisory lock without waiting.
///
/// A `None` result means another process currently holds a conflicting lock.
pub(crate) fn try_acquire_lock(path: &Path, mode: LockMode) -> io::Result<Option<FileLock>> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    try_acquire(path, mode)
}

/// 把阻塞闭包移出 async runtime 工作线程。
///
/// 在 Tokio runtime 内通过 `spawn_blocking` 执行；不在 Tokio runtime 内时
/// 没有 async 工作线程可阻塞，直接在当前线程执行。
pub(crate) async fn run_blocking<T, F>(f: F) -> Result<T, tokio::task::JoinError>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    match tokio::runtime::Handle::try_current() {
        Ok(handle) => handle.spawn_blocking(f).await,
        Err(_) => Ok(f()),
    }
}

#[cfg(unix)]
fn open_lock_file(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;

    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(path)
}

#[cfg(unix)]
fn try_acquire(path: &Path, mode: LockMode) -> io::Result<Option<FileLock>> {
    let file = open_lock_file(path)?;
    let operation = match mode {
        LockMode::Shared => rustix::fs::FlockOperation::NonBlockingLockShared,
        LockMode::Exclusive => rustix::fs::FlockOperation::NonBlockingLockExclusive,
    };
    match rustix::fs::flock(&file, operation) {
        Ok(()) => Ok(Some(FileLock { _file: file })),
        Err(error) => {
            let error: io::Error = error.into();
            if error.kind() == io::ErrorKind::WouldBlock {
                Ok(None)
            } else {
                Err(error)
            }
        }
    }
}

#[cfg(windows)]
fn try_acquire(path: &Path, _mode: LockMode) -> io::Result<Option<FileLock>> {
    use std::os::windows::fs::OpenOptionsExt;

    let mut options = OpenOptions::new();
    options
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .share_mode(0);
    match options.open(path) {
        Ok(file) => Ok(Some(FileLock { _file: file })),
        Err(error)
            if error.raw_os_error() == Some(32)
                || matches!(
                    error.kind(),
                    io::ErrorKind::PermissionDenied | io::ErrorKind::WouldBlock
                ) =>
        {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

#[cfg(not(any(unix, windows)))]
fn try_acquire(path: &Path, _mode: LockMode) -> io::Result<Option<FileLock>> {
    // 其他平台没有 std 级 OS 文件锁；退化为 create_new 锁文件（不抢占）。
    match OpenOptions::new().write(true).create_new(true).open(path) {
        Ok(file) => Ok(Some(FileLock {
            _file: file,
            _path: path.to_path_buf(),
        })),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(None),
        Err(error) => Err(error),
    }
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
