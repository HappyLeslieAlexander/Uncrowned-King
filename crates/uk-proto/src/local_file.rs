//! File opening and byte ceilings for local configuration inputs.

use std::{
    fs::{File, OpenOptions},
    io,
    path::Path,
};

/// Maximum size of a configuration, policy, or private-key input (4 MiB).
pub const MAX_INPUT_BYTES: u64 = 4 * 1024 * 1024;

/// Runs blocking startup validation off the executor. A timed-out filesystem
/// call retains its slot until it actually returns, even if its caller exits.
pub async fn startup_io<T: Send + 'static>(
    operation: impl FnOnce() -> Result<T, Box<dyn std::error::Error + Send + Sync>> + Send + 'static,
) -> Result<T, Box<dyn std::error::Error + Send + Sync>> {
    use std::sync::{Arc, LazyLock};
    use tokio::sync::Semaphore;
    static SLOTS: LazyLock<Arc<Semaphore>> = LazyLock::new(|| Arc::new(Semaphore::new(4)));
    tokio::time::timeout(std::time::Duration::from_secs(10), async move {
        let slot = Arc::clone(&SLOTS).acquire_owned().await?;
        tokio::task::spawn_blocking(move || {
            let _slot = slot;
            operation()
        })
        .await?
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "startup I/O timed out"))?
}

/// Target-specific POSIX `O_NONBLOCK` flag without depending on `libc`.
#[cfg(unix)]
const UNIX_O_NONBLOCK: Option<i32> = {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    ))]
    {
        Some(0x0004)
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "x86",
            target_arch = "x86_64",
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "riscv32",
            target_arch = "riscv64",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "s390x",
            target_arch = "loongarch64"
        )
    ))]
    {
        Some(0o4000)
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "mips", target_arch = "mips64")
    ))]
    {
        Some(0o200)
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "sparc", target_arch = "sparc64")
    ))]
    {
        Some(0x4000)
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly",
        all(
            any(target_os = "linux", target_os = "android"),
            any(
                target_arch = "x86",
                target_arch = "x86_64",
                target_arch = "arm",
                target_arch = "aarch64",
                target_arch = "riscv32",
                target_arch = "riscv64",
                target_arch = "powerpc",
                target_arch = "powerpc64",
                target_arch = "s390x",
                target_arch = "loongarch64",
                target_arch = "mips",
                target_arch = "mips64",
                target_arch = "sparc",
                target_arch = "sparc64"
            )
        )
    )))]
    {
        None
    }
};

/// Opens for reading without waiting for a FIFO peer on supported Unix targets.
/// Callers still validate the type, identity and permissions on the open handle.
pub fn open_read(path: impl AsRef<Path>) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    if let Some(flag) = UNIX_O_NONBLOCK {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(flag);
    }
    options.open(path)
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        io::Read as _,
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
        time::{SystemTime, UNIX_EPOCH},
    };

    use super::*;

    static NEXT_TEST_ID: AtomicU64 = AtomicU64::new(0);

    fn temp_path(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let id = NEXT_TEST_ID.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "uk-proto-local-file-{label}-{}-{nanos}-{id}",
            std::process::id()
        ))
    }

    #[test]
    fn open_read_reads_regular_file() {
        let path = temp_path("regular");
        fs::write(&path, b"hello-local-file").unwrap();
        let mut file = open_read(&path).unwrap();
        let mut buf = Vec::new();
        file.read_to_end(&mut buf).unwrap();
        assert_eq!(buf, b"hello-local-file");
        let _ = fs::remove_file(&path);
    }

    #[cfg(unix)]
    #[test]
    fn open_read_does_not_block_on_fifo() {
        use std::{
            os::unix::fs::FileTypeExt as _,
            process::Command,
            time::{Duration, Instant},
        };

        assert!(
            UNIX_O_NONBLOCK.is_some(),
            "host Unix target must define O_NONBLOCK"
        );
        let fifo = temp_path("fifo");
        let status = Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("invoke mkfifo");
        assert!(status.success(), "mkfifo must succeed");

        let started = Instant::now();
        let file = open_read(&fifo).expect("O_NONBLOCK read-open on FIFO must not hang");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "open_read on FIFO must return immediately"
        );
        let meta = file.metadata().unwrap();
        assert!(meta.file_type().is_fifo());
        assert!(!meta.is_file());
        drop(file);
        let _ = fs::remove_file(&fifo);
    }
}
