//! Uncrowned King server binary.

use std::{
    collections::HashSet,
    ffi::OsString,
    fmt::Write as _,
    fs,
    io::{Read as _, Write as _},
    path::{Component, Path, PathBuf},
};

use clap::{ArgAction, Parser, Subcommand, ValueEnum};
use rand::RngCore as _;
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;
use uk_server::{
    AnyError, ServerReloadError, ServerReloadHandle, check_config, config::ServerConfig,
    run_until_shutdown_with_reload, server_reload_channel,
};
use uk_stealth::{CertSha256, ShortId, StealthPrivateKey, generate_self_signed_ed25519_cert};
use zeroize::{Zeroize as _, Zeroizing};

/// UK server command line.
#[derive(Debug, Parser)]
#[command(name = "uk-server", version, about = "Uncrowned King server")]
struct Args {
    /// Path to server TOML config.
    #[arg(long, global = true)]
    config: Option<String>,
    /// Log output format.
    #[arg(long, global = true, value_enum, default_value_t = LogFormat::Text)]
    log_format: LogFormat,
    /// Require `[stealth]` mode to be configured and refuse plaintext `uk/1` startup.
    #[arg(long, global = true, action = ArgAction::SetTrue)]
    require_stealth: bool,
    /// Server subcommand.
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum LogFormat {
    Text,
    Json,
}

/// Server mode.
#[derive(Debug, Clone, Subcommand)]
enum Command {
    /// Start the UK server listener.
    Serve,
    /// Validate config, credentials, policy, and TLS files without listening.
    ConfigCheck,
    /// Generate stealth X25519 keypair, random short_id, and optional static
    /// self-signed Ed25519 certificate + SHA-256 pin for pinned_self_signed mode.
    ///
    /// For multi-file identity rotation (updating `--out-key`, `--self-signed-cert`,
    /// and `--self-signed-key` together), write into a fresh versioned directory
    /// and switch config paths atomically before `SIGHUP`, since POSIX `rename`
    /// publishes each file atomically on its own rather than across multiple files
    /// in one transaction.
    Keygen {
        /// Publish a complete identity by one rename to a fresh version directory.
        #[arg(long, conflicts_with_all = ["in_key", "out_key", "self_signed_cert", "self_signed_key"])]
        bundle_dir: Option<PathBuf>,
        /// Derive `server_public_key` from an existing stealth X25519 private key
        /// (64 hex chars or path to a key file) without generating or overwriting keys.
        #[arg(short = 'i', long, conflicts_with_all = ["out_key", "self_signed_cert", "self_signed_key"])]
        in_key: Option<String>,
        /// Optional path to write the 0600 stealth X25519 private key file.
        #[arg(long)]
        out_key: Option<String>,
        /// Optional path to write a generated self-signed Ed25519 certificate PEM.
        #[arg(long, requires = "self_signed_key")]
        self_signed_cert: Option<String>,
        /// Optional path to write the matching 0600 Ed25519 private key PEM.
        #[arg(long, requires = "self_signed_cert")]
        self_signed_key: Option<String>,
        /// Common Name embedded in the generated self-signed certificate.
        #[arg(long, default_value = "cdn.edge-node.invalid")]
        cn: String,
    },
}

fn main() -> Result<(), AnyError> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let result = runtime.block_on(run());
    runtime.shutdown_timeout(std::time::Duration::from_secs(1));
    result
}

async fn run() -> Result<(), AnyError> {
    let args = Args::parse();
    init_tracing(args.log_format);
    match args.command.clone().unwrap_or(Command::Serve) {
        Command::Serve => {
            let config_path = config_path(&args)?.to_owned();
            let path = config_path.clone();
            let config = uk_proto::local_file::startup_io(move || ServerConfig::load(path)).await?;
            ensure_require_stealth(args.require_stealth, &config)?;
            let (reload_handle, reload_rx) = server_reload_channel();
            Box::pin(run_until_shutdown_with_reload(
                config,
                reload_rx,
                shutdown_signal(config_path, reload_handle, args.require_stealth),
            ))
            .await?;
        }
        Command::ConfigCheck => {
            let path = config_path(&args)?.to_owned();
            uk_proto::local_file::startup_io(move || {
                let config = ServerConfig::load(path)?;
                ensure_require_stealth(args.require_stealth, &config)?;
                check_config(&config)
            })
            .await?;
            println!("uk-server config ok");
        }
        Command::Keygen {
            bundle_dir,
            in_key,
            out_key,
            self_signed_cert,
            self_signed_key,
            cn,
        } => {
            if let Some(directory) = bundle_dir {
                return generate_identity_bundle(&directory, &cn);
            }
            run_keygen(
                in_key.as_deref(),
                out_key.as_deref(),
                self_signed_cert.as_deref(),
                self_signed_key.as_deref(),
                &cn,
            )?;
        }
    }
    Ok(())
}

const MAX_KEY_FILE_BYTES: usize = 4096;

/// The parent must be an operator-controlled directory on a local filesystem.
fn generate_identity_bundle(destination: &Path, cn: &str) -> Result<(), AnyError> {
    let parent = destination
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    if destination.file_name().is_none() || fs::symlink_metadata(destination).is_ok() {
        return Err("--bundle-dir requires a fresh directory name".into());
    }
    let stage = parent.join(format!(".uk-identity-{:032x}", rand::random::<u128>()));
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(&stage)?;
    let result = (|| -> Result<(), AnyError> {
        let secret = StealthPrivateKey::generate(&mut rand::rngs::OsRng)?;
        let identity = generate_self_signed_ed25519_cert(cn)?;
        let priv_hex = secret.to_hex();
        let mut stealth_key_content = Zeroizing::new(String::with_capacity(priv_hex.len() + 1));
        stealth_key_content.push_str(&priv_hex);
        stealth_key_content.push('\n');
        let metadata = Zeroizing::new(format!(
            "server_public_key = \"{}\"\nshort_id = \"{}\"\npinned_cert_sha256 = [\"{}\"]\n",
            secret.public_key_hex()?,
            ShortId::generate(&mut rand::rngs::OsRng).to_hex(),
            CertSha256(identity.cert_sha256).to_colon_hex()
        ));
        for (name, data, mode) in [
            ("stealth.key", stealth_key_content.as_bytes(), 0o600),
            ("tls.key", identity.key_pem.as_bytes(), 0o600),
            ("tls.crt", identity.cert_pem.as_bytes(), 0o644),
            ("client-material.toml", metadata.as_bytes(), 0o600),
        ] {
            stage_output_file(&stage.join(name), "identity bundle material", data, mode)?
                .publish()?;
        }
        #[cfg(unix)]
        fs::File::open(&stage)?.sync_all()?;
        fs::rename(&stage, destination)?;
        #[cfg(unix)]
        fs::File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_dir_all(stage);
    }
    result
}

fn load_stealth_private_key_input(input: &str) -> Result<StealthPrivateKey, AnyError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("--in-key must not be empty".into());
    }
    let path = Path::new(trimmed);
    match fs::symlink_metadata(path) {
        Ok(lmeta) => {
            if !lmeta.is_file() {
                return Err(
                    "--in-key path must be a regular file, not a symlink or directory".into(),
                );
            }
            let file = uk_proto::local_file::open_read(path)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::{MetadataExt, PermissionsExt};
                let fmeta = file.metadata()?;
                if !fmeta.is_file() || fmeta.dev() != lmeta.dev() || fmeta.ino() != lmeta.ino() {
                    return Err(
                        "--in-key path changed during open (must be a regular file, not a symlink or directory)"
                            .into(),
                    );
                }
                if fmeta.permissions().mode() & 0o077 != 0 {
                    warn!(
                        event = "server.keygen.insecure_key_permissions",
                        path = %path.display(),
                        "input stealth private key file is accessible by group or other users; recommend chmod 0600"
                    );
                }
            }
            let mut raw = Zeroizing::new(Vec::new());
            file.take((MAX_KEY_FILE_BYTES + 1) as u64)
                .read_to_end(&mut raw)?;
            if raw.len() > MAX_KEY_FILE_BYTES {
                return Err(
                    format!("stealth private key file exceeds {MAX_KEY_FILE_BYTES} bytes").into(),
                );
            }
            let text = String::from_utf8(std::mem::take(&mut *raw))
                .map(Zeroizing::new)
                .map_err(|err| {
                    let mut invalid = err.into_bytes();
                    invalid.zeroize();
                    "stealth private key file is not valid UTF-8"
                })?;
            StealthPrivateKey::from_hex(&text).map_err(|_| {
                "stealth private key file does not contain a valid 64-hex X25519 private key".into()
            })
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let hex_buf = Zeroizing::new(trimmed.to_owned());
            StealthPrivateKey::from_hex(&hex_buf).map_err(|_| {
                "--in-key is neither a valid 64-hex X25519 private key nor an existing key file"
                    .into()
            })
        }
        Err(err) => Err(err.into()),
    }
}

fn run_keygen(
    in_key: Option<&str>,
    out_key: Option<&str>,
    self_signed_cert: Option<&str>,
    self_signed_key: Option<&str>,
    cn: &str,
) -> Result<(), AnyError> {
    if let Some(input) = in_key {
        let private_key = load_stealth_private_key_input(input)?;
        let public_key_hex = private_key.public_key_hex()?;
        println!("server_public_key = \"{public_key_hex}\"");
        return Ok(());
    }

    // 1. Validate every requested output target upfront (rejecting symlinks,
    //    non-regular targets, and duplicate/alias paths) before generating or
    //    touching the filesystem.
    let mut requested_targets: Vec<(&Path, &'static str)> = Vec::with_capacity(3);
    if let Some(path) = out_key {
        requested_targets.push((Path::new(path), "private key"));
    }
    if let (Some(cert_path), Some(key_path)) = (self_signed_cert, self_signed_key) {
        requested_targets.push((Path::new(cert_path), "certificate"));
        requested_targets.push((Path::new(key_path), "private key"));
    }
    validate_unique_output_targets(&requested_targets)?;
    // An existing identity cannot be transactionally replaced through several
    // independent directory entries. Do not start a live rotation in this mode.
    let fresh_exports = requested_targets.len() > 1;
    if fresh_exports && requested_targets.iter().any(|(path, _)| path.exists()) {
        return Err(
            "refusing multi-file overwrite; use --bundle-dir with a fresh version name".into(),
        );
    }

    // 2. Generate all cryptographic material in memory before staging any file.
    let mut rng = rand::rngs::OsRng;
    let private_key = StealthPrivateKey::generate(&mut rng)?;
    let public_key = private_key.public_key()?;
    let short_id = ShortId::generate(&mut rng);
    let priv_hex = private_key.to_hex();
    let generated_cert = if self_signed_cert.is_some() && self_signed_key.is_some() {
        Some(generate_self_signed_ed25519_cert(cn)?)
    } else {
        None
    };

    // 3. Stage every output into its target's own directory using unique
    //    `create_new` temporary files with strict permissions and `sync_all`.
    //    If any staging step fails, all previously staged temporary files are
    //    unlinked on drop and existing target files remain untouched.
    let mut staged_outputs: Vec<StagedOutputFile> = Vec::with_capacity(requested_targets.len());
    if let Some(path) = out_key {
        let mut key_file_content = Zeroizing::new(String::with_capacity(priv_hex.len() + 1));
        key_file_content.push_str(&priv_hex);
        key_file_content.push('\n');
        staged_outputs.push(stage_output_file(
            Path::new(path),
            "private key",
            key_file_content.as_bytes(),
            0o600,
        )?);
    }
    if let (Some(cert_path), Some(key_path), Some(generated)) =
        (self_signed_cert, self_signed_key, generated_cert.as_ref())
    {
        staged_outputs.push(stage_output_file(
            Path::new(key_path),
            "private key",
            generated.key_pem.as_bytes(),
            0o600,
        )?);
        staged_outputs.push(stage_output_file(
            Path::new(cert_path),
            "certificate",
            generated.cert_pem.as_bytes(),
            0o644,
        )?);
    }

    // 4. Re-verify every target is still not a symlink/non-regular file right
    //    before publishing, then atomically publish each staged file into place.
    for staged in &staged_outputs {
        ensure_not_symlink_or_non_regular_target(&staged.target_path, staged.label)?;
    }
    if fresh_exports {
        publish_fresh_outputs(&staged_outputs)?;
    } else {
        for staged in &mut staged_outputs {
            staged.publish()?;
        }
    }

    if let Some(path) = out_key {
        println!("private_key_path = \"{path}\"");
    } else {
        println!("private_key = \"{}\"", *priv_hex);
    }
    println!("server_public_key = \"{}\"", public_key.to_hex());
    println!("short_id = \"{}\"", short_id.to_hex());

    if let (Some(cert_path), Some(key_path), Some(generated)) =
        (self_signed_cert, self_signed_key, generated_cert.as_ref())
    {
        let fp = CertSha256(generated.cert_sha256);
        println!("self_signed_cert_path = \"{cert_path}\"");
        println!("self_signed_key_path = \"{key_path}\"");
        println!("pinned_cert_sha256 = [\"{}\"]", fp.to_colon_hex());
    }
    Ok(())
}

fn ensure_not_symlink_or_non_regular_target(path: &Path, label: &str) -> Result<(), AnyError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(
                    format!("refusing to write {label} to symlink {}", path.display()).into(),
                );
            }
            if !meta.is_file() {
                return Err(format!(
                    "refusing to write {label} to non-regular file {}",
                    path.display()
                )
                .into());
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err.into()),
    }
}

fn normalize_logical_path(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(
                    normalized.components().next_back(),
                    Some(Component::Normal(_))
                ) {
                    normalized.pop();
                } else if !normalized.has_root() {
                    normalized.push(component.as_os_str());
                }
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    normalized
}

fn canonicalize_dir_prefix(dir: &Path) -> Result<PathBuf, AnyError> {
    let abs = if dir.is_absolute() {
        dir.to_path_buf()
    } else {
        std::env::current_dir()?.join(dir)
    };
    let mut resolved = PathBuf::new();
    let mut all_existed = true;
    for component in abs.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if all_existed {
                    let candidate = resolved.join("..");
                    if candidate.exists() {
                        resolved = fs::canonicalize(&candidate)?;
                        continue;
                    }
                    all_existed = false;
                }
                if matches!(
                    resolved.components().next_back(),
                    Some(Component::Normal(_))
                ) {
                    resolved.pop();
                } else if !resolved.has_root() {
                    resolved.push(component.as_os_str());
                }
            }
            other => {
                resolved.push(other.as_os_str());
                if all_existed {
                    if resolved.exists() {
                        resolved = fs::canonicalize(&resolved)?;
                    } else {
                        all_existed = false;
                    }
                }
            }
        }
    }
    Ok(normalize_logical_path(&resolved))
}

fn canonical_target_key(path: &Path, label: &str) -> Result<(PathBuf, OsString), AnyError> {
    let file_name = path
        .file_name()
        .filter(|name| !name.is_empty())
        .ok_or_else(|| format!("invalid {label} output path {}", path.display()))?;
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let canonical_parent = canonicalize_dir_prefix(parent)?;
    Ok((canonical_parent, file_name.to_os_string()))
}

fn validate_unique_output_targets(targets: &[(&Path, &'static str)]) -> Result<(), AnyError> {
    let mut seen_keys: HashSet<(PathBuf, OsString)> = HashSet::with_capacity(targets.len());
    #[cfg(unix)]
    let mut seen_inodes: HashSet<(u64, u64)> = HashSet::with_capacity(targets.len());

    for &(path, label) in targets {
        ensure_not_symlink_or_non_regular_target(path, label)?;
        let key = canonical_target_key(path, label)?;
        // Legacy multi-path output has no set-wide commit point. Reject names
        // with ambiguous case/normalization before staging anything.
        let key = if targets.len() > 1 {
            let name = key
                .1
                .to_str()
                .filter(|name| name.is_ascii())
                .ok_or("use --bundle-dir for non-ASCII multi-file output names")?;
            (key.0, OsString::from(name.to_ascii_lowercase()))
        } else {
            key
        };
        if !seen_keys.insert(key) {
            return Err(format!(
                "refusing to write multiple keygen outputs to the same file {}",
                path.display()
            )
            .into());
        }
        #[cfg(unix)]
        if let Ok(meta) = fs::symlink_metadata(path) {
            use std::os::unix::fs::MetadataExt;
            if !seen_inodes.insert((meta.dev(), meta.ino())) {
                return Err(format!(
                    "refusing to write multiple keygen outputs to the same file {}",
                    path.display()
                )
                .into());
            }
        }
    }
    Ok(())
}

struct StagedOutputFile {
    tmp_path: Option<PathBuf>,
    target_path: PathBuf,
    label: &'static str,
}

impl Drop for StagedOutputFile {
    fn drop(&mut self) {
        if let Some(path) = self.tmp_path.take() {
            let _ = fs::remove_file(path);
        }
    }
}

impl StagedOutputFile {
    fn publish_fresh(&self) -> Result<(), AnyError> {
        if let Some(staged) = &self.tmp_path {
            // Unlike a pre-check followed by rename, linking never overwrites
            // a concurrently created destination (including filesystem aliases).
            fs::hard_link(staged, &self.target_path)?;
        }
        Ok(())
    }

    fn publish(&mut self) -> Result<(), AnyError> {
        let Some(tmp_path) = self.tmp_path.as_ref() else {
            return Ok(());
        };
        ensure_not_symlink_or_non_regular_target(&self.target_path, self.label)?;
        fs::rename(tmp_path, &self.target_path)?;
        self.tmp_path = None;
        Ok(())
    }
}

/// Publishes a batch of fresh staged outputs via `hard_link`, rolling back
/// (best-effort `remove_file`) any earlier links created in this invocation if
/// a later target fails so partial identity sets are never left behind on disk.
fn publish_fresh_outputs(staged_outputs: &[StagedOutputFile]) -> Result<(), AnyError> {
    let mut published_paths: Vec<&Path> = Vec::with_capacity(staged_outputs.len());
    for staged in staged_outputs {
        if let Err(err) = staged.publish_fresh() {
            for published in published_paths.into_iter().rev() {
                let _ = fs::remove_file(published);
            }
            return Err(err);
        }
        published_paths.push(staged.target_path.as_path());
    }
    Ok(())
}

fn stage_output_file(
    path: &Path,
    label: &'static str,
    content: &[u8],
    unix_mode: u32,
) -> Result<StagedOutputFile, AnyError> {
    #[cfg(not(unix))]
    let _ = unix_mode;

    ensure_not_symlink_or_non_regular_target(path, label)?;

    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let base_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty())
        .ok_or_else(|| format!("invalid {label} output path {}", path.display()))?;

    let mut rng = rand::rngs::OsRng;
    let mut created: Option<(PathBuf, fs::File)> = None;
    for _ in 0..16 {
        let mut random_bytes = [0_u8; 16];
        rng.fill_bytes(&mut random_bytes);
        let mut suffix = String::with_capacity(32);
        for byte in random_bytes {
            let _ = write!(&mut suffix, "{byte:02x}");
        }
        let candidate = parent.join(format!(".{base_name}.uk-tmp-{suffix}"));
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(unix_mode);
        }
        match options.open(&candidate) {
            Ok(file) => {
                created = Some((candidate, file));
                break;
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(err.into()),
        }
    }
    let (tmp_path, mut file) = created.ok_or_else(|| {
        format!(
            "failed to create unique temporary file for {}",
            path.display()
        )
    })?;
    let staged = StagedOutputFile {
        tmp_path: Some(tmp_path),
        target_path: path.to_path_buf(),
        label,
    };

    // Enforce target mode on the open FD before writing any bytes so private
    // key material never touches disk under permissive permissions and public
    // certificates receive deterministic 0644 permissions.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(unix_mode))?;
    }
    file.write_all(content)?;
    file.flush()?;
    file.sync_all()?;
    drop(file);
    Ok(staged)
}

#[cfg(test)]
fn write_owner_only_file(path: &Path, content: &[u8]) -> Result<(), AnyError> {
    let mut staged = stage_output_file(path, "private key", content, 0o600)?;
    staged.publish()
}

fn config_path(args: &Args) -> Result<&str, AnyError> {
    args.config
        .as_deref()
        .ok_or_else(|| "--config is required".into())
}

fn ensure_require_stealth(require_stealth: bool, config: &ServerConfig) -> Result<(), AnyError> {
    if require_stealth && !config.stealth_enabled() {
        return Err("--require-stealth is set, but [stealth] is not configured".into());
    }
    Ok(())
}

fn init_tracing(log_format: LogFormat) {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    match log_format {
        LogFormat::Text => tracing_subscriber::fmt().with_env_filter(filter).init(),
        LogFormat::Json => tracing_subscriber::fmt()
            .json()
            .with_env_filter(filter)
            .init(),
    }
}

async fn shutdown_signal(
    config_path: String,
    reload_handle: ServerReloadHandle,
    require_stealth: bool,
) {
    #[cfg(unix)]
    {
        let terminate =
            install_unix_signal("SIGTERM", tokio::signal::unix::SignalKind::terminate())
                .map(UnixSignalReceiver::Signal);
        let hangup = install_unix_signal("SIGHUP", tokio::signal::unix::SignalKind::hangup())
            .map(UnixSignalReceiver::Signal);
        shutdown_signal_with(wait_for_ctrl_c(), terminate, hangup, || {
            queue_config_reload(&config_path, &reload_handle, require_stealth)
        })
        .await;
    }

    #[cfg(not(unix))]
    {
        let _ = (config_path, reload_handle, require_stealth);
        wait_for_ctrl_c().await;
    }
}

#[cfg(unix)]
enum UnixSignalReceiver {
    Signal(tokio::signal::unix::Signal),
    #[cfg(test)]
    Channel(tokio::sync::mpsc::Receiver<()>),
}

#[cfg(unix)]
impl UnixSignalReceiver {
    async fn recv(&mut self) -> Option<()> {
        match self {
            Self::Signal(signal) => signal.recv().await,
            #[cfg(test)]
            Self::Channel(rx) => rx.recv().await,
        }
    }
}

#[cfg(unix)]
async fn shutdown_signal_with<CtrlC, ReloadFn, ReloadFut>(
    ctrl_c: CtrlC,
    mut terminate: Option<UnixSignalReceiver>,
    mut hangup: Option<UnixSignalReceiver>,
    mut on_hangup: ReloadFn,
) where
    CtrlC: std::future::Future<Output = ()>,
    ReloadFn: FnMut() -> ReloadFut,
    ReloadFut: std::future::Future<Output = bool>,
{
    tokio::pin!(ctrl_c);

    loop {
        tokio::select! {
            biased;
            () = &mut ctrl_c => break,
            received = receive_optional_unix_signal(&mut terminate) => {
                if received {
                    break;
                }
                terminate = None;
            }
            received = receive_optional_unix_signal(&mut hangup) => {
                if !received {
                    hangup = None;
                    continue;
                }
                // Keep polling Ctrl+C / SIGTERM while `on_hangup` is in-flight,
                // without polling `hangup` so burst SIGHUPs coalesce and run
                // strictly one at a time.
                let reload_fut = on_hangup();
                tokio::pin!(reload_fut);
                let keep_running = loop {
                    tokio::select! {
                        biased;
                        () = &mut ctrl_c => break false,
                        received = receive_optional_unix_signal(&mut terminate) => {
                            if received {
                                break false;
                            }
                            terminate = None;
                        }
                        keep_running = &mut reload_fut => break keep_running,
                    }
                };
                if !keep_running {
                    break;
                }
            }
        }
    }
}

#[cfg(unix)]
fn install_unix_signal(
    name: &'static str,
    kind: tokio::signal::unix::SignalKind,
) -> Option<tokio::signal::unix::Signal> {
    match tokio::signal::unix::signal(kind) {
        Ok(signal) => Some(signal),
        Err(err) => {
            warn!(event = "server.signal.install_error", signal = name, error = %err);
            None
        }
    }
}

#[cfg(unix)]
async fn receive_optional_unix_signal(signal: &mut Option<UnixSignalReceiver>) -> bool {
    match signal {
        Some(signal) => signal.recv().await.is_some(),
        None => std::future::pending().await,
    }
}

#[cfg(unix)]
const CONFIG_RELOAD_LOAD_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Hard cap on concurrent blocking `ServerConfig::load` threads so repeated
/// `SIGHUP` signals against a hung config filesystem cannot leak unbounded OS
/// threads into Tokio's blocking pool.
#[cfg(unix)]
const MAX_IN_FLIGHT_CONFIG_RELOAD_LOADS: usize = 2;

#[cfg(unix)]
static CONFIG_RELOAD_LOAD_PERMITS: std::sync::LazyLock<std::sync::Arc<tokio::sync::Semaphore>> =
    std::sync::LazyLock::new(|| {
        std::sync::Arc::new(tokio::sync::Semaphore::new(
            MAX_IN_FLIGHT_CONFIG_RELOAD_LOADS,
        ))
    });

#[cfg(unix)]
async fn queue_config_reload(
    config_path: &str,
    reload_handle: &ServerReloadHandle,
    require_stealth: bool,
) -> bool {
    let load_path = config_path.to_owned();
    queue_config_reload_with_loader_and_permits(
        move || ServerConfig::load(load_path),
        reload_handle,
        require_stealth,
        CONFIG_RELOAD_LOAD_TIMEOUT,
        &CONFIG_RELOAD_LOAD_PERMITS,
    )
    .await
}

#[cfg(all(unix, test))]
async fn queue_config_reload_with_loader<F>(
    load_fn: F,
    reload_handle: &ServerReloadHandle,
    require_stealth: bool,
    load_timeout: std::time::Duration,
) -> bool
where
    F: FnOnce() -> Result<ServerConfig, AnyError> + Send + 'static,
{
    let permits = std::sync::Arc::new(tokio::sync::Semaphore::new(
        MAX_IN_FLIGHT_CONFIG_RELOAD_LOADS,
    ));
    queue_config_reload_with_loader_and_permits(
        load_fn,
        reload_handle,
        require_stealth,
        load_timeout,
        &permits,
    )
    .await
}

#[cfg(unix)]
async fn queue_config_reload_with_loader_and_permits<F>(
    load_fn: F,
    reload_handle: &ServerReloadHandle,
    require_stealth: bool,
    load_timeout: std::time::Duration,
    load_permits: &std::sync::Arc<tokio::sync::Semaphore>,
) -> bool
where
    F: FnOnce() -> Result<ServerConfig, AnyError> + Send + 'static,
{
    let Ok(load_permit) = std::sync::Arc::clone(load_permits).try_acquire_owned() else {
        warn!(
            event = "server.config.reload_load_saturated",
            max_in_flight = MAX_IN_FLIGHT_CONFIG_RELOAD_LOADS,
            "rejecting SIGHUP config reload: previous blocking config loads are still hung"
        );
        return !matches!(
            reload_handle
                .report_load_failure(
                    "too many blocking config reload reads already in flight".to_owned(),
                )
                .await,
            Err(ServerReloadError::ServerStopped)
        );
    };
    let loaded = tokio::time::timeout(
        load_timeout,
        tokio::task::spawn_blocking(move || {
            let _permit = load_permit;
            load_fn()
        }),
    )
    .await;
    let config = match loaded {
        Ok(Ok(Ok(config))) => config,
        Ok(Ok(Err(err))) => {
            warn!(event = "server.config.reload_load_failure", error = %err);
            return !matches!(
                reload_handle.report_load_failure(err.to_string()).await,
                Err(ServerReloadError::ServerStopped)
            );
        }
        Ok(Err(err)) => {
            warn!(event = "server.config.reload_task_failure", error = %err);
            return !matches!(
                reload_handle.report_load_failure(err.to_string()).await,
                Err(ServerReloadError::ServerStopped)
            );
        }
        Err(_) => {
            warn!(
                event = "server.config.reload_load_timeout",
                timeout_ms = load_timeout.as_millis(),
                "timed out loading server config during SIGHUP reload"
            );
            return !matches!(
                reload_handle
                    .report_load_failure(format!(
                        "timed out loading server config after {}ms",
                        load_timeout.as_millis()
                    ))
                    .await,
                Err(ServerReloadError::ServerStopped)
            );
        }
    };
    if let Err(err) = ensure_require_stealth(require_stealth, &config) {
        warn!(
            event = "server.config.reload_require_stealth_rejected",
            error = %err
        );
        return !matches!(
            reload_handle.report_load_failure(err.to_string()).await,
            Err(ServerReloadError::ServerStopped)
        );
    }
    match reload_handle.reload(config).await {
        Ok(generation) => {
            info!(
                event = "server.config.reload_applied",
                security_generation = generation
            );
            true
        }
        Err(ServerReloadError::Rejected(reason)) => {
            warn!(event = "server.config.reload_rejected", error = %reason);
            true
        }
        Err(ServerReloadError::ServerStopped) => false,
    }
}

async fn wait_for_ctrl_c() {
    wait_for_ctrl_c_result(tokio::signal::ctrl_c()).await;
}

async fn wait_for_ctrl_c_result<F>(ctrl_c: F)
where
    F: std::future::Future<Output = std::io::Result<()>>,
{
    if let Err(err) = ctrl_c.await {
        warn!(event = "server.signal.ctrl_c_error", error = %err);
        std::future::pending::<()>().await;
    }
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    use super::*;

    /// Serializes the scoped-subscriber log-capture tests below.
    ///
    /// `tracing-core` rebuilds its process-global callsite interest
    /// cache whenever a `Dispatch` is created or dropped. When several
    /// tests run concurrently, each with its own scoped
    /// `fmt` subscriber, a sibling test's dispatch churn can rebuild
    /// the cache in a window where this test's dispatch is not yet
    /// reflected, caching `Interest::never` for callsites this test
    /// then emits through its scoped subscriber — the event is
    /// silently skipped and log capture comes up empty. Holding this
    /// lock for the whole capture excludes concurrent dispatch churn
    /// from the sibling capture tests.
    static LOG_CAPTURE_LOCK: std::sync::LazyLock<tokio::sync::Mutex<()>> =
        std::sync::LazyLock::new(|| tokio::sync::Mutex::new(()));

    #[test]
    fn command_definition_is_valid() {
        Args::command().debug_assert();
    }

    #[test]
    fn parses_config_before_subcommand() {
        let args =
            Args::try_parse_from(["uk-server", "--config", "server.toml", "config-check"]).unwrap();

        assert_eq!(args.config.as_deref(), Some("server.toml"));
        assert!(matches!(args.command, Some(Command::ConfigCheck)));
    }

    #[test]
    fn parses_config_after_subcommand() {
        let args =
            Args::try_parse_from(["uk-server", "config-check", "--config", "server.toml"]).unwrap();

        assert_eq!(args.config.as_deref(), Some("server.toml"));
        assert!(matches!(args.command, Some(Command::ConfigCheck)));
    }

    #[test]
    fn parses_json_log_format_after_subcommand() {
        let args = Args::try_parse_from([
            "uk-server",
            "config-check",
            "--config",
            "server.toml",
            "--log-format",
            "json",
        ])
        .unwrap();

        assert_eq!(args.log_format, LogFormat::Json);
    }

    #[test]
    fn parses_keygen_subcommand() {
        let args = Args::try_parse_from([
            "uk-server",
            "keygen",
            "--out-key",
            "stealth.key",
            "--self-signed-cert",
            "cert.pem",
            "--self-signed-key",
            "key.pem",
        ])
        .unwrap();

        assert!(matches!(args.command, Some(Command::Keygen { .. })));

        let in_key_short =
            Args::try_parse_from(["uk-server", "keygen", "-i", "stealth.key"]).unwrap();
        assert!(matches!(
            in_key_short.command,
            Some(Command::Keygen {
                in_key: Some(_),
                ..
            })
        ));

        let in_key_long =
            Args::try_parse_from(["uk-server", "keygen", "--in-key", "0123"]).unwrap();
        assert!(matches!(
            in_key_long.command,
            Some(Command::Keygen {
                in_key: Some(_),
                ..
            })
        ));

        assert!(
            Args::try_parse_from([
                "uk-server",
                "keygen",
                "-i",
                "stealth.key",
                "--out-key",
                "out.key",
            ])
            .is_err()
        );
        assert!(
            Args::try_parse_from([
                "uk-server",
                "keygen",
                "--in-key",
                "stealth.key",
                "--self-signed-cert",
                "cert.pem",
                "--self-signed-key",
                "key.pem",
            ])
            .is_err()
        );
    }

    #[test]
    fn rejects_missing_config_path() {
        let args = Args::try_parse_from(["uk-server", "config-check"]).unwrap();

        assert!(config_path(&args).is_err());
    }

    #[test]
    fn parses_require_stealth_globally_before_and_after_subcommands() {
        let omitted =
            Args::try_parse_from(["uk-server", "--config", "server.toml", "serve"]).unwrap();
        assert!(!omitted.require_stealth);

        for argv in [
            ["uk-server", "--require-stealth", "--config", "server.toml"].as_slice(),
            &[
                "uk-server",
                "--require-stealth",
                "serve",
                "--config",
                "server.toml",
            ],
            &[
                "uk-server",
                "serve",
                "--require-stealth",
                "--config",
                "server.toml",
            ],
            &[
                "uk-server",
                "--require-stealth",
                "config-check",
                "--config",
                "server.toml",
            ],
            &[
                "uk-server",
                "config-check",
                "--require-stealth",
                "--config",
                "server.toml",
            ],
            &["uk-server", "--require-stealth", "keygen"],
        ] {
            let parsed = Args::try_parse_from(argv).unwrap();
            assert!(parsed.require_stealth, "failed for {argv:?}");
        }
    }

    #[test]
    fn ensure_require_stealth_enforces_stealth_config() {
        let non_stealth: ServerConfig = toml::from_str(
            r#"
listen = "127.0.0.1:443"
cert_path = "cert.pem"
key_path = "key.pem"

[[credentials]]
key_id = "client"
secret = "0123456789abcdef0123456789abcdef"
"#,
        )
        .unwrap();
        assert!(!non_stealth.stealth_enabled());
        assert!(ensure_require_stealth(false, &non_stealth).is_ok());
        let err = ensure_require_stealth(true, &non_stealth)
            .unwrap_err()
            .to_string();
        assert!(err.contains("--require-stealth"), "{err}");

        let stealth: ServerConfig = toml::from_str(
            r#"
listen = "127.0.0.1:443"

[stealth]
mode = "reality"
private_key_path = "stealth.key"
fallback_dest = "cdn.example.com:443"

[[credentials]]
key_id = "client"
secret = "0123456789abcdef0123456789abcdef"
short_id = "0123456789abcdef"
"#,
        )
        .unwrap();
        assert!(stealth.stealth_enabled());
        assert!(ensure_require_stealth(true, &stealth).is_ok());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn shutdown_signal_exits_promptly_on_sigterm_while_reload_is_stalled() {
        use std::sync::Arc;
        use std::time::Duration;
        use tokio::sync::{Notify, mpsc};

        let (term_tx, term_rx) = mpsc::channel(1);
        let (hup_tx, hup_rx) = mpsc::channel(4);
        let reload_entered = Arc::new(Notify::new());
        let release_reload = Arc::new(Notify::new());

        let entered_fut = reload_entered.notified();
        tokio::pin!(entered_fut);
        entered_fut.as_mut().enable();

        let signal_task = tokio::spawn({
            let reload_entered = Arc::clone(&reload_entered);
            let release_reload = Arc::clone(&release_reload);
            async move {
                shutdown_signal_with(
                    std::future::pending::<()>(),
                    Some(UnixSignalReceiver::Channel(term_rx)),
                    Some(UnixSignalReceiver::Channel(hup_rx)),
                    || {
                        let reload_entered = Arc::clone(&reload_entered);
                        let release_reload = Arc::clone(&release_reload);
                        async move {
                            reload_entered.notify_one();
                            release_reload.notified().await;
                            true
                        }
                    },
                )
                .await;
            }
        });

        hup_tx.send(()).await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), entered_fut)
            .await
            .expect("reload future should start immediately on SIGHUP");
        assert!(!signal_task.is_finished());

        // Deliver SIGTERM while reload is still stalled without releasing `release_reload`.
        term_tx.send(()).await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), signal_task)
            .await
            .expect("SIGTERM must terminate shutdown_signal without waiting for stalled reload")
            .expect("signal task panicked");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn shutdown_signal_exits_promptly_on_ctrl_c_while_reload_is_stalled() {
        use std::sync::Arc;
        use std::time::Duration;
        use tokio::sync::{Notify, mpsc, oneshot};

        let (_term_tx, term_rx) = mpsc::channel(1);
        let (hup_tx, hup_rx) = mpsc::channel(4);
        let (ctrl_c_tx, ctrl_c_rx) = oneshot::channel::<()>();
        let reload_entered = Arc::new(Notify::new());

        let entered_fut = reload_entered.notified();
        tokio::pin!(entered_fut);
        entered_fut.as_mut().enable();

        let signal_task = tokio::spawn({
            let reload_entered = Arc::clone(&reload_entered);
            async move {
                shutdown_signal_with(
                    async move {
                        let _ = ctrl_c_rx.await;
                    },
                    Some(UnixSignalReceiver::Channel(term_rx)),
                    Some(UnixSignalReceiver::Channel(hup_rx)),
                    || {
                        let reload_entered = Arc::clone(&reload_entered);
                        async move {
                            reload_entered.notify_one();
                            std::future::pending::<bool>().await
                        }
                    },
                )
                .await;
            }
        });

        hup_tx.send(()).await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), entered_fut)
            .await
            .expect("reload future should start immediately on SIGHUP");
        assert!(!signal_task.is_finished());

        ctrl_c_tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(1), signal_task)
            .await
            .expect("Ctrl+C must terminate shutdown_signal without waiting for stalled reload")
            .expect("signal task panicked");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn shutdown_signal_serializes_hup_reloads_and_exits_on_sigterm() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Duration;
        use tokio::sync::{Notify, mpsc};

        let (term_tx, term_rx) = mpsc::channel(1);
        let (hup_tx, hup_rx) = mpsc::channel(4);
        let in_flight = Arc::new(AtomicUsize::new(0));
        let max_in_flight = Arc::new(AtomicUsize::new(0));
        let started_count = Arc::new(AtomicUsize::new(0));
        let first_entered = Arc::new(Notify::new());
        let first_release = Arc::new(Notify::new());
        let second_done = Arc::new(Notify::new());

        let first_entered_fut = first_entered.notified();
        tokio::pin!(first_entered_fut);
        first_entered_fut.as_mut().enable();

        let second_done_fut = second_done.notified();
        tokio::pin!(second_done_fut);
        second_done_fut.as_mut().enable();

        let signal_task = tokio::spawn({
            let in_flight = Arc::clone(&in_flight);
            let max_in_flight = Arc::clone(&max_in_flight);
            let started_count = Arc::clone(&started_count);
            let first_entered = Arc::clone(&first_entered);
            let first_release = Arc::clone(&first_release);
            let second_done = Arc::clone(&second_done);
            async move {
                shutdown_signal_with(
                    std::future::pending::<()>(),
                    Some(UnixSignalReceiver::Channel(term_rx)),
                    Some(UnixSignalReceiver::Channel(hup_rx)),
                    || {
                        let in_flight = Arc::clone(&in_flight);
                        let max_in_flight = Arc::clone(&max_in_flight);
                        let started_count = Arc::clone(&started_count);
                        let first_entered = Arc::clone(&first_entered);
                        let first_release = Arc::clone(&first_release);
                        let second_done = Arc::clone(&second_done);
                        async move {
                            let active = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                            max_in_flight.fetch_max(active, Ordering::SeqCst);
                            let seq = started_count.fetch_add(1, Ordering::SeqCst) + 1;
                            if seq == 1 {
                                first_entered.notify_one();
                                first_release.notified().await;
                            } else if seq == 2 {
                                second_done.notify_one();
                            }
                            in_flight.fetch_sub(1, Ordering::SeqCst);
                            true
                        }
                    },
                )
                .await;
            }
        });

        hup_tx.send(()).await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), first_entered_fut)
            .await
            .unwrap();
        assert_eq!(started_count.load(Ordering::SeqCst), 1);

        // Send second HUP while reload #1 is still in-flight: must NOT run concurrently.
        hup_tx.send(()).await.unwrap();
        tokio::task::yield_now().await;
        assert_eq!(started_count.load(Ordering::SeqCst), 1);
        assert_eq!(max_in_flight.load(Ordering::SeqCst), 1);

        first_release.notify_one();
        tokio::time::timeout(Duration::from_secs(1), second_done_fut)
            .await
            .unwrap();
        assert_eq!(started_count.load(Ordering::SeqCst), 2);
        assert_eq!(max_in_flight.load(Ordering::SeqCst), 1);

        term_tx.send(()).await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), signal_task)
            .await
            .unwrap()
            .unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn queue_config_reload_rejects_missing_stealth_when_require_stealth_enabled() {
        use std::os::unix::fs::PermissionsExt;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let dir = std::env::temp_dir().join(format!(
            "uk-server-main-require-stealth-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let stealth_key = dir.join("stealth.key");
        let priv_key = StealthPrivateKey::generate(&mut rand::rngs::OsRng).unwrap();
        write_owner_only_file(&stealth_key, priv_key.to_hex().as_bytes()).unwrap();

        // Bind and drop a local TCP listener so reality startup probe gets immediate ECONNREFUSED.
        let closed_fb = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let fb_addr = closed_fb.local_addr().unwrap();
        drop(closed_fb);

        let obs_probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let obs_addr = obs_probe.local_addr().unwrap();
        drop(obs_probe);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = listener.local_addr().unwrap();

        let cfg_path = dir.join("server.toml");
        fs::write(
            &cfg_path,
            format!(
                r#"
listen = "{listen_addr}"
observability_listen = "{obs_addr}"

[stealth]
mode = "reality"
private_key_path = "{}"
fallback_dest = "{fb_addr}"
server_names = ["cdn.example.com"]

[[credentials]]
key_id = "client"
secret = "0123456789abcdef0123456789abcdef"
short_id = "0123456789abcdef"
"#,
                stealth_key.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&cfg_path, fs::Permissions::from_mode(0o600)).unwrap();

        let initial_cfg = ServerConfig::load(&cfg_path).unwrap();
        let (reload_handle, reload_rx) = server_reload_channel();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let server_task = tokio::spawn(uk_server::run_on_listener_until_shutdown_with_reload(
            initial_cfg,
            listener,
            reload_rx,
            async move {
                let _ = stop_rx.await;
            },
        ));

        // Wait for observability /metrics to come up.
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            if tokio::net::TcpStream::connect(obs_addr).await.is_ok() {
                break;
            }
            assert!(tokio::time::Instant::now() < deadline);
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }

        // Overwrite config on disk stripping [stealth] -> queue_config_reload with require_stealth=true must reject it.
        fs::write(
            &cfg_path,
            format!(
                r#"
listen = "{listen_addr}"
observability_listen = "{obs_addr}"
cert_path = "cert.pem"
key_path = "key.pem"

[[credentials]]
key_id = "client"
secret = "0123456789abcdef0123456789abcdef"
"#
            ),
        )
        .unwrap();
        fs::set_permissions(&cfg_path, fs::Permissions::from_mode(0o600)).unwrap();

        let keep_running =
            queue_config_reload(cfg_path.to_str().unwrap(), &reload_handle, true).await;
        assert!(keep_running);

        let mut obs = tokio::net::TcpStream::connect(obs_addr).await.unwrap();
        obs.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut body = String::new();
        obs.read_to_string(&mut body).await.unwrap();
        assert!(
            body.contains("uncrowned_king_server_config_reload_failures_total 1\n"),
            "{body}"
        );

        let _ = stop_tx.send(());
        server_task.await.unwrap().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn queue_config_reload_redacts_toml_credentials_in_logs() {
        use std::os::unix::fs::PermissionsExt;
        use std::sync::{Arc, Mutex};
        use tracing::instrument::WithSubscriber as _;

        #[derive(Clone, Default)]
        struct SharedBuf(Arc<Mutex<Vec<u8>>>);

        impl std::io::Write for SharedBuf {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let _log_guard = LOG_CAPTURE_LOCK.lock().await;
        tracing::callsite::rebuild_interest_cache();
        let dir = std::env::temp_dir().join(format!(
            "uk-server-main-reload-redact-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("server.toml");
        fs::write(
            &cfg_path,
            r#"
listen = "127.0.0.1:443"
cert_path = "cert.pem"
key_path = "key.pem"
SUPER_SECRET_RELOAD_KEY = 1

[[credentials]]
key_id = "alice"
secret = 1234567890123456
short_id = 0x1122334455667788
"#,
        )
        .unwrap();
        fs::set_permissions(&cfg_path, fs::Permissions::from_mode(0o600)).unwrap();

        let (reload_handle, reload_rx) = server_reload_channel();
        // Drop the receiver so report_load_failure returns ServerStopped promptly
        // right after `queue_config_reload` emits its warning log.
        drop(reload_rx);

        let logs = SharedBuf::default();
        let writer_buf = logs.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(tracing::Level::WARN)
            .with_writer(move || writer_buf.clone())
            .finish();

        let keep_running = queue_config_reload(cfg_path.to_str().unwrap(), &reload_handle, false)
            .with_subscriber(subscriber)
            .await;
        assert!(!keep_running);

        let captured = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
        assert!(
            captured.contains("server.config.reload_load_failure"),
            "{captured}"
        );
        for sentinel in [
            "SUPER_SECRET_RELOAD_KEY",
            "1234567890123456",
            "0x1122334455667788",
            "1234605616436508552",
        ] {
            assert!(
                !captured.contains(sentinel),
                "SIGHUP reload failure log leaked {sentinel:?}: {captured}"
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn validate_unique_output_targets_rejects_hard_link_to_same_inode() {
        let dir = std::env::temp_dir().join(format!(
            "uk-server-main-hardlink-check-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let key_a = dir.join("stealth.key");
        let key_b = dir.join("hardlink.key");
        let cert = dir.join("self.crt");
        fs::write(&key_a, "ORIGINAL-KEY\n").unwrap();
        fs::hard_link(&key_a, &key_b).unwrap();

        let err = validate_unique_output_targets(&[
            (&key_a, "private key"),
            (&cert, "certificate"),
            (&key_b, "private key"),
        ])
        .unwrap_err()
        .to_string();
        assert!(err.contains("same file"), "{err}");
        assert_eq!(fs::read_to_string(&key_a).unwrap(), "ORIGINAL-KEY\n");

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn queue_config_reload_times_out_when_config_loader_hangs() {
        use std::sync::{Arc, Mutex};
        use tracing::instrument::WithSubscriber as _;

        #[derive(Clone, Default)]
        struct SharedBuf(Arc<Mutex<Vec<u8>>>);

        impl std::io::Write for SharedBuf {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let _log_guard = LOG_CAPTURE_LOCK.lock().await;
        tracing::callsite::rebuild_interest_cache();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let (started_tx, started_rx) = std::sync::mpsc::channel::<()>();
        let (reload_handle, reload_rx) = server_reload_channel();
        drop(reload_rx);

        let logs = SharedBuf::default();
        let writer_buf = logs.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(tracing::Level::WARN)
            .with_writer(move || writer_buf.clone())
            .finish();

        let started = tokio::time::Instant::now();
        let keep_running = queue_config_reload_with_loader(
            move || {
                // Signal that the blocking thread is inside the loader before
                // parking, so the 80ms timeout budget below measures a
                // genuinely hung load rather than thread-spawn latency on a
                // loaded runner (where spawn_blocking startup alone can
                // exceed the budget and take the error path instead).
                let _ = started_tx.send(());
                let _ = release_rx.recv();
                Err("stalled loader released".into())
            },
            &reload_handle,
            false,
            std::time::Duration::from_millis(80),
        )
        .with_subscriber(subscriber)
        .await;
        let elapsed = started.elapsed();

        let _ = release_tx.send(());
        assert!(!keep_running);
        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "hung config loader must abort via bounded timeout, took {elapsed:?}"
        );
        // The loader must have entered before the timeout fired; if the
        // blocking pool failed to schedule it within its 5s budget the
        // design intent (timeout while hung) was not exercised.
        started_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("blocking config loader thread must enter closure before timing out");
        let captured = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
        assert!(
            captured.contains("server.config.reload_load_timeout"),
            "expected reload_load_timeout log, got: {captured}"
        );
    }

    #[cfg(unix)]
    #[allow(clippy::too_many_lines)]
    #[tokio::test]
    async fn c1_sv_07_queue_config_reload_caps_concurrent_hung_loads() {
        use std::sync::{
            Arc, Mutex,
            atomic::{AtomicUsize, Ordering},
        };
        use tracing::instrument::WithSubscriber as _;

        #[derive(Clone, Default)]
        struct SharedBuf(Arc<Mutex<Vec<u8>>>);

        impl std::io::Write for SharedBuf {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let _log_guard = LOG_CAPTURE_LOCK.lock().await;
        tracing::callsite::rebuild_interest_cache();
        let (reload_handle, reload_rx) = server_reload_channel();
        drop(reload_rx);
        let permits = Arc::new(tokio::sync::Semaphore::new(2));
        let invocations = Arc::new(AtomicUsize::new(0));
        let (tx1, rx1) = std::sync::mpsc::channel::<()>();
        let (tx2, rx2) = std::sync::mpsc::channel::<()>();
        let (started_tx, started_rx) = std::sync::mpsc::channel::<()>();

        for rx in [rx1, rx2] {
            let inv = Arc::clone(&invocations);
            let started = started_tx.clone();
            let keep_running = queue_config_reload_with_loader_and_permits(
                move || {
                    inv.fetch_add(1, Ordering::SeqCst);
                    let _ = started.send(());
                    let _ = rx.recv();
                    Err("stalled loader released".into())
                },
                &reload_handle,
                false,
                std::time::Duration::from_millis(50),
                &permits,
            )
            .await;
            assert!(!keep_running);
        }
        // Deterministically wait for both blocking threads to enter their closures
        // before checking `invocations` (eliminating scheduling-jitter flakes).
        for _ in 0..2 {
            started_rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .expect("blocking config loader thread must enter closure");
        }
        assert_eq!(invocations.load(Ordering::SeqCst), 2);
        assert_eq!(permits.available_permits(), 0);

        let logs = SharedBuf::default();
        let writer_buf = logs.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(tracing::Level::WARN)
            .with_writer(move || writer_buf.clone())
            .finish();

        let inv3 = Arc::clone(&invocations);
        let keep_running_3 = queue_config_reload_with_loader_and_permits(
            move || {
                inv3.fetch_add(1, Ordering::SeqCst);
                Err("must not run while saturated".into())
            },
            &reload_handle,
            false,
            std::time::Duration::from_secs(5),
            &permits,
        )
        .with_subscriber(subscriber)
        .await;
        assert!(!keep_running_3);
        assert_eq!(
            invocations.load(Ordering::SeqCst),
            2,
            "saturated reload must fail fast without spawning another blocking loader thread"
        );
        let captured = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
        assert!(
            captured.contains("server.config.reload_load_saturated"),
            "expected reload_load_saturated log, got: {captured}"
        );

        let _ = tx1.send(());
        let _ = tx2.send(());
        let recovered =
            tokio::time::timeout(std::time::Duration::from_secs(5), permits.acquire_many(2))
                .await
                .expect("permits must be returned after stalled loaders unblock")
                .unwrap();
        drop(recovered);

        let inv4 = Arc::clone(&invocations);
        let _ = queue_config_reload_with_loader_and_permits(
            move || {
                inv4.fetch_add(1, Ordering::SeqCst);
                Err("expected reload error after recovery".into())
            },
            &reload_handle,
            false,
            std::time::Duration::from_secs(5),
            &permits,
        )
        .await;
        assert_eq!(invocations.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn c5_08_wait_for_ctrl_c_result_stays_pending_on_error_and_resolves_on_ok() {
        let err_fut = wait_for_ctrl_c_result(async {
            Err(std::io::Error::other("ctrl_c handler unavailable"))
        });
        tokio::pin!(err_fut);
        tokio::select! {
            biased;
            () = &mut err_fut => {
                panic!("wait_for_ctrl_c_result must stay pending when signal registration fails");
            }
            () = tokio::task::yield_now() => {}
        }

        let ok_fut = wait_for_ctrl_c_result(async { Ok(()) });
        tokio::pin!(ok_fut);
        tokio::select! {
            biased;
            () = &mut ok_fut => {}
            () = tokio::task::yield_now() => {
                panic!("wait_for_ctrl_c_result must resolve when Ctrl-C succeeds");
            }
        }
    }

    #[test]
    fn m_sr_03_publish_fresh_outputs_rolls_back_earlier_links_on_mid_batch_failure() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("uk-server-m-sr-03-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();

        let key_path = dir.join("stealth.key");
        let tls_key_path = dir.join("tls.key");
        let tls_cert_path = dir.join("tls.crt");

        {
            let staged = vec![
                stage_output_file(&key_path, "private key", b"stealth-secret\n", 0o600).unwrap(),
                stage_output_file(&tls_key_path, "private key", b"tls-key-pem\n", 0o600).unwrap(),
                stage_output_file(&tls_cert_path, "certificate", b"tls-cert-pem\n", 0o644).unwrap(),
            ];
            // Simulate a concurrent creator claiming the second destination
            // after staging completed so hard_link #1 succeeds and #2 fails.
            fs::write(&tls_key_path, b"CONCURRENT-SENTINEL\n").unwrap();

            let err = publish_fresh_outputs(&staged)
                .expect_err("mid-batch hard_link collision must fail");
            let io_err = err
                .downcast_ref::<std::io::Error>()
                .expect("hard_link failure must propagate std::io::Error");
            assert_eq!(io_err.kind(), std::io::ErrorKind::AlreadyExists);
        }

        assert!(
            !key_path.exists(),
            "earlier fresh link must be unlinked on rollback"
        );
        assert_eq!(
            fs::read(&tls_key_path).unwrap(),
            b"CONCURRENT-SENTINEL\n",
            "pre-existing destination must not be touched or unlinked"
        );
        assert!(!tls_cert_path.exists());
        let leftover_tmps: Vec<String> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains(".uk-tmp-"))
            .collect();
        assert!(
            leftover_tmps.is_empty(),
            "all staged temporary files must be unlinked on drop: {leftover_tmps:?}"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
