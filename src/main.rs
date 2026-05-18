use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use std::env;
use std::ffi::OsString;
use std::path::PathBuf;
use std::process::Command as ProcessCommand;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use turnkey_ssh_ca_poc::config::Config;
use turnkey_ssh_ca_poc::openssh_cert::{
    UserCertTemplate, ca_public_key_from_p256_hex, ca_public_key_openssh_line,
    read_subject_public_key, write_cert,
};
use turnkey_ssh_ca_poc::signature::encode_ecdsa_p256_signature;

#[derive(Debug, Parser)]
#[command(name = "turnkey-ssh-ca-poc")]
#[command(about = "Local-only Turnkey OpenSSH user certificate POC")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    Doctor,
    GenUserKey {
        #[arg(long)]
        out: PathBuf,
    },
    Issue {
        #[arg(long)]
        user_public_key: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        principal: String,
        #[arg(long, default_value_t = 10)]
        valid_minutes: u64,
        #[arg(long, default_value = "turnkey-ssh-ca-poc")]
        key_id: String,
    },
    Inspect {
        #[arg(long)]
        cert: PathBuf,
    },
    CaPublicKey {
        #[arg(long)]
        out: Option<PathBuf>,
    },
    Ssh {
        host: String,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        user: Option<String>,
        #[arg(long)]
        principal: Option<String>,
        #[arg(long)]
        identity_file: Option<PathBuf>,
        #[arg(long)]
        cert_file: Option<PathBuf>,
        #[arg(long)]
        valid_minutes: Option<u64>,
        #[arg(last = true)]
        ssh_args: Vec<OsString>,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Doctor => doctor().await,
        Command::GenUserKey { out } => gen_user_key(out),
        Command::Issue {
            user_public_key,
            out,
            principal,
            valid_minutes,
            key_id,
        } => issue(user_public_key, out, principal, valid_minutes, key_id).await,
        Command::Inspect { cert } => inspect(cert),
        Command::CaPublicKey { out } => ca_public_key(out),
        Command::Ssh {
            host,
            dry_run,
            user,
            principal,
            identity_file,
            cert_file,
            valid_minutes,
            ssh_args,
        } => {
            ssh(
                host,
                dry_run,
                user,
                principal,
                identity_file,
                cert_file,
                valid_minutes,
                ssh_args,
            )
            .await
        }
    }
}

fn ca_public_key(out: Option<PathBuf>) -> Result<()> {
    let config = Config::load()?;
    let line = ca_public_key_openssh_line(&config.ca_public_key_hex, "turnkey-ssh-user-ca")?;
    match out {
        Some(path) => {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(&path, line.as_bytes())
                .with_context(|| format!("failed to write {}", path.display()))?;
            println!("wrote CA public key: {}", path.display());
        }
        None => print!("{line}"),
    }
    Ok(())
}

async fn doctor() -> Result<()> {
    let config = Config::load()?;
    config.validate_default_p256_path()?;
    println!("local config OK");
    println!("organization id: {}", config.organization_id);
    println!("Turnkey CA private key id: {}", config.ca_private_key_id);
    println!("hash mode: {}", config.hash_function.as_str_name());
    match turnkey_ssh_ca_poc::turnkey::doctor(&config).await {
        Ok(summary) => println!("{summary}"),
        Err(err) => {
            println!("Turnkey whoami unavailable: {err:#}");
            println!("first real Turnkey proof will be the issue signing call");
        }
    }
    Ok(())
}

fn gen_user_key(out: PathBuf) -> Result<()> {
    if let Some(parent) = out.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if out.exists() {
        bail!("refusing to overwrite existing key {}", out.display());
    }

    let status = ProcessCommand::new("ssh-keygen")
        .arg("-t")
        .arg("ed25519")
        .arg("-N")
        .arg("")
        .arg("-f")
        .arg(&out)
        .status()
        .context("failed to run ssh-keygen")?;
    if !status.success() {
        bail!("ssh-keygen failed with status {status}");
    }

    println!("generated user key: {}", out.display());
    println!("public key: {}.pub", out.display());
    Ok(())
}

async fn issue(
    user_public_key: PathBuf,
    out: PathBuf,
    principal: String,
    valid_minutes: u64,
    key_id: String,
) -> Result<()> {
    if valid_minutes == 0 {
        bail!("--valid-minutes must be greater than zero");
    }

    let cert = issue_cert(&user_public_key, principal, valid_minutes, key_id).await?;
    write_cert(&out, &cert)?;

    println!("wrote certificate: {}", out.display());
    inspect(out)
}

async fn issue_cert(
    user_public_key: &PathBuf,
    principal: String,
    valid_minutes: u64,
    key_id: String,
) -> Result<turnkey_ssh_ca_poc::openssh_cert::OpenSshUserCert> {
    if valid_minutes == 0 {
        bail!("validity window must be greater than zero minutes");
    }

    let config = Config::load()?;
    config.validate_default_p256_path()?;

    let subject = read_subject_public_key(user_public_key)?;
    let ca_public_key = ca_public_key_from_p256_hex(&config.ca_public_key_hex)?;
    let now = unix_now()?;
    let valid_after = now.saturating_sub(30);
    let valid_before = now
        .checked_add(valid_minutes.saturating_mul(60))
        .context("validity window overflow")?;

    let mut template =
        UserCertTemplate::new(subject, ca_public_key, principal, valid_after, valid_before);
    template.key_id = key_id;
    template.comment = format!("{} {}", template.key_id, user_public_key.display());

    let tbs = template.bytes_to_be_signed()?;
    println!("bytes-to-be-signed: {} bytes", tbs.len());
    println!("payload hash mode: {}", config.hash_function.as_str_name());

    let sig_parts = turnkey_ssh_ca_poc::turnkey::sign_cert_payload(&config, &tbs).await?;
    let signature = encode_ecdsa_p256_signature(&sig_parts)?;
    template.assemble(tbs, signature)
}

async fn ssh(
    host: String,
    dry_run: bool,
    user: Option<String>,
    principal: Option<String>,
    identity_file: Option<PathBuf>,
    cert_file: Option<PathBuf>,
    valid_minutes: Option<u64>,
    ssh_args: Vec<OsString>,
) -> Result<()> {
    let config = SshConfig::load(user, principal, identity_file, cert_file, valid_minutes)?;
    ensure_user_key(&config.identity_file)?;

    let public_key = PathBuf::from(format!("{}.pub", config.identity_file.display()));
    let cert = issue_cert(
        &public_key,
        config.principal.clone(),
        config.valid_minutes,
        "turnkey-ssh-ca-poc".to_string(),
    )
    .await?;
    write_cert(&config.cert_file, &cert)?;

    println!("issued short-lived cert: {}", config.cert_file.display());
    inspect(config.cert_file.clone())?;

    let target = format!("{}@{}", config.ssh_user, host);
    let mut command = ProcessCommand::new("ssh");
    command
        .arg("-i")
        .arg(&config.identity_file)
        .arg("-o")
        .arg(format!("CertificateFile={}", config.cert_file.display()))
        .arg("-o")
        .arg("IdentitiesOnly=yes")
        .args(&ssh_args)
        .arg(&target);

    if dry_run {
        println!("dry run: not connecting");
        println!("ssh command:");
        println!("{}", display_command(&command));
        return Ok(());
    }

    println!("connecting with OpenSSH:");
    println!("{}", display_command(&command));

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        Err(command.exec()).context("failed to exec ssh")
    }

    #[cfg(not(unix))]
    {
        let status = command.status().context("failed to run ssh")?;
        if !status.success() {
            bail!("ssh failed with status {status}");
        }
        Ok(())
    }
}

fn inspect(cert: PathBuf) -> Result<()> {
    let text = std::fs::read_to_string(&cert)
        .with_context(|| format!("failed to read certificate {}", cert.display()))?;
    let parsed =
        ssh_key::Certificate::from_openssh(&text).context("ssh-key failed to parse cert")?;
    let ca_fingerprint = parsed.signature_key().fingerprint(Default::default());
    parsed
        .validate_at(unix_now()?, [&ca_fingerprint])
        .context("ssh-key certificate signature/validity verification failed")?;

    println!("Rust parse/verify: OK");
    println!("key id: {}", parsed.key_id());
    println!("serial: {}", parsed.serial());
    println!("principals: {}", parsed.valid_principals().join(","));
    println!("valid_after: {}", parsed.valid_after());
    println!("valid_before: {}", parsed.valid_before());
    println!("CA fingerprint: {ca_fingerprint}");

    match ProcessCommand::new("ssh-keygen")
        .arg("-L")
        .arg("-f")
        .arg(&cert)
        .output()
    {
        Ok(output) if output.status.success() => {
            println!("ssh-keygen -L:");
            print!("{}", String::from_utf8_lossy(&output.stdout));
        }
        Ok(output) => {
            println!("ssh-keygen -L failed with status {}", output.status);
            print!("{}", String::from_utf8_lossy(&output.stderr));
        }
        Err(err) => println!("ssh-keygen -L unavailable: {err}"),
    }

    Ok(())
}

fn unix_now() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs())
}

#[derive(Debug)]
struct SshConfig {
    ssh_user: String,
    principal: String,
    identity_file: PathBuf,
    cert_file: PathBuf,
    valid_minutes: u64,
}

impl SshConfig {
    fn load(
        user: Option<String>,
        principal: Option<String>,
        identity_file: Option<PathBuf>,
        cert_file: Option<PathBuf>,
        valid_minutes: Option<u64>,
    ) -> Result<Self> {
        let _ = dotenvy::dotenv();
        let default_user = env::var("USER").unwrap_or_else(|_| "ssh-ca-user".to_string());
        let principal = principal
            .or_else(|| optional_env("TURNKEY_SSH_CA_PRINCIPAL"))
            .unwrap_or_else(|| default_user.clone());
        let ssh_user = user
            .or_else(|| optional_env("TURNKEY_SSH_CA_SSH_USER"))
            .unwrap_or_else(|| principal.clone());
        let identity_file = identity_file
            .or_else(|| optional_env("TURNKEY_SSH_CA_IDENTITY_FILE").map(PathBuf::from))
            .unwrap_or_else(|| PathBuf::from("./fixtures/user_key"));
        let cert_file = cert_file
            .or_else(|| optional_env("TURNKEY_SSH_CA_CERT_FILE").map(PathBuf::from))
            .unwrap_or_else(|| PathBuf::from("./out/user_key-cert.pub"));
        let valid_minutes = match valid_minutes {
            Some(minutes) => minutes,
            None => optional_env("TURNKEY_SSH_CA_VALID_MINUTES")
                .map(|value| value.parse::<u64>())
                .transpose()
                .context("TURNKEY_SSH_CA_VALID_MINUTES must be a positive integer")?
                .unwrap_or(10),
        };

        if valid_minutes == 0 {
            bail!("valid minutes must be greater than zero");
        }

        Ok(Self {
            ssh_user,
            principal,
            identity_file,
            cert_file,
            valid_minutes,
        })
    }
}

fn ensure_user_key(identity_file: &PathBuf) -> Result<()> {
    let public_key = PathBuf::from(format!("{}.pub", identity_file.display()));
    if identity_file.exists() && public_key.exists() {
        return Ok(());
    }
    if identity_file.exists() || public_key.exists() {
        bail!(
            "identity keypair is incomplete: expected {} and {}",
            identity_file.display(),
            public_key.display()
        );
    }

    println!(
        "local SSH identity missing; generating {}",
        identity_file.display()
    );
    gen_user_key(identity_file.clone())
}

fn optional_env(name: &str) -> Option<String> {
    env::var(name)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty() && !(v.starts_with('<') && v.ends_with('>')))
}

fn display_command(command: &ProcessCommand) -> String {
    let mut parts = vec![shell_quote(command.get_program())];
    parts.extend(command.get_args().map(shell_quote));
    parts.join(" ")
}

fn shell_quote(value: &std::ffi::OsStr) -> String {
    let value = value.to_string_lossy();
    if value
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-' | '=' | ':' | '@'))
    {
        value.into_owned()
    } else {
        format!("'{}'", value.replace('\'', "'\\''"))
    }
}
