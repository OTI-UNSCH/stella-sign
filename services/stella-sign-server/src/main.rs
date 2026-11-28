use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use stella_sign_server::{SERVICE, clients, settings};

/// Servidor de firma digital PAdES de la UNSCH.
#[derive(Parser)]
#[command(version, about)]
struct Cli {
    /// Archivo de configuración adicional (sobre config/server*.toml).
    #[arg(long, short, global = true, env = "STELLA_CONFIG")]
    config: Option<PathBuf>,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Atiende la API (por defecto).
    Serve,
    /// Configuración efectiva.
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },
    /// API keys de los sistemas.
    Key {
        #[command(subcommand)]
        action: KeyAction,
    },
}

#[derive(Subcommand)]
enum ConfigAction {
    /// Carga la configuración, abre los .pfx y valida los clientes, sin escuchar.
    Check,
    /// Imprime la configuración efectiva (sin contraseñas).
    Show,
}

#[derive(Subcommand)]
enum KeyAction {
    /// Genera una API key nueva y el bloque [[clients]] con su hash.
    Generate {
        /// Id del sistema (`sga`, `intranet`…).
        #[arg(long, default_value = "nuevo-sistema")]
        client: String,
        /// Perfiles de certificado que podrá usar.
        #[arg(long, value_delimiter = ',', default_value = "*")]
        certificates: Vec<String>,
    },
    /// SHA-256 de una key existente (para `key_sha256`).
    Hash { key: String },
}

fn load(cli: &Cli) -> Result<settings::Settings, String> {
    let sources = settings::sources(cli.config.clone());
    let s = sources.load().map_err(|e| e.to_string())?;
    Ok(s)
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command.as_ref().unwrap_or(&Command::Serve) {
        Command::Key { action } => key(action),
        Command::Config { action } => config(&cli, action),
        Command::Serve => serve(&cli),
    }
}

fn key(action: &KeyAction) -> ExitCode {
    match action {
        KeyAction::Generate {
            client,
            certificates,
        } => match clients::generate_key() {
            Ok(key) => {
                let certs = certificates
                    .iter()
                    .map(|c| format!("\"{c}\""))
                    .collect::<Vec<_>>()
                    .join(", ");
                println!("API key (entregar al sistema; no se vuelve a mostrar):\n\n  {key}\n");
                println!(
                    "Agregar a config/server.local.toml:\n\n[[clients]]\nid = \"{client}\"\nname = \"{client}\"\nkey_sha256 = \"{}\"\ncertificates = [{certs}]",
                    clients::hash_key(&key)
                );
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::FAILURE
            }
        },
        KeyAction::Hash { key } => {
            println!("{}", clients::hash_key(key));
            ExitCode::SUCCESS
        }
    }
}

fn config(cli: &Cli, action: &ConfigAction) -> ExitCode {
    let s = match load(cli) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };
    match action {
        ConfigAction::Show => {
            for f in settings::sources(cli.config.clone()).present_files() {
                println!("# {}", f.display());
            }
            println!("{s:#?}");
            ExitCode::SUCCESS
        }
        ConfigAction::Check => {
            let rt = tokio::runtime::Runtime::new().expect("runtime de tokio");
            match rt.block_on(async { stella_sign_server::build(&s) }) {
                Ok((_, summary)) => {
                    println!("configuración válida");
                    for (id, cn, _) in &summary.certificates {
                        println!("  certificado {id}: {cn}");
                    }
                    println!("  clientes habilitados: {}", summary.clients);
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
    }
}

fn serve(cli: &Cli) -> ExitCode {
    let settings = match load(cli) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("error: runtime de tokio: {e}");
            return ExitCode::FAILURE;
        }
    };
    rt.block_on(async move {
        let telemetry = match sign_platform::telemetry::init(
            &settings.telemetry,
            SERVICE,
            env!("CARGO_PKG_VERSION"),
        ) {
            Ok(t) => t,
            Err(e) => {
                eprintln!("error: telemetría: {e}");
                return ExitCode::FAILURE;
            }
        };
        for f in settings::sources(cli.config.clone()).present_files() {
            tracing::info!(file = %f.display(), "configuración cargada");
        }
        let code = match stella_sign_server::serve(settings).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                tracing::error!(error = %e, "el servidor terminó con error");
                ExitCode::FAILURE
            }
        };
        // Exporters flush on their own threads: shut down outside the async context.
        tokio::task::spawn_blocking(move || telemetry.shutdown())
            .await
            .ok();
        code
    })
}
