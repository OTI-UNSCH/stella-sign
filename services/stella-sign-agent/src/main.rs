// Windows: no console window for the release build launched at login.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use stella_sign_agent::{SERVICE, settings};

/// Agente local de firma digital de la UNSCH (DNIe, Keychain, almacén de Windows).
#[derive(Parser)]
#[command(version, about)]
struct Cli {
    /// Archivo de configuración adicional (sobre agent*.toml de la carpeta del usuario).
    #[arg(long, short, global = true, env = "STELLA_CONFIG")]
    config: Option<PathBuf>,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Atiende la API local (por defecto).
    Serve,
    /// Imprime la configuración efectiva y las carpetas usadas.
    Config,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let sources = settings::sources(cli.config.clone());
    let s: settings::Settings = match sources.load() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };
    if let Some(Command::Config) = cli.command {
        println!("# carpeta de configuración: {}", sources.dir.display());
        println!("# carpeta de datos: {}", settings::data_dir().display());
        for f in sources.present_files() {
            println!("# {}", f.display());
        }
        println!("{s:#?}");
        return ExitCode::SUCCESS;
    }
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
            &s.telemetry,
            SERVICE,
            env!("CARGO_PKG_VERSION"),
        ) {
            Ok(t) => t,
            Err(e) => {
                eprintln!("error: telemetría: {e}");
                return ExitCode::FAILURE;
            }
        };
        for f in sources.present_files() {
            tracing::info!(file = %f.display(), "configuración cargada");
        }
        let code = match stella_sign_agent::serve(s).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                tracing::error!(error = %e, "el agente terminó con error");
                ExitCode::FAILURE
            }
        };
        tokio::task::spawn_blocking(move || telemetry.shutdown())
            .await
            .ok();
        code
    })
}
