//! ARTEMIS command-line entry point.
//!
//! Created and maintained by Jailani (https://github.com/JailaniGans).
//! Contributions are welcome; see CONTRIBUTING.md for the development workflow.
//!
//! The scan report is printed directly to the terminal; ARTEMIS does not write
//! report files.

use std::env;
use std::io::IsTerminal;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::Parser;
use tracing_subscriber::EnvFilter;

use artemis::cli::arguments::{
    BANNER, Cli, Commands, ConfigArgs, ConfigFormat, GlobalArgs, HistoryArgs, HistoryCommand,
    HistoryListArgs, ScanArgs,
};
use artemis::core::config::Settings;
use artemis::core::engine;
use artemis::output::terminal;
use artemis::storage::database::Database;
use artemis::utils::error::{ArtemisError, Result};

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    init_tracing(&cli.global);

    match run(cli).await {
        Ok(code) => code,
        Err(error) => {
            eprintln!("artemis: {error}");
            ExitCode::from(1)
        }
    }
}

async fn run(cli: Cli) -> Result<ExitCode> {
    let mut settings = load_settings(&cli.global)?;
    apply_global(&cli.global, &mut settings)?;

    match cli.command {
        Commands::Scan(args) => run_scan(&cli.global, settings, args).await,
        Commands::History(args) => run_history(&cli.global, settings, args),
        Commands::Config(args) => run_config(settings, args),
    }
}

async fn run_scan(global: &GlobalArgs, mut settings: Settings, args: ScanArgs) -> Result<ExitCode> {
    args.apply(&mut settings).map_err(ArtemisError::Config)?;

    let show = settings.show_progress && !global.quiet;
    let color = color_enabled(global);
    if show {
        eprint!("{BANNER}");
        eprintln!(
            "Scanning {} target(s) with {} concurrent request(s) at {:.1} req/s...\n",
            args.targets.len(),
            settings.concurrency,
            settings.requests_per_second
        );
    }

    let outcome = engine::run(settings, &args.targets).await?;
    terminal::print(&outcome.report, color);

    if let Some(id) = &outcome.saved_id {
        if !global.quiet {
            eprintln!("\nSaved scan history as {id}");
        }
    }

    if outcome.report.interrupted {
        Ok(ExitCode::from(130))
    } else {
        Ok(ExitCode::SUCCESS)
    }
}

fn run_history(global: &GlobalArgs, settings: Settings, args: HistoryArgs) -> Result<ExitCode> {
    let database = open_database(&settings)?;
    let command = args
        .command
        .unwrap_or(HistoryCommand::List(HistoryListArgs {
            limit: 20,
            json: false,
        }));

    match command {
        HistoryCommand::List(list) => list_history(&database, list),
        HistoryCommand::Show(show) => {
            let report = database.load_report(&show.id)?.ok_or_else(|| {
                ArtemisError::Storage(format!("scan '{}' was not found", show.id))
            })?;
            terminal::print(&report, color_enabled(global));
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn list_history(database: &Database, args: HistoryListArgs) -> Result<ExitCode> {
    let entries = database.list_scans(args.limit)?;

    if args.json {
        let text = serde_json::to_string_pretty(&entries).map_err(|error| {
            ArtemisError::Output(format!("failed to serialize history: {error}"))
        })?;
        println!("{text}");
        return Ok(ExitCode::SUCCESS);
    }

    if entries.is_empty() {
        println!("No scans recorded yet. Run 'artemis scan <TARGET>' first.");
        return Ok(ExitCode::SUCCESS);
    }

    println!(
        "{:<28}  {:<26}  {:<12}  {:>8}  {:>8}  {}",
        "ID", "TARGET", "STARTED", "ENDPOINTS", "OBSERVED", "STATUS"
    );
    println!("{}", "-".repeat(110));
    for entry in entries {
        let started = entry
            .started_at
            .split('T')
            .next()
            .unwrap_or(&entry.started_at);
        let status = if entry.interrupted {
            "interrupted"
        } else {
            "complete"
        };
        println!(
            "{:<28}  {:<26}  {:<12}  {:>8}  {:>8}  {}",
            entry.id,
            truncate(&entry.target, 26),
            started,
            entry.endpoints,
            entry.observations,
            status
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn run_config(settings: Settings, args: ConfigArgs) -> Result<ExitCode> {
    let effective = if args.defaults {
        Settings::default()
    } else {
        settings
    };

    let text = match args.format {
        ConfigFormat::Toml => toml::to_string_pretty(&effective).map_err(|error| {
            ArtemisError::Config(format!(
                "failed to serialize configuration as TOML: {error}"
            ))
        })?,
        ConfigFormat::Json => serde_json::to_string_pretty(&effective).map_err(|error| {
            ArtemisError::Config(format!(
                "failed to serialize configuration as JSON: {error}"
            ))
        })?,
    };

    if let Some(path) = args.write {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|error| {
                    ArtemisError::Output(format!(
                        "failed to create configuration directory {}: {error}",
                        parent.display()
                    ))
                })?;
            }
        }
        std::fs::write(&path, format!("{text}\n")).map_err(|error| {
            ArtemisError::Output(format!(
                "failed to write configuration {}: {error}",
                path.display()
            ))
        })?;
        println!("Wrote configuration to {}", path.display());
    } else {
        println!("{text}");
    }

    Ok(ExitCode::SUCCESS)
}

fn load_settings(global: &GlobalArgs) -> Result<Settings> {
    match config_path(global) {
        Some(path) => {
            if !global.quiet {
                eprintln!("Using configuration {}", path.display());
            }
            Settings::load_file(&path)
        }
        None => Ok(Settings::default()),
    }
}

fn config_path(global: &GlobalArgs) -> Option<PathBuf> {
    if let Some(path) = &global.config {
        return Some(path.clone());
    }
    if let Some(value) = env::var_os("ARTEMIS_CONFIG") {
        let path = PathBuf::from(value);
        if path.is_file() {
            return Some(path);
        }
    }
    let local = PathBuf::from("artemis.toml");
    if local.is_file() {
        return Some(local);
    }
    dirs::config_dir()
        .map(|directory| directory.join("artemis").join("config.toml"))
        .filter(|path| path.is_file())
}

fn apply_global(global: &GlobalArgs, settings: &mut Settings) -> Result<()> {
    if let Some(database) = &global.database {
        settings.database_path = Some(database.clone());
        settings.database_enabled = true;
    }
    if global.no_database {
        settings.database_enabled = false;
    }
    settings.validate()
}

fn open_database(settings: &Settings) -> Result<Arc<Database>> {
    if !settings.database_enabled {
        return Err(ArtemisError::Config(
            "scan history is disabled; run without --no-database".to_string(),
        ));
    }
    let path = settings.resolved_database_path().ok_or_else(|| {
        ArtemisError::Config(
            "no database location is available; pass --database <PATH>".to_string(),
        )
    })?;
    Database::open(&path)
}

fn init_tracing(global: &GlobalArgs) {
    let level = if global.quiet {
        "error"
    } else {
        match global.verbose {
            0 => "warn",
            1 => "info",
            2 => "debug",
            _ => "trace",
        }
    };
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(level));
    let ansi =
        !global.no_color && env::var_os("NO_COLOR").is_none() && std::io::stderr().is_terminal();
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_ansi(ansi)
        .with_target(false)
        .compact()
        .init();
}

fn color_enabled(global: &GlobalArgs) -> bool {
    !global.no_color && env::var_os("NO_COLOR").is_none() && std::io::stdout().is_terminal()
}

fn truncate(value: &str, limit: usize) -> String {
    if value.chars().count() <= limit {
        return value.to_string();
    }
    if limit <= 3 {
        return value.chars().take(limit).collect();
    }
    let mut out = value.chars().take(limit - 3).collect::<String>();
    out.push_str("...");
    out
}
