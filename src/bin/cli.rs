use clap::{Parser, Subcommand, CommandFactory, ValueEnum};
use tokio::net::UnixStream;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tero_firewall::{Command, Response, SOCKET_PATH, Direction, Action};
use std::error::Error;

#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, ValueEnum)]
enum CliDirection { In, Out }

#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, ValueEnum)]
enum Policy { Allow, Deny, Reject }

#[derive(Parser)]
#[command(name = "tero")]
struct Cli {
    #[command(subcommand)]
    command: CliCommands,
}

#[derive(Subcommand)]
enum CliCommands {
    Enable,
    Disable,
    Reload,
    Reset,

    Status {
        #[arg(long)]
        numbered: bool,
    },

    Allow {
        port: u16,
        #[arg(short, long, default_value = "tcp")] proto: String,
        #[arg(short = 'i', long)] interface: Option<String>,
        #[arg(short = 's', long)] source: Option<String>,
        #[arg(long, value_enum, default_value_t = CliDirection::In)] direction: CliDirection,
    },

    Deny {
        port: u16,
        #[arg(short, long, default_value = "tcp")] proto: String,
        #[arg(short = 'i', long)] interface: Option<String>,
        #[arg(short = 's', long)] source: Option<String>,
        #[arg(long, value_enum, default_value_t = CliDirection::In)] direction: CliDirection,
    },

    Reject {
        port: u16,
        #[arg(short, long, default_value = "tcp")] proto: String,
        #[arg(short = 'i', long)] interface: Option<String>,
        #[arg(short = 's', long)] source: Option<String>,
        #[arg(long, value_enum, default_value_t = CliDirection::In)] direction: CliDirection,
    },

    Limit {
        port: u16,
        #[arg(short, long, default_value = "tcp")] proto: String,
        #[arg(short = 'i', long)] interface: Option<String>,
        #[arg(short = 's', long)] source: Option<String>,
        #[arg(long, value_enum, default_value_t = CliDirection::In)] direction: CliDirection,
    },

    Delete {
        id: i32
    },

    Default {
        #[arg(value_enum)]
        policy: Policy,
        #[arg(value_enum, default_value_t = CliDirection::In)]
        direction: CliDirection,
    },

    Help
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let cli: Cli = Cli::parse();

    let cmd = match cli.command {
        CliCommands::Enable => Command::Enable,
        CliCommands::Disable => Command::Disable,
        CliCommands::Reset => Command::Reset,
        CliCommands::Reload => Command::Reload,
        CliCommands::Status { numbered } => Command::Status { numbered },

        CliCommands::Allow { port, proto, interface, source, direction } => Command::AddRule {
            port, protocol: proto, action: Action::Allow, interface, src_ip: source,
            direction: if let CliDirection::In = direction { Direction::In } else { Direction::Out }
        },
        CliCommands::Deny { port, proto, interface, source, direction } => Command::AddRule {
            port, protocol: proto, action: Action::Deny, interface, src_ip: source,
            direction: if let CliDirection::In = direction { Direction::In } else { Direction::Out }
        },
        CliCommands::Reject { port, proto, interface, source, direction } => Command::AddRule {
            port, protocol: proto, action: Action::Reject, interface, src_ip: source,
            direction: if let CliDirection::In = direction { Direction::In } else { Direction::Out }
        },
        CliCommands::Limit { port, proto, interface, source, direction } => Command::AddRule {
            port, protocol: proto, action: Action::Limit, interface, src_ip: source,
            direction: if let CliDirection::In = direction { Direction::In } else { Direction::Out }
        },
        CliCommands::Delete { id } => Command::DeleteRule { id },

        CliCommands::Default { policy, direction } => Command::SetPolicy {
            direction: if let CliDirection::In = direction { Direction::In } else { Direction::Out },
            action: match policy { Policy::Allow => Action::Allow, Policy::Deny => Action::Deny, Policy::Reject => Action::Reject }
        },

        CliCommands::Help => { Cli::command().print_help()?; return Ok(()); }
    };

    let mut stream = UnixStream::connect(SOCKET_PATH).await
        .map_err(|_| "Error: Cannot connect to terod.")?;

    let req = serde_json::to_vec(&cmd)?;
    stream.write_all(&req).await?;

    let mut buf = [0; 4096];
    let n = stream.read(&mut buf).await?;
    let response: Response = serde_json::from_slice(&buf[0..n])?;

    match response {
        Response::Success(msg) => println!("{}", msg),
        Response::StatusList(msg) => print!("{}", msg),
        Response::Error(err) => println!("ERROR: {}", err),
    }

    Ok(())
}