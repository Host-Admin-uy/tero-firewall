pub mod models;
use serde::{Serialize, Deserialize};

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub enum Direction {
    In,  // Incoming
    Out, // Outgoing
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub enum Action {
    Allow,
    Deny,
    Reject,
    Limit,
}

impl ToString for Action {
    fn to_string(&self) -> String {
        match self {
            Action::Allow => "ACCEPT".to_string(),
            Action::Deny => "DROP".to_string(),
            Action::Reject => "REJECT".to_string(),
            Action::Limit => "ACCEPT".to_string(),
        }
    }
}

#[derive(Serialize, Deserialize, Debug)]
pub enum Command {
    Enable,
    Disable,
    Reset,
    Status { numbered: bool },

    AddRule {
        port: u16,
        protocol: String,
        action: Action,
        interface: Option<String>,
        src_ip: Option<String>,
        direction: Direction,
    },
    DeleteRule { id: u32 },

    SetPolicy { direction: Direction, action: Action },

    Reload,
    Ping
}

#[derive(Serialize, Deserialize, Debug)]
pub enum Response {
    Success(String),
    StatusList(String),
    Error(String),
}

pub const SOCKET_PATH: &str = "/tmp/tero.socket";
