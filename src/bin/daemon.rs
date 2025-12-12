use tokio::net::{UnixListener, UnixStream};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use sea_orm::{Database, EntityTrait, ActiveValue, ActiveModelTrait, ColumnTrait, QueryFilter, DatabaseConnection, ConnectionTrait, ModelTrait};
use std::error::Error;
use std::fs;
use iptables::IPTables;
use tero_firewall::{Action, Command, Direction, Response, SOCKET_PATH};
use tero_firewall::models::{self, Rules, Settings, SettingsActiveModel};
use tero_firewall::models::rules::Model;

struct FirewallManager {
    ipt: IPTables,
    chain_in: String,
    chain_out: String,
}

impl FirewallManager {
    fn new() -> Self {
        Self {
            ipt: iptables::new(false).unwrap(),
            chain_in: "TERO-IN".to_string(),
            chain_out: "TERO-OUT".to_string(),
        }
    }

    fn apply_base_rules(&self) {
        if !self.ipt.exists("filter", &self.chain_in, "-i lo -j ACCEPT").unwrap_or(false) {
            let _ = self.ipt.append("filter", &self.chain_in, "-i lo -j ACCEPT");
        }

        if !self.ipt.exists("filter", &self.chain_out, "-o lo -j ACCEPT").unwrap_or(false) {
            let _ = self.ipt.append("filter", &self.chain_out, "-o lo -j ACCEPT");
        }

        let established: &str = "-m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT";
        if !self.ipt.exists("filter", &self.chain_in, established).unwrap_or(false) {
            let _ = self.ipt.append("filter", &self.chain_in, established);
        }
    }

    fn init_chains(&self) {
        let _ = self.ipt.new_chain("filter", &self.chain_in);
        let _ = self.ipt.new_chain("filter", &self.chain_out);

        self.apply_base_rules();
    }

    fn set_default_policy(&self, dir: &Direction, action: &Action) {
        let chain = match dir { Direction::In => "INPUT", Direction::Out => "OUTPUT" };
        let policy = action.to_string();
        let _ = self.ipt.set_policy("filter", chain, &policy);
    }

    fn enable_hooks(&self) {
        if !self.ipt.exists("filter", "INPUT", "-j TERO-IN").unwrap_or(false) {
            let _ = self.ipt.insert("filter", "INPUT", "-j TERO-IN", 1);
        }
        if !self.ipt.exists("filter", "OUTPUT", "-j TERO-OUT").unwrap_or(false) {
            let _ = self.ipt.insert("filter", "OUTPUT", "-j TERO-OUT", 1);
        }

        // For Docker
        if self.ipt.chain_exists("filter", "DOCKER-USER").unwrap_or(false) {
            if !self.ipt.exists("filter", "DOCKER-USER", "-j TERO-IN").unwrap_or(false) {
                let _ = self.ipt.insert("filter", "DOCKER-USER", "-j TERO-IN", 1);
            }
        }
    }

    fn disable_hooks(&self) {
        let _ = self.ipt.delete("filter", "INPUT", "-j TERO-IN");
        let _ = self.ipt.delete("filter", "OUTPUT", "-j TERO-OUT");
        if self.ipt.chain_exists("filter", "DOCKER-USER").unwrap_or(false) {
            let _ = self.ipt.delete("filter", "DOCKER-USER", "-j TERO-IN");
        }

        let _ = self.ipt.set_policy("filter", "INPUT", "ACCEPT");
        let _ = self.ipt.set_policy("filter", "OUTPUT", "ACCEPT");

        let _ = self.ipt.flush_chain("filter", &self.chain_in);
        let _ = self.ipt.flush_chain("filter", &self.chain_out);
    }

    fn apply_rule(&self, port: u16, proto: &str, action: &Action, interface: Option<&String>, src_ip: Option<&String>, direction: &Direction) {
        let chain: &String = match direction { Direction::In => &self.chain_in, Direction::Out => &self.chain_out };
        let mut parts: Vec<String> = Vec::new();

        if let Some(iface) = interface {
            match direction {
                Direction::In => parts.push(format!("-i {}", iface)),
                Direction::Out => parts.push(format!("-o {}", iface)),
            }
        }
        if let Some(ip) = src_ip {
            parts.push(format!("-s {}", ip));
        }

        parts.push(format!("-p {} --dport {}", proto, port));

        // Logic for 'limit'
        if let Action::Limit = action {
            parts.push("-m limit --limit 6/min --limit-burst 2".to_string());
            parts.push("-j ACCEPT".to_string());
        } else {
            parts.push(format!("-j {}", action.to_string()));
        }

        let rule = parts.join(" ");
        if !self.ipt.exists("filter", chain, &rule).unwrap_or(false) {
            let _ = self.ipt.append("filter", chain, &rule);
        }
    }

    fn flush(&self) {
        let _ = self.ipt.flush_chain("filter", &self.chain_in);
        let _ = self.ipt.flush_chain("filter", &self.chain_out);

        self.apply_base_rules();
    }
}

// Helper
async fn get_setting(db: &DatabaseConnection, key: &str) -> Option<String> {
    Settings::find_by_id(key.to_string()).one(db).await.ok().flatten().map(|m| m.value)
}

async fn set_setting(db: &DatabaseConnection, key: &str, value: &str) {
    let setting = SettingsActiveModel {
        key: ActiveValue::Set(key.to_string()),
        value: ActiveValue::Set(value.to_string()),
    };

    if Settings::find_by_id(key.to_string()).one(db).await.unwrap_or(None).is_some() {
        let mut existing: SettingsActiveModel = Settings::find_by_id(key.to_string()).one(db).await.unwrap().unwrap().into();
        existing.value = ActiveValue::Set(value.to_string());
        let _ = existing.update(db).await;
    } else {
        let _ = setting.insert(db).await;
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let db: DatabaseConnection = Database::connect("sqlite://tero.db?mode=rwc").await?;

    use sea_orm::{Schema, DbBackend};

    let schema: Schema = Schema::new(DbBackend::Sqlite);
    let _ = db.execute(db.get_database_backend().build(&schema.create_table_from_entity(Rules).if_not_exists().to_owned())).await;
    let _ = db.execute(db.get_database_backend().build(&schema.create_table_from_entity(models::Settings).if_not_exists().to_owned())).await;

    let fw: FirewallManager = FirewallManager::new();
    fw.init_chains();

    // Restore to prev state
    if let Some(status) = get_setting(&db, "status").await {
        if status == "active" {
            fw.enable_hooks();
        }
    }

    println!("Daemon: Tero Firewall iniciado. Escuchando en {}", SOCKET_PATH);
    if fs::metadata(SOCKET_PATH).is_ok() { fs::remove_file(SOCKET_PATH)?; }
    let listener: UnixListener = UnixListener::bind(SOCKET_PATH)?;

    loop {
        let (stream, _) = listener.accept().await?;
        let db: DatabaseConnection = db.clone();
        let fw_ref: FirewallManager = FirewallManager::new();
        tokio::spawn(async move { handle_client(stream, db, fw_ref).await; });
    }
}

async fn handle_client(mut stream: UnixStream, db: DatabaseConnection, fw: FirewallManager) {
    let mut buf: [u8; 4096] = [0; 4096];
    let n: usize = match stream.read(&mut buf).await { Ok(n) if n > 0 => n, _ => return };
    let command: Command = match serde_json::from_slice(&buf[0..n]) { Ok(c) => c, _ => return };

    let response = match command {
        Command::Enable => {
            fw.enable_hooks();
            set_setting(&db, "status", "active").await;
            let rules: Vec<Model> = Rules::find().all(&db).await.unwrap_or_default();
            for r in rules {
                let act: Action = match r.action.as_str() { "DROP" => Action::Deny, "REJECT" => Action::Reject, _ => Action::Allow }; // Simplificado
                let dir: Direction = if r.direction == "OUT" { Direction::Out } else { Direction::In };
                fw.apply_rule(r.port, &r.protocol, &act, r.interface.as_ref(), r.src_ip.as_ref(), &dir);
            }
            Response::Success("Firewall is active and enabled on system startup".to_string())
        },
        Command::Disable => {
            fw.disable_hooks();
            set_setting(&db, "status", "inactive").await;
            Response::Success("Firewall stopped and disabled on system startup".to_string())
        },
        Command::Reset => {
            fw.disable_hooks();
            let _ = Rules::delete_many().exec(&db).await;
            set_setting(&db, "status", "inactive").await;
            // Reset defaults
            fw.set_default_policy(&Direction::In, &Action::Allow); // Reset seguro
            fw.set_default_policy(&Direction::Out, &Action::Allow);
            Response::Success("Resetting all rules to default... done".to_string())
        },
        Command::Status { numbered } => {
            let status = get_setting(&db, "status").await.unwrap_or("inactive".to_string());
            let mut out = format!("Status: {}\n", status);
            if status == "active" {
                let rules = Rules::find().all(&db).await.unwrap_or_default();
                out.push_str(&format!("{:<5} {:<25} {:<10} {}\n",
                                      if numbered { "ID" } else { "" }, "To", "Action", "From"));
                out.push_str("------------------------------------------------------\n");
                for r in rules {
                    let to = format!("{}/{}", r.port, r.protocol);
                    let id_str = if numbered { format!("[{}]", r.id) } else { "".to_string() };
                    out.push_str(&format!("{:<5} {:<25} {:<10} {}\n",
                                          id_str, to, r.action, r.src_ip.unwrap_or("Anywhere".to_string())));
                }
            }
            Response::StatusList(out)
        },
        Command::AddRule { port, protocol, action, interface, src_ip, direction } => {
            // Check if active
            if get_setting(&db, "status").await.unwrap_or("inactive".to_string()) == "active" {
                fw.apply_rule(port, &protocol, &action, interface.as_ref(), src_ip.as_ref(), &direction);
            }

            let act_str = action.to_string();
            let dir_str = match direction { Direction::In => "IN", Direction::Out => "OUT" };

            let new_rule = models::RuleActiveModel {
                port: ActiveValue::Set(port),
                protocol: ActiveValue::Set(protocol),
                action: ActiveValue::Set(act_str),
                interface: interface.map_or(ActiveValue::NotSet, |v| ActiveValue::Set(Some(v))),
                src_ip: src_ip.map_or(ActiveValue::NotSet, |v| ActiveValue::Set(Some(v))),
                direction: ActiveValue::Set(dir_str.to_string()),
                ..Default::default()
            };
            let _ = new_rule.insert(&db).await;
            Response::Success("Rule added".to_string())
        },
        Command::DeleteRule { id } => {
            match Rules::delete_by_id(id).exec(&db).await {
                Ok(res) if res.rows_affected > 0 => {
                    if get_setting(&db, "status").await.unwrap_or("inactive".to_string()) == "active" {
                        fw.flush();
                        let rules = Rules::find().all(&db).await.unwrap_or_default();
                        for r in rules {
                            let act = match r.action.as_str() { "DROP" => Action::Deny, "REJECT" => Action::Reject, _ => Action::Allow };
                            let dir = if r.direction == "OUT" { Direction::Out } else { Direction::In };
                            fw.apply_rule(r.port, &r.protocol, &act, r.interface.as_ref(), r.src_ip.as_ref(), &dir);
                        }
                    }
                    Response::Success("Rule deleted".to_string())
                },
                _ => Response::Error("Rule not found".to_string())
            }
        },
        Command::SetPolicy { direction, action } => {
            fw.set_default_policy(&direction, &action);
            Response::Success(format!("Default policy changed to {}", action.to_string()))
        },
        _ => Response::Success("Pong".to_string())
    };

    let resp_bytes = serde_json::to_vec(&response).unwrap();
    let _ = stream.write_all(&resp_bytes).await;
}