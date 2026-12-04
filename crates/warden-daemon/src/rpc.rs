use super::{State, engine::Action};
use serde_json::{Value, json};
use std::{fs, io};
use warden_core::{Request, error};

struct Failure(i32, String);
impl Failure {
    fn params(msg: &str) -> Self {
        Self(-32602, msg.into())
    }
}
impl From<anyhow::Error> for Failure {
    fn from(e: anyhow::Error) -> Self {
        let msg = format!("{e:#}");
        let code = if msg.contains("LeaseConflict:") {
            -32010
        } else if msg.contains("ScopeViolation:") {
            -32011
        } else if msg.contains("suspended_spin_loop") {
            -32012
        } else {
            -32603
        };
        Self(code, msg)
    }
}
type Reply = Result<Value, Failure>;

pub(super) async fn handle(state: &State, frame: &[u8]) -> Option<Value> {
    let Ok(value) = serde_json::from_slice(frame) else {
        return Some(error(&Value::Null, -32700, "Parse error"));
    };
    let Some(req) = Request::parse(&value) else {
        return Some(error(&Value::Null, -32600, "Invalid Request"));
    };
    let result = if value
        .get("params")
        .is_some_and(|p| !p.is_array() && !p.is_object())
    {
        Err(Failure::params("params must be an array or object"))
    } else {
        dispatch(state, req.method, req.params).await
    };
    req.id.map(|id| match result {
        Ok(result) => json!({"jsonrpc":"2.0","id":id,"result":result}),
        Err(Failure(code, msg)) => error(id, code, &msg),
    })
}

async fn dispatch(state: &State, method: &str, p: &Value) -> Reply {
    match method {
        "warden.init" | "warden.status" => Ok(state.status().await?),
        "warden.proposal.list" => Ok(json!(state.db.query(|s| s.proposals()).await?)),
        "warden.manage" => {
            let managed = state
                .db
                .query(|store| {
                    Ok(store
                        .connection()
                        .prepare("SELECT 1 FROM plan_authority")?
                        .exists([])?)
                })
                .await?;
            if managed {
                Ok(json!({"managed":true}))
            } else {
                Ok(state.action(Action::Manage).await?)
            }
        }
        "warden.hook" => {
            if !p["event"].is_object() {
                return Err(Failure::params("event must be a JSON object"));
            }
            let id = state.db.append("hook", "hook", p["event"].clone()).await?;
            Ok(json!({"event_id":id}))
        }
        "warden.web" => {
            let port = p["port"]
                .as_u64()
                .and_then(|n| u16::try_from(n).ok())
                .ok_or_else(|| Failure::params("port must be in 0..65535"))?;
            Ok(super::web::listen(state, port).await?)
        }
        "warden.lease" => Ok(state
            .action(Action::Lease(string(p, "target_id")?.into()))
            .await?),
        "warden.verify" => Ok(state
            .action(Action::Verify(string(p, "lease_id")?.into()))
            .await?),
        "warden.rollback" => Ok(state
            .action(Action::Rollback(string(p, "target_id")?.into()))
            .await?),
        "warden.proposal.approve" | "warden.proposal.reject" => {
            let proposal = string(p, "proposal_id")?.into();
            let signature = string(p, "signature")?.into();
            let decision = if method.ends_with("approve") {
                "approve"
            } else {
                "reject"
            };
            let action = Action::Decide(
                proposal,
                decision.into(),
                super::engine::Proof::Ssh(signature),
            );
            Ok(state.action(action).await?)
        }
        "warden.tag" => Ok(state.action(Action::Tag(string(p, "name")?.into())).await?),
        "initialize" => initialize(p),
        "ping" | "notifications/initialized" => Ok(json!({})),
        "tools/list" => Ok(
            json!({"tools":TOOLS.iter().filter(|t|t.name!="warden_propose_plan" || state.root.join(".git").exists()).map(Tool::schema).collect::<Vec<_>>()}),
        ),
        "tools/call" => tool_call(state, p).await,
        _ => Err(Failure(-32601, format!("Unknown method: {method}"))),
    }
}

struct Tool {
    name: &'static str,
    description: &'static str,
    required: &'static [&'static str],
    optional: &'static [&'static str],
}
const TOOLS: &[Tool] = &[
    Tool {
        name: "warden_propose_plan",
        description: "Submit a blueprint for signed human review.",
        required: &["yaml", "rationale"],
        optional: &[],
    },
    Tool {
        name: "warden_plan_overview",
        description: "Read this workspace's plan blueprint.",
        required: &[],
        optional: &[],
    },
    Tool {
        name: "warden_acquire_lease",
        description: "Acquire an isolated target lease.",
        required: &["target_id"],
        optional: &[],
    },
    Tool {
        name: "warden_submit_verify",
        description: "Submit a lease for verification.",
        required: &["lease_id"],
        optional: &[],
    },
    Tool {
        name: "warden_report_conflict",
        description: "Append a conflict report to the audit log.",
        required: &["message"],
        optional: &["target_id", "lease_id"],
    },
    Tool {
        name: "warden_check_status",
        description: "Read the daemon's current durable state.",
        required: &[],
        optional: &[],
    },
];

fn string<'a>(v: &'a Value, key: &str) -> Result<&'a str, Failure> {
    v[key]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| Failure::params(&format!("{key} must be a nonempty string")))
}

impl Tool {
    fn schema(&self) -> Value {
        let properties: serde_json::Map<_, _> = self
            .required
            .iter()
            .chain(self.optional)
            .map(|&k| (k.to_owned(), json!({"type":"string","minLength":1})))
            .collect();
        json!({"name":self.name,"description":self.description,"inputSchema":{"type":"object",
            "properties":properties,"required":self.required,"additionalProperties":false}})
    }
    fn validate(&self, args: &Value) -> Result<(), Failure> {
        let obj = args
            .as_object()
            .ok_or_else(|| Failure::params("arguments must be an object"))?;
        for key in self.required {
            string(args, key)?;
        }
        for key in obj.keys() {
            if !self.required.contains(&key.as_str()) && !self.optional.contains(&key.as_str()) {
                return Err(Failure::params(&format!("unexpected argument {key}")));
            }
            string(args, key)?;
        }
        Ok(())
    }
}

async fn tool_call(state: &State, params: &Value) -> Reply {
    let name = string(params, "name")?;
    let tool = TOOLS
        .iter()
        .find(|t| t.name == name)
        .ok_or_else(|| Failure::params("unknown tool"))?;
    let empty = json!({});
    let args = params.get("arguments").unwrap_or(&empty);
    if name == "warden_submit_verify" {
        // An update declaration has no authority. Resolve the lease and enforce all contracts.
        string(args, "lease_id")?;
    } else {
        tool.validate(args)?;
    }
    let outcome = match name {
        "warden_plan_overview" => {
            let path = state.root.join(".warden/plan.yaml");
            let plan = tokio::task::spawn_blocking(move || -> anyhow::Result<Value> {
                match fs::read(path) {
                    Ok(bytes) => Ok(serde_yaml_ng::from_slice(&bytes)?),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Value::Null),
                    Err(e) => Err(e.into()),
                }
            })
            .await
            .map_err(anyhow::Error::from)?;
            plan.map(|plan| json!({"plan":plan}))
        }
        "warden_propose_plan" => {
            state
                .action(Action::Propose(
                    string(args, "yaml")?.into(),
                    string(args, "rationale")?.into(),
                ))
                .await
        }
        "warden_check_status" => state.status().await,
        "warden_report_conflict" => state
            .db
            .append("conflict.reported", "mcp", args.clone())
            .await
            .map(|id| json!({"event_id":id})),
        "warden_acquire_lease" => {
            state
                .action(Action::Lease(string(args, "target_id")?.into()))
                .await
        }
        "warden_submit_verify" => {
            state
                .action(Action::Verify(string(args, "lease_id")?.into()))
                .await
        }
        _ => return Err(Failure::params("tool has no registered handler")),
    };
    let (failed, text) = match outcome {
        Ok(value) => (
            name != "warden_propose_plan" && value["status"] == "pending_human",
            value.to_string(),
        ),
        Err(e) => (true, e.to_string()),
    };
    Ok(json!({"isError":failed,"content":[{"type":"text","text":text}]}))
}

fn initialize(p: &Value) -> Reply {
    let requested = string(p, "protocolVersion")?;
    let version = match requested {
        "2024-11-05" | "2025-03-26" | "2025-06-18" | "2025-11-25" => requested,
        _ => "2025-11-25",
    };
    Ok(
        json!({"protocolVersion":version,"capabilities":{"tools":{}},
                "serverInfo":{"name":"warden","version":env!("CARGO_PKG_VERSION")}}),
    )
}
pub fn unmanaged(root: &std::path::Path, frame: &[u8]) -> Option<Value> {
    let Ok(v) = serde_json::from_slice(frame) else {
        return Some(error(&Value::Null, -32700, "Parse error"));
    };
    let Some(req) = Request::parse(&v) else {
        return Some(error(&Value::Null, -32600, "Invalid Request"));
    };
    let id = req.id?;
    // An explicitly initialized pre-Hub workspace retains its old discovery
    // schema and readable blueprint. No local daemon is started for non-Git MCP.
    let legacy = root.join(".warden/warden.db").is_file();
    let visible = |tool: &&Tool| {
        tool.name == "warden_plan_overview" || (legacy && tool.name != "warden_propose_plan")
    };
    let result = match req.method {
        "initialize" => initialize(req.params),
        "ping" => Ok(json!({})),
        "tools/list" => {
            Ok(json!({"tools":TOOLS.iter().filter(visible).map(Tool::schema).collect::<Vec<_>>()}))
        }
        "tools/call" => (|| {
            let name = string(req.params, "name")?;
            let t = TOOLS
                .iter()
                .filter(visible)
                .find(|t| t.name == name)
                .ok_or_else(|| Failure::params("unknown tool in unmanaged_non_git"))?;
            t.validate(req.params.get("arguments").unwrap_or(&json!({})))?;
            let mut value = json!({"status":"unmanaged_non_git","plan":null});
            if legacy
                && name == "warden_plan_overview"
                && let Ok(bytes) = fs::read(root.join(".warden/plan.yaml"))
            {
                value["plan"] = serde_yaml_ng::from_slice(&bytes).map_err(anyhow::Error::from)?;
            }
            let denied = !matches!(name, "warden_plan_overview" | "warden_check_status");
            Ok(json!({"isError":denied,"content":[{"type":"text","text":value.to_string()}]}))
        })(),
        _ => Err(Failure(
            -32601,
            "unmanaged_non_git: open a Git repository".into(),
        )),
    };
    Some(match result {
        Ok(v) => json!({"jsonrpc":"2.0","id":id,"result":v}),
        Err(Failure(code, msg)) => error(id, code, &msg),
    })
}
