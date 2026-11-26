//! `warden agent pending|approve|reject`: the operator's answer to the
//! plans agents submit for approval.
//!
//! An approval needs a person at a terminal: the plan is shown, the
//! operator types `yes`, and the hash of the plan shown goes with the
//! approval, so the daemon applies that plan or nothing. There is no
//! `--yes`, by design.

use std::future::Future;
use std::io::IsTerminal;
use std::path::Path;

use anyhow::Context;
use time::OffsetDateTime;

use crate::cli::exit_codes::{CONFIG, FAILURE, SUCCESS};
use crate::config::loader;
use crate::ipc::protocol::{IpcCommand, IpcResponse};
use crate::ipc::socket_client::{reply_lost, send_command};
use crate::mcp::approval_wire::{AgentReply, PendingPlan, Via};
use crate::operator_rules::PersistenceState;
use crate::tui::text::terminal_safe;

/// The change may or may not have applied.
const OUTCOME_UNKNOWN: i32 = 6;

/// `warden agent pending`.
pub async fn pending(config_path: &Path) -> anyhow::Result<i32> {
    let Some(socket) = socket(config_path) else {
        return Ok(CONFIG);
    };
    let send = |command: IpcCommand| {
        let socket = socket.clone();
        async move { send_command(&socket, &command).await }
    };
    Ok(list(send).await)
}

/// `warden agent approve ID`.
pub async fn approve(config_path: &Path, id: &str) -> anyhow::Result<i32> {
    let terminal = std::io::stdin().is_terminal();
    let Some(socket) = socket(config_path) else {
        return Ok(CONFIG);
    };
    let send = |command: IpcCommand| {
        let socket = socket.clone();
        async move { send_command(&socket, &command).await }
    };
    Ok(approve_with(id, terminal, read_answer, send).await)
}

/// `warden agent reject ID`.
pub async fn reject(config_path: &Path, id: &str) -> anyhow::Result<i32> {
    let Some(socket) = socket(config_path) else {
        return Ok(CONFIG);
    };
    let command = IpcCommand::AgentReject {
        id: id.to_owned(),
        via: Via::Cli,
    };
    match send_command(&socket, &command).await {
        Ok(IpcResponse::Agent {
            reply: AgentReply::Rejected { id },
        }) => {
            println!("Rejected plan {id}. Nothing changed; the agent sees it as rejected.");
            Ok(SUCCESS)
        }
        other => Ok(failed(other)),
    }
}

/// The daemon socket of the config at `config_path`; `None` after saying
/// why the config did not load.
fn socket(config_path: &Path) -> Option<std::path::PathBuf> {
    match loader::load_current_config(config_path, OffsetDateTime::now_utc()) {
        Ok(loaded) => Some(loaded.config.socket.path),
        Err(errs) => {
            eprintln!(
                "{}",
                super::super::credential::cannot_load(config_path, errs)
            );
            None
        }
    }
}

fn read_answer() -> anyhow::Result<String> {
    use std::io::{BufRead, Write};
    eprint!("Type yes to apply this plan: ");
    let _ = std::io::stderr().flush();
    let mut line = String::new();
    std::io::stdin()
        .lock()
        .read_line(&mut line)
        .context("reading the answer from stdin")?;
    Ok(line)
}

async fn list<S, F>(mut send: S) -> i32
where
    S: FnMut(IpcCommand) -> F,
    F: Future<Output = anyhow::Result<IpcResponse>>,
{
    let (plans, notices) = match send(IpcCommand::AgentPending).await {
        Ok(IpcResponse::Agent {
            reply: AgentReply::Pending { plans, notices },
        }) => (plans, notices),
        other => return failed(other),
    };
    if plans.is_empty() {
        println!("No agent plan waits for your approval.");
    }
    for plan in &plans {
        print_plan(plan);
        println!("Approve with: warden agent approve {}", safe(&plan.id));
        println!("Reject with:  warden agent reject {}", safe(&plan.id));
        println!();
    }
    if !notices.is_empty() {
        println!("Recent agent events, newest first:");
        for notice in &notices {
            let line = format!("{} {}: {}", notice.at, notice.credential_name, notice.text);
            println!("  {}", safe(&line));
        }
    }
    SUCCESS
}

/// Show plan `id`, ask for `yes`, and approve it. `terminal` is checked
/// before anything is sent.
async fn approve_with<S, F>(
    id: &str,
    terminal: bool,
    ask: impl FnOnce() -> anyhow::Result<String>,
    mut send: S,
) -> i32
where
    S: FnMut(IpcCommand) -> F,
    F: Future<Output = anyhow::Result<IpcResponse>>,
{
    if !terminal {
        eprintln!(
            "warden agent approve needs a terminal: it shows the plan and asks you to type yes. \
             Nothing was sent."
        );
        return FAILURE;
    }
    let plans = match send(IpcCommand::AgentPending).await {
        Ok(IpcResponse::Agent {
            reply: AgentReply::Pending { plans, .. },
        }) => plans,
        other => return failed(other),
    };
    let Some(plan) = plans.into_iter().find(|plan| plan.id == id) else {
        eprintln!(
            "No pending plan has the id {}. It may have expired, or been approved or rejected: \
             run warden agent pending.",
            safe(id)
        );
        return FAILURE;
    };
    print_plan(&plan);
    match ask() {
        Ok(answer) if answer.trim() == "yes" => {}
        Ok(_) => {
            eprintln!("Not approved. Nothing changed.");
            return FAILURE;
        }
        Err(error) => {
            eprintln!("error: {error:#}. Nothing changed.");
            return FAILURE;
        }
    }
    let command = IpcCommand::AgentApprove {
        id: plan.id,
        plan_hash: plan.plan_hash,
        via: Via::Cli,
    };
    match send(command).await {
        Ok(IpcResponse::Agent {
            reply: AgentReply::Approved { receipt },
        }) => match receipt.persistence {
            PersistenceState::Committed => {
                println!(
                    "Applied as operation {}; config revision {}, activation {}.",
                    safe(&receipt.operation_id),
                    safe(&receipt.config_revision),
                    safe(&receipt.activation.state)
                );
                SUCCESS
            }
            PersistenceState::Aborted => {
                eprintln!(
                    "The change of operation {} was aborted. Nothing changed.",
                    safe(&receipt.operation_id)
                );
                FAILURE
            }
            PersistenceState::Prepared | PersistenceState::DurabilityUncertain => {
                eprintln!(
                    "The outcome of operation {} is unknown: check the policy journal before \
                     you plan this change again.",
                    safe(&receipt.operation_id)
                );
                OUTCOME_UNKNOWN
            }
        },
        Ok(IpcResponse::Agent {
            reply:
                AgentReply::Unknown {
                    operation_id,
                    message,
                },
        }) => {
            eprintln!(
                "The outcome of operation {} is unknown ({}): check the policy journal before \
                 you plan this change again.",
                safe(&operation_id),
                safe(&message)
            );
            OUTCOME_UNKNOWN
        }
        other => failed(other),
    }
}

/// The exit code of a reply that is not the answer asked for.
fn failed(reply: anyhow::Result<IpcResponse>) -> i32 {
    match reply {
        Ok(IpcResponse::Error { message }) => {
            eprintln!("error: {}", safe(&message));
            FAILURE
        }
        Ok(_) => {
            eprintln!("error: the daemon sent a reply of another kind");
            FAILURE
        }
        Err(error) if reply_lost(&error) => {
            eprintln!("error: {}", safe(&format!("{error:#}")));
            OUTCOME_UNKNOWN
        }
        Err(error) => {
            eprintln!("error: {}", safe(&format!("{error:#}")));
            FAILURE
        }
    }
}

fn print_plan(plan: &PendingPlan) {
    let now = time::OffsetDateTime::now_utc();
    for line in crate::mcp::approval_view::timed(plan, now) {
        println!("{}", safe(&line));
    }
}

fn safe(text: &str) -> std::borrow::Cow<'_, str> {
    terminal_safe(text)
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::*;
    use crate::operator_rules::{Activation, Receipt};

    fn plan() -> PendingPlan {
        PendingPlan {
            id: "p1".into(),
            plan_hash: "hash1".into(),
            credential_name: "bot".into(),
            credential_id: "botbotbot001".into(),
            submitted: "2026-11-04T00:00:00Z".into(),
            expires: "2026-11-05T00:00:00Z".into(),
            lines: vec!["1 operation.".into()],
            summary: "custom list spare: mount on profile household".into(),
            more: 0,
        }
    }

    fn receipt(persistence: PersistenceState) -> Receipt {
        Receipt {
            contract_version: 1,
            operation_id: "op1".into(),
            request_id: "p1".into(),
            changed: true,
            persistence,
            config_revision: "r2".into(),
            operator_policy_hash: None,
            activation: Activation {
                state: "applied".into(),
                correlation_id: None,
                reload_outcome: None,
                active_config_revision: None,
                active_policy_hash: None,
                daemon_instance_id: None,
                superseded_by: None,
            },
            replication: "not_configured".into(),
            audit: "written".into(),
            diagnostics: Vec::new(),
        }
    }

    /// Runs `approve_with` against a daemon that answers the list with
    /// `plan()` and the approval with `approved`; returns the exit code and
    /// the commands sent.
    async fn run(
        terminal: bool,
        answer: &str,
        approved: anyhow::Result<IpcResponse>,
    ) -> (i32, Vec<IpcCommand>) {
        let sent = RefCell::new(Vec::new());
        let approved = RefCell::new(Some(approved));
        let send = |command: IpcCommand| {
            let reply = match &command {
                IpcCommand::AgentPending => Ok(IpcResponse::Agent {
                    reply: AgentReply::Pending {
                        plans: vec![plan()],
                        notices: Vec::new(),
                    },
                }),
                _ => approved.borrow_mut().take().unwrap(),
            };
            sent.borrow_mut().push(command);
            async move { reply }
        };
        let answer = answer.to_owned();
        let code = approve_with("p1", terminal, move || Ok(answer), send).await;
        (code, sent.into_inner())
    }

    #[tokio::test]
    async fn without_a_terminal_nothing_is_sent() {
        let committed = Ok(IpcResponse::Agent {
            reply: AgentReply::Approved {
                receipt: receipt(PersistenceState::Committed),
            },
        });
        let (code, sent) = run(false, "yes\n", committed).await;
        assert_eq!(code, FAILURE);
        assert!(sent.is_empty(), "{sent:?}");
    }

    #[tokio::test]
    async fn only_the_literal_yes_sends_the_hash_of_the_plan_shown() {
        let committed = || {
            Ok(IpcResponse::Agent {
                reply: AgentReply::Approved {
                    receipt: receipt(PersistenceState::Committed),
                },
            })
        };
        for answer in ["y\n", "YES\n", "\n", "yes please\n"] {
            let (code, sent) = run(true, answer, committed()).await;
            assert_eq!(code, FAILURE, "{answer:?}");
            assert_eq!(sent.len(), 1, "{answer:?}: {sent:?}");
        }
        let (code, sent) = run(true, "yes\n", committed()).await;
        assert_eq!(code, SUCCESS);
        assert!(
            matches!(
                sent.as_slice(),
                [IpcCommand::AgentPending, IpcCommand::AgentApprove { id, plan_hash, via: Via::Cli }]
                    if id == "p1" && plan_hash == "hash1"
            ),
            "{sent:?}"
        );
    }

    #[tokio::test]
    async fn a_refusal_exits_1_and_an_unknown_outcome_exits_6() {
        let refused = Ok(IpcResponse::Error {
            message: "stale".into(),
        });
        assert_eq!(run(true, "yes\n", refused).await.0, FAILURE);
        let aborted = Ok(IpcResponse::Agent {
            reply: AgentReply::Approved {
                receipt: receipt(PersistenceState::Aborted),
            },
        });
        assert_eq!(run(true, "yes\n", aborted).await.0, FAILURE);
        let uncertain = Ok(IpcResponse::Agent {
            reply: AgentReply::Approved {
                receipt: receipt(PersistenceState::DurabilityUncertain),
            },
        });
        assert_eq!(run(true, "yes\n", uncertain).await.0, OUTCOME_UNKNOWN);
        let unknown = Ok(IpcResponse::Agent {
            reply: AgentReply::Unknown {
                operation_id: "op1".into(),
                message: "timed out".into(),
            },
        });
        assert_eq!(run(true, "yes\n", unknown).await.0, OUTCOME_UNKNOWN);
        let lost = Err(crate::ipc::socket_client::ReplyLost {
            cause: "read timeout".into(),
        }
        .into());
        assert_eq!(run(true, "yes\n", lost).await.0, OUTCOME_UNKNOWN);
    }
}
