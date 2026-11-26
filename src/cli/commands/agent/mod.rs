//! `warden agent`: agent access on this host.

pub mod approval;
pub mod cert;
pub mod firewall;
pub(crate) mod setup;

use std::io::IsTerminal;
use std::path::Path;

use time::OffsetDateTime;

use crate::cli::commands::credential::{
    ask_logs, check_new, code, exit_for, parse_expires, parse_level, reload, report, warn_automatic,
};
use crate::cli::exit_codes::SUCCESS;
use crate::cli::AgentAction;
use crate::mcp::credential::{utc_date, Level};

/// What stays in force until the reload of `enable` succeeds.
pub(crate) const ENABLE_UNTIL: &str = "agent access stays as it was until a reload succeeds";
/// What stays in force until the reload of `disable` succeeds.
pub(crate) const DISABLE_UNTIL: &str = "agents keep access until a reload succeeds";
/// What `disable` says after it wrote.
pub(crate) const DISABLED: &str =
    "Agent access is off; the credentials and the certificate are kept.";
/// What `disable` says when agent access was off already.
pub(crate) const ALREADY_OFF: &str = "Agent access is already off; nothing written.";

fn print_lines(lines: &[String]) {
    for line in lines {
        println!("{line}");
    }
}

/// Run one `warden agent` verb and return its exit code.
pub async fn run(config_path: &Path, pid_file: &Path, action: AgentAction) -> anyhow::Result<i32> {
    match action {
        AgentAction::Cert { action } => cert::run(config_path, pid_file, action).await,
        AgentAction::Pending => approval::pending(config_path).await,
        AgentAction::Approve { id } => approval::approve(config_path, &id).await,
        AgentAction::Reject { id } => approval::reject(config_path, &id).await,
        AgentAction::Enable {
            listen,
            san,
            allow_from,
            loopback,
            name,
            level,
            logs,
            expires,
            env_file,
        } => {
            let now = OffsetDateTime::now_utc();
            let level = level.as_deref().map(parse_level).transpose()?;
            let expires = expires
                .map(|value| parse_expires(&value, utc_date(now)))
                .transpose()?;
            let allow_from = allow_from
                .as_deref()
                .map(setup::split_allow_from)
                .transpose()?;
            // The name is checked before `--logs` is asked, and only a run
            // that issues a credential asks.
            check_new(&name, level.unwrap_or(Level::ReadOnly), now)?;
            let logs = match logs {
                None if std::io::stdin().is_terminal()
                    && !setup::has_credential(config_path, &name, now) =>
                {
                    Some(ask_logs()?)
                }
                logs => logs,
            };
            let request = setup::EnableRequest {
                listen,
                sans: san,
                allow_from,
                loopback,
                name,
                level,
                logs,
                expires,
                env_file,
                pid_file: pid_file.to_path_buf(),
            };
            let enabled = match setup::enable(config_path, &request, now) {
                Ok(enabled) => enabled,
                Err(error) => {
                    if let Some(uncertain) = error.downcast_ref::<setup::UncertainCommit>() {
                        eprintln!("warning: {}", uncertain.warning);
                    }
                    return exit_for(error);
                }
            };
            print!("{}", setup::render(&enabled));
            if let Some(level) = enabled.new_level() {
                warn_automatic(level);
            }
            for warning in &enabled.warnings {
                eprintln!("warning: {warning}");
            }
            if !enabled.changed {
                return Ok(SUCCESS);
            }
            let applied = reload(config_path, pid_file, now).await;
            let unserved = setup::unserved_warning(&enabled, &applied);
            let reloaded = report(applied, ENABLE_UNTIL);
            if let Some(warning) = unserved {
                eprintln!("warning: {warning}");
            }
            Ok(code(reloaded))
        }
        AgentAction::Disable => {
            let now = OffsetDateTime::now_utc();
            match setup::disable(config_path, now) {
                Ok(false) => {
                    println!("{ALREADY_OFF}");
                    print_lines(&setup::firewall_close(config_path, now, false));
                    Ok(SUCCESS)
                }
                Ok(true) => {
                    println!("{DISABLED}");
                    let reloaded = report(reload(config_path, pid_file, now).await, DISABLE_UNTIL);
                    // Last, so the operator closes the port once the reload is done.
                    print_lines(&setup::firewall_close(config_path, now, true));
                    Ok(code(reloaded))
                }
                Err(error) => exit_for(error),
            }
        }
    }
}
