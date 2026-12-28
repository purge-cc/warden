//! `warden cluster …`: the command line of the Nodes lifecycle.
//!
//! `status`, previews and applies go to the running daemon. Without one, and
//! always for `cancel`, `crate::cluster::lifecycle` works on the config.

use std::path::Path;

#[cfg(feature = "cluster")]
async fn last_known_good_line(socket_path: &Path) -> Option<String> {
    use crate::ipc::protocol::{IpcCommand, IpcResponse};
    let reply = crate::ipc::socket_client::send_command(socket_path, &IpcCommand::Status).await;
    match reply {
        Ok(IpcResponse::Status { health, .. }) => {
            health.as_ref()?.last_known_good().map(str::to_owned)
        }
        _ => None,
    }
}

/// Shared node lifecycle front end. Secrets are accepted only by private file or stdin.
#[cfg(feature = "cluster")]
pub async fn run_nodes(
    config_path: &Path,
    socket_path: &Path,
    action: crate::cli::ClusterAction,
) -> anyhow::Result<i32> {
    use crate::cli::ClusterAction as Action;
    use crate::cluster::lifecycle::{self, LifecycleRequest as Request};
    match action {
        Action::Status => {
            // The sentence on stderr: stdout stays one JSON document.
            if let Some(line)=last_known_good_line(socket_path).await {
                eprintln!("{line}");
                let state=serde_json::json!({"state":"serving_last_known_good","detail":line});
                println!("{}",serde_json::to_string_pretty(&state)?);
                return Ok(crate::cli::exit_codes::DEGRADED);
            }
            let command=crate::ipc::protocol::IpcCommand::NodesStatus;
            if let Ok(crate::ipc::protocol::IpcResponse::NodesStatus { status })=crate::ipc::socket_client::send_command(socket_path,&command).await {
                println!("{}",serde_json::to_string_pretty(&status)?);
            } else {
                let path=config_path.to_path_buf();
                let status=tokio::task::spawn_blocking(move||lifecycle::status(&path)).await??;
                println!("{}",serde_json::to_string_pretty(&status)?);
            }
        }
        Action::Apply { preview_id } => { print_nodes_result(nodes_apply(config_path,socket_path,&preview_id).await?)?; }
        Action::Cancel { preview_id } => { print_nodes_result(lifecycle::cancel(config_path,&preview_id).await?)?; }
        Action::Token => anyhow::bail!("shared-token setup is retired; use cluster create and cluster invite; existing primaries require create --migrate-legacy"),
        other => {
            let (request, immediate)=match other {
                Action::Create { sans,api_listen,migrate_legacy }=>(Request::Create{san:sans,api_listen,migrate_legacy},false),
                Action::Enable {role,sans,api_listen,validity_days}=>{
                    anyhow::ensure!(role==crate::cli::EnableRole::Primary,"use cluster join for a secondary");
                    anyhow::ensure!(validity_days==3650,"custom validity is unavailable in modern creation");
                    (Request::Create{san:sans,api_listen,migrate_legacy:false},false)
                }
                Action::Join {peer,invitation_file,node_name}=>{
                    let secret=read_invitation(invitation_file.as_deref())?;
                    (Request::Join{primary:peer,invitation:crate::cluster::membership::SecretString(secret),node_name},false)
                }
                Action::Leave {upstream}=>{ anyhow::ensure!(upstream.is_none(),"leave retains the reviewed current policy; no resolver override is accepted"); (Request::Leave,false) }
                Action::Rename {name}=>(Request::Rename{name},true),
                Action::Invite=>(Request::Invite,true),
                Action::Revoke {node_id}=>(Request::Revoke{node_id},true),
                Action::ResetIdentity=>(Request::ResetIdentity,false),
                _=>unreachable!(),
            };
            let preview=nodes_preview(config_path,socket_path,request).await?;
            if immediate { print_nodes_result(nodes_apply(config_path,socket_path,&preview.id).await?)?; }
            else {
                println!("{}",serde_json::to_string_pretty(&preview)?);
                println!("Apply this reviewed candidate with: warden cluster apply --preview-id {}",preview.id);
            }
        }
    }
    Ok(crate::cli::exit_codes::SUCCESS)
}

#[cfg(not(feature = "cluster"))]
pub async fn run_nodes(
    _config_path: &Path,
    _socket_path: &Path,
    _action: crate::cli::ClusterAction,
) -> anyhow::Result<i32> {
    anyhow::bail!("this binary was built without Nodes support")
}

#[cfg(feature = "cluster")]
fn read_invitation(path: Option<&Path>) -> anyhow::Result<String> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let mut bytes = String::new();
    if let Some(path) = path {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)?;
        let meta = file.metadata()?;
        anyhow::ensure!(
            meta.is_file() && meta.nlink() == 1 && meta.mode() & 0o077 == 0 && meta.len() <= 4096,
            "invitation file must be a private regular file, at most 4096 bytes"
        );
        file.take(4097).read_to_string(&mut bytes)?;
    } else {
        anyhow::ensure!(!std::io::IsTerminal::is_terminal(&std::io::stdin()),"pipe the invitation on stdin or use --invitation-file; interactive terminal echo would expose it");
        std::io::stdin().take(4097).read_to_string(&mut bytes)?;
    }
    anyhow::ensure!(
        bytes.len() <= 4096 && !bytes.trim().is_empty(),
        "invitation is empty or oversized"
    );
    Ok(bytes.trim().into())
}

#[cfg(feature = "cluster")]
async fn nodes_preview(
    master: &Path,
    socket: &Path,
    request: crate::cluster::lifecycle::LifecycleRequest,
) -> anyhow::Result<crate::cluster::lifecycle::LifecyclePreview> {
    use crate::ipc::protocol::{IpcCommand, IpcResponse};
    let command = IpcCommand::NodesPreview {
        request: request.clone(),
        token: crate::ipc::auth_token::load_token().ok().flatten(),
    };
    match crate::ipc::socket_client::send_command(socket, &command).await {
        Ok(IpcResponse::NodesPreview { preview }) => Ok(*preview),
        Ok(other) => anyhow::bail!("node preview refused: {other:?}"),
        Err(error) if nodes_connection_absent(&error) => {
            crate::cluster::lifecycle::preview(master, request).await
        }
        Err(error) => Err(error),
    }
}

#[cfg(feature = "cluster")]
async fn nodes_apply(
    master: &Path,
    socket: &Path,
    id: &str,
) -> anyhow::Result<crate::cluster::lifecycle::LifecycleResult> {
    use crate::ipc::protocol::{IpcCommand, IpcResponse};
    let command = IpcCommand::NodesApply {
        preview_id: id.into(),
        token: crate::ipc::auth_token::load_token().ok().flatten(),
    };
    match crate::ipc::socket_client::send_command(socket, &command).await {
        Ok(IpcResponse::NodesResult { result }) => Ok(*result),
        Ok(other) => anyhow::bail!("node apply refused: {other:?}"),
        Err(error) if nodes_connection_absent(&error) => {
            let mut result = crate::cluster::lifecycle::apply(master, id).await?;
            if result.operation == crate::cluster::lifecycle::LifecycleOperation::Rename {
                use crate::cli::commands::ipc_reload::{attempt_reload, ReloadOutcome};
                result.message = match attempt_reload(socket).await {
                    ReloadOutcome::Reloaded
                    | ReloadOutcome::ReloadedWithoutApi(_)
                    | ReloadOutcome::ReloadedNeedsRestart(_) => {
                        "Name saved and reload requested.".into()
                    }
                    ReloadOutcome::Pending => "Name saved; reload still running.".into(),
                    ReloadOutcome::DaemonUnreachable => "Name saved; daemon unreachable.".into(),
                    ReloadOutcome::NoToken { .. } => "Name saved; reload has no API token.".into(),
                    ReloadOutcome::ReloadFailed(reason) => {
                        format!("Name saved; reload failed: {reason}")
                    }
                };
            }
            Ok(result)
        }
        Err(error) => Err(error),
    }
}

#[cfg(feature = "cluster")]
fn print_nodes_result(
    mut result: crate::cluster::lifecycle::LifecycleResult,
) -> anyhow::Result<()> {
    if let Some(invitation) = result.invitation.take() {
        println!("{}", invitation.0);
        eprintln!("Invitation expires in 15 minutes. Keep it private.");
    } else {
        println!("{}", serde_json::to_string_pretty(&result)?);
    }
    Ok(())
}

#[cfg(feature = "cluster")]
fn nodes_connection_absent(error: &anyhow::Error) -> bool {
    error.downcast_ref::<std::io::Error>().is_some_and(|error| {
        matches!(
            error.kind(),
            std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::{ClusterAction, EnableRole};

    fn enable(role: EnableRole, validity_days: u32) -> ClusterAction {
        ClusterAction::Enable {
            role,
            sans: vec!["192.0.2.10".into()],
            api_listen: None,
            validity_days,
        }
    }

    #[cfg(feature = "cluster")]
    #[test]
    fn an_invitation_is_read_only_from_a_private_file() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("invitation");
        let set_mode = |mode| {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        std::fs::write(&path, "  invite-secret\n").unwrap();
        for mode in [0o400, 0o600] {
            set_mode(mode);
            assert_eq!(read_invitation(Some(&path)).unwrap(), "invite-secret");
        }
        for mode in [0o640, 0o620, 0o604, 0o644] {
            set_mode(mode);
            let error = read_invitation(Some(&path)).unwrap_err();
            assert!(
                error.to_string().contains("private regular file"),
                "{mode:o}: {error:#}"
            );
        }
        set_mode(0o600);
        let other = dir.path().join("other");
        std::os::unix::fs::symlink(&path, &other).unwrap();
        assert!(read_invitation(Some(&other)).is_err(), "a symbolic link");
        std::fs::remove_file(&other).unwrap();
        std::fs::hard_link(&path, &other).unwrap();
        assert!(read_invitation(Some(&path)).is_err(), "a second hard link");
        std::fs::remove_file(&other).unwrap();
        for text in [" \n".to_owned(), "x".repeat(4097)] {
            std::fs::write(&path, &text).unwrap();
            assert!(read_invitation(Some(&path)).is_err(), "{}", text.len());
        }
    }

    #[cfg(feature = "cluster")]
    #[tokio::test]
    async fn retired_arguments_are_refused_before_anything_is_written() {
        for (action, reason) in [
            (ClusterAction::Token, "shared-token setup is retired"),
            (enable(EnableRole::Secondary, 3650), "use cluster join"),
            (enable(EnableRole::Primary, 30), "custom validity"),
            (
                ClusterAction::Leave {
                    upstream: Some("192.0.2.53:53".into()),
                },
                "no resolver override",
            ),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let config = dir.path().join("config.toml");
            let error = run_nodes(&config, &dir.path().join("control.sock"), action)
                .await
                .unwrap_err();
            assert!(error.to_string().contains(reason), "{error:#}");
            assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
        }
    }

    #[cfg(not(feature = "cluster"))]
    #[tokio::test]
    async fn a_build_without_nodes_refuses_before_anything_is_written() {
        for action in [
            ClusterAction::Status,
            ClusterAction::Token,
            // The refusal comes before the invitation file is read.
            ClusterAction::Join {
                peer: "https://192.0.2.1:8053".into(),
                invitation_file: Some("/nonexistent/invitation".into()),
                node_name: None,
            },
            enable(EnableRole::Primary, 3650),
            ClusterAction::Leave { upstream: None },
        ] {
            let dir = tempfile::tempdir().unwrap();
            let config = dir.path().join("config.toml");
            let error = run_nodes(&config, &dir.path().join("control.sock"), action)
                .await
                .unwrap_err();
            assert!(error.to_string().contains("built without Nodes support"));
            assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
        }
    }
}
