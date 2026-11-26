//! The daemon commands an agent may send: reads only, decided per variant.
//! The match has no `_` arm, so a new [`IpcCommand`] does not compile until
//! someone decides whether agents may send it.

use crate::ipc::protocol::{CustomListsReadRequest, IpcCommand};

/// What a credential needs to send a command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Allowed {
    /// Any credential.
    Read,
    /// Only a credential with query-log access.
    Logs,
    /// No credential: writes, daemon internals, tokens and whole exports.
    No,
}

/// What a credential needs to send `cmd`. An allowed command's `Ok` reply
/// is the raw IPC DTO and carries operator text (list URLs, owner fields,
/// client names): the tool layer picks the fields it returns.
pub(crate) fn allowed(cmd: &IpcCommand) -> Allowed {
    match cmd {
        IpcCommand::Status
        | IpcCommand::Query { .. }
        | IpcCommand::TrackingStats { .. }
        | IpcCommand::DeviceStats { .. }
        | IpcCommand::GetAllDevices
        | IpcCommand::BlocklistStats { .. } => Allowed::Read,
        IpcCommand::QueryLogs { .. } => Allowed::Logs,
        IpcCommand::CustomListsRead { request, .. } => match request {
            CustomListsReadRequest::List { .. } | CustomListsReadRequest::Rules { .. } => {
                Allowed::Read
            }
            CustomListsReadRequest::Show { .. } => Allowed::No,
        },
        #[cfg(feature = "cluster")]
        IpcCommand::ClusterStatus => Allowed::Read,
        IpcCommand::OperatorRulesCapabilities
        | IpcCommand::CustomListsMetadata
        | IpcCommand::CustomListExportChunk { .. }
        | IpcCommand::OperatorRulesPlan { .. }
        | IpcCommand::OperatorRulesApply { .. }
        | IpcCommand::OperatorRulesReplay { .. }
        | IpcCommand::OperatorRulesOperation { .. }
        | IpcCommand::CacheFlush { .. }
        | IpcCommand::Reload { .. }
        | IpcCommand::ForgetList { .. }
        | IpcCommand::ForceListRefresh { .. }
        | IpcCommand::Shutdown { .. }
        | IpcCommand::DomainCount
        | IpcCommand::DeviceAdd { .. }
        | IpcCommand::DeviceUpdate { .. }
        | IpcCommand::DeviceRemove { .. }
        | IpcCommand::DevicePromote { .. }
        | IpcCommand::TrackingConfigUpdate { .. }
        | IpcCommand::LocalRecordsHits
        | IpcCommand::DaemonLogs { .. }
        | IpcCommand::ProfileCreate { .. }
        | IpcCommand::ProfileUpdate { .. }
        | IpcCommand::ProfileDelete { .. }
        | IpcCommand::AgentPending
        | IpcCommand::AgentApprove { .. }
        | IpcCommand::AgentReject { .. }
        | IpcCommand::AgentJournal { .. } => Allowed::No,
        // NodesStatus loads the config and takes its write lock on every
        // call, so a read credential could keep the lock busy.
        #[cfg(feature = "cluster")]
        IpcCommand::NodesStatus
        | IpcCommand::NodeControl { .. }
        | IpcCommand::NodesPreview { .. }
        | IpcCommand::NodesApply { .. }
        | IpcCommand::NodesCancel { .. } => Allowed::No,
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
pub(super) mod tests {
    use super::*;
    use crate::ipc::protocol::{DevicePatch, ProfileUpdatePatch, TrackingPatch};
    use crate::operator_rules::{BatchRequest, ExportRequest, PageRequest};

    /// Whether the command's handler reads the IPC peer uid. The agent
    /// server sends `None`, so no allowlisted command may need it. No `_`
    /// arm: a new command must answer this too. A second guard on purpose,
    /// beside the test that reads the handler calls in the source.
    fn takes_peer_uid(cmd: &IpcCommand) -> bool {
        match cmd {
            IpcCommand::OperatorRulesPlan { .. }
            | IpcCommand::OperatorRulesApply { .. }
            | IpcCommand::OperatorRulesReplay { .. }
            | IpcCommand::OperatorRulesOperation { .. }
            | IpcCommand::CacheFlush { .. }
            | IpcCommand::ForgetList { .. }
            | IpcCommand::ForceListRefresh { .. }
            | IpcCommand::Reload { .. }
            | IpcCommand::Shutdown { .. }
            | IpcCommand::DeviceAdd { .. }
            | IpcCommand::DeviceUpdate { .. }
            | IpcCommand::DeviceRemove { .. }
            | IpcCommand::DevicePromote { .. }
            | IpcCommand::TrackingConfigUpdate { .. }
            | IpcCommand::ProfileCreate { .. }
            | IpcCommand::ProfileUpdate { .. }
            | IpcCommand::ProfileDelete { .. }
            | IpcCommand::AgentApprove { .. }
            | IpcCommand::AgentReject { .. } => true,
            IpcCommand::OperatorRulesCapabilities
            | IpcCommand::CustomListsMetadata
            | IpcCommand::CustomListsRead { .. }
            | IpcCommand::CustomListExportChunk { .. }
            | IpcCommand::Status
            | IpcCommand::Query { .. }
            | IpcCommand::DomainCount
            | IpcCommand::TrackingStats { .. }
            | IpcCommand::DeviceStats { .. }
            | IpcCommand::GetAllDevices
            | IpcCommand::QueryLogs { .. }
            | IpcCommand::BlocklistStats { .. }
            | IpcCommand::LocalRecordsHits
            | IpcCommand::DaemonLogs { .. }
            | IpcCommand::AgentPending
            | IpcCommand::AgentJournal { .. } => false,
            #[cfg(feature = "cluster")]
            IpcCommand::ClusterStatus
            | IpcCommand::NodesStatus
            | IpcCommand::NodeControl { .. }
            | IpcCommand::NodesPreview { .. }
            | IpcCommand::NodesCancel { .. } => false,
            #[cfg(feature = "cluster")]
            IpcCommand::NodesApply { .. } => true,
        }
    }

    fn query_logs() -> IpcCommand {
        IpcCommand::QueryLogs {
            limit: 10,
            client: None,
            client_ips: Vec::new(),
            blocked_only: false,
            domain: None,
            since_secs: None,
            cursor: None,
            advanced: None,
            token: None,
        }
    }

    /// One command of each variant, with what an agent needs to send it.
    pub(crate) fn every_command() -> Vec<(IpcCommand, Allowed)> {
        let batch = BatchRequest {
            contract_version: 1,
            request_id: "r1".into(),
            expected_config_revision: "c1".into(),
            operations: Vec::new(),
            expected_plan_hash: None,
        };
        let read = |request| IpcCommand::CustomListsRead {
            request,
            token: None,
        };
        #[allow(unused_mut)]
        let mut commands = vec![
            (IpcCommand::Status, Allowed::Read),
            (
                IpcCommand::Query {
                    domain: "example.com".into(),
                    client_ip: None,
                },
                Allowed::Read,
            ),
            (IpcCommand::TrackingStats { token: None }, Allowed::Read),
            (IpcCommand::DeviceStats { token: None }, Allowed::Read),
            (IpcCommand::GetAllDevices, Allowed::Read),
            (
                IpcCommand::BlocklistStats { source_id: None },
                Allowed::Read,
            ),
            (query_logs(), Allowed::Logs),
            (
                read(CustomListsReadRequest::List {
                    page: PageRequest::default(),
                }),
                Allowed::Read,
            ),
            (
                read(CustomListsReadRequest::Rules {
                    id: "l1".into(),
                    page: PageRequest::default(),
                }),
                Allowed::Read,
            ),
            (
                read(CustomListsReadRequest::Show { id: "l1".into() }),
                Allowed::No,
            ),
            (IpcCommand::OperatorRulesCapabilities, Allowed::No),
            (IpcCommand::CustomListsMetadata, Allowed::No),
            (
                IpcCommand::CustomListExportChunk {
                    request: ExportRequest {
                        id: "l1".into(),
                        offset: 0,
                        max_bytes: 1024,
                        expected_pack_revision: None,
                    },
                    token: None,
                },
                Allowed::No,
            ),
            (
                IpcCommand::OperatorRulesPlan {
                    request: Some(batch.clone()),
                    plan_ref: None,
                    page: PageRequest::default(),
                    token: None,
                },
                Allowed::No,
            ),
            (
                IpcCommand::OperatorRulesApply {
                    plan_ref: "p1".into(),
                    plan_hash: "h1".into(),
                    request_id: "r1".into(),
                    token: None,
                },
                Allowed::No,
            ),
            (
                IpcCommand::OperatorRulesReplay {
                    request: batch,
                    token: None,
                },
                Allowed::No,
            ),
            (
                IpcCommand::OperatorRulesOperation {
                    operation_id: "o1".into(),
                    token: None,
                },
                Allowed::No,
            ),
            (
                IpcCommand::CacheFlush {
                    domain: None,
                    token: None,
                },
                Allowed::No,
            ),
            (IpcCommand::Reload { token: None }, Allowed::No),
            (
                IpcCommand::ForgetList {
                    id: "l1".into(),
                    token: None,
                },
                Allowed::No,
            ),
            (IpcCommand::ForceListRefresh { token: None }, Allowed::No),
            (IpcCommand::Shutdown { token: None }, Allowed::No),
            (IpcCommand::DomainCount, Allowed::No),
            (
                IpcCommand::DeviceAdd {
                    client: crate::config::settings::ClientConfig::default(),
                    token: None,
                },
                Allowed::No,
            ),
            (
                IpcCommand::DeviceUpdate {
                    name: "laptop".into(),
                    patch: DevicePatch::default(),
                    token: None,
                },
                Allowed::No,
            ),
            (
                IpcCommand::DeviceRemove {
                    name: "laptop".into(),
                    token: None,
                },
                Allowed::No,
            ),
            (
                IpcCommand::DevicePromote {
                    ip: "192.0.2.5".parse().unwrap(),
                    name: "laptop".into(),
                    profile: "default".into(),
                    owner: None,
                    device_type: None,
                    department: None,
                    token: None,
                },
                Allowed::No,
            ),
            (
                IpcCommand::TrackingConfigUpdate {
                    patch: TrackingPatch::default(),
                    token: None,
                },
                Allowed::No,
            ),
            (IpcCommand::LocalRecordsHits, Allowed::No),
            (
                IpcCommand::DaemonLogs {
                    limit: 10,
                    level: None,
                    contains: None,
                    token: None,
                },
                Allowed::No,
            ),
            (
                IpcCommand::ProfileCreate {
                    id: "p1".into(),
                    display_name: "P1".into(),
                    token: None,
                },
                Allowed::No,
            ),
            (
                IpcCommand::ProfileUpdate {
                    id: "p1".into(),
                    patch: ProfileUpdatePatch::default(),
                    token: None,
                },
                Allowed::No,
            ),
            (
                IpcCommand::ProfileDelete {
                    id: "p1".into(),
                    token: None,
                },
                Allowed::No,
            ),
            (IpcCommand::AgentPending, Allowed::No),
            (
                IpcCommand::AgentApprove {
                    id: "p1".into(),
                    plan_hash: "h".into(),
                    via: crate::mcp::approval_wire::Via::Cli,
                },
                Allowed::No,
            ),
            (
                IpcCommand::AgentReject {
                    id: "p1".into(),
                    via: crate::mcp::approval_wire::Via::Cli,
                },
                Allowed::No,
            ),
            (IpcCommand::AgentJournal { before: None }, Allowed::No),
        ];
        #[cfg(feature = "cluster")]
        commands.extend([
            (IpcCommand::ClusterStatus, Allowed::Read),
            (IpcCommand::NodesStatus, Allowed::No),
            (
                IpcCommand::NodeControl {
                    request: crate::cluster::node_control::NodeControlCommand::Status,
                    token: None,
                },
                Allowed::No,
            ),
            (
                IpcCommand::NodesPreview {
                    request: crate::cluster::lifecycle::LifecycleRequest::Leave,
                    token: None,
                },
                Allowed::No,
            ),
            (
                IpcCommand::NodesApply {
                    preview_id: "v1".into(),
                    token: None,
                },
                Allowed::No,
            ),
            (
                IpcCommand::NodesCancel {
                    preview_id: "v1".into(),
                    token: None,
                },
                Allowed::No,
            ),
        ]);
        commands
    }

    #[test]
    fn each_command_gets_its_decision() {
        for (cmd, expected) in every_command() {
            assert_eq!(allowed(&cmd), expected, "{}", cmd.action_name());
        }
    }

    const SOCKET_SERVER: &str = include_str!("../ipc/socket_server.rs");

    /// `dispatch_authorized` in three parts: its parameters, the code
    /// before its `match cmd {`, and the lines of the match.
    fn dispatch_authorized() -> (&'static str, &'static str, Vec<&'static str>) {
        let (signature, after_signature) = SOCKET_SERVER
            .split_once("pub(crate) async fn dispatch_authorized(")
            .unwrap()
            .1
            .split_once(") -> IpcResponse {\n")
            .unwrap();
        let (prelude, body) = after_signature.split_once("\n    match cmd {\n").unwrap();
        let arms = body.lines().take_while(|line| *line != "    }").collect();
        (signature, prelude, arms)
    }

    /// The variant names a line of the match carries in its pattern part.
    fn pattern_variants(line: &str) -> Vec<&str> {
        let Some(pattern) = line
            .strip_prefix("        ")
            .filter(|rest| rest.starts_with("IpcCommand::") || rest.starts_with("| IpcCommand::"))
        else {
            return Vec::new();
        };
        let pattern = pattern.split("=>").next().unwrap();
        pattern
            .split("IpcCommand::")
            .skip(1)
            .map(|rest| rest.split(|c: char| !c.is_alphanumeric()).next().unwrap())
            .collect()
    }

    /// The variant name of `cmd`, as its `Debug` text starts.
    fn variant_name(cmd: &IpcCommand) -> String {
        let debug = format!("{cmd:?}");
        debug
            .split(|c: char| !c.is_alphanumeric())
            .next()
            .unwrap()
            .to_owned()
    }

    /// The text of every arm of the match that names `variant` in a
    /// pattern line, each from that line to the next arm.
    fn dispatch_arms(variant: &str) -> Vec<String> {
        let (_, _, lines) = dispatch_authorized();
        let names_variant = |line: &str| pattern_variants(line).contains(&variant);
        let starts_arm =
            |line: &str| line.starts_with("        IpcCommand::") || line.starts_with("        #[");
        (0..lines.len())
            .filter(|&start| names_variant(lines[start]))
            .map(|start| {
                let end = lines[start + 1..]
                    .iter()
                    .position(|line| starts_arm(line))
                    .map_or(lines.len(), |next| start + 1 + next);
                lines[start..end].join("\n")
            })
            .collect()
    }

    /// `every_command` is written by hand, and the peer-uid checks walk it:
    /// a dispatched variant missing from it would skip them both.
    #[cfg(feature = "cluster")]
    #[test]
    fn every_command_names_each_dispatched_variant() {
        let (_, _, lines) = dispatch_authorized();
        let dispatched: std::collections::BTreeSet<String> = lines
            .iter()
            .flat_map(|line| pattern_variants(line))
            .map(str::to_owned)
            .collect();
        let listed: std::collections::BTreeSet<String> = every_command()
            .iter()
            .map(|(cmd, _)| variant_name(cmd))
            .collect();
        assert_eq!(dispatched, listed);
    }

    /// The checks look for the uid by name, so a renamed parameter fails
    /// here instead of passing them all; an alias or a capture of the uid
    /// before the match would hide it from the arm check below.
    #[test]
    fn nothing_before_the_dispatch_match_names_the_peer_uid() {
        let (signature, prelude, _) = dispatch_authorized();
        assert!(signature.contains("peer_uid: Option<u32>"), "{signature}");
        assert!(!prelude.contains("peer_uid"), "{prelude}");
        assert!(!prelude.contains("peer_cred"), "{prelude}");
    }

    /// The table above holds only while someone keeps it: this reads the
    /// handler calls themselves, so a read arm that starts passing the uid
    /// fails here.
    #[test]
    fn no_allowed_arm_passes_the_peer_uid() {
        for (cmd, _) in every_command() {
            if allowed(&cmd) != Allowed::No {
                let variant = variant_name(&cmd);
                let arms = dispatch_arms(&variant);
                assert!(
                    !arms.is_empty(),
                    "no arm for {variant} in dispatch_authorized"
                );
                for arm in arms {
                    assert!(arm.contains("=>"), "{arm}");
                    assert!(!arm.contains("peer_uid"), "{arm}");
                    assert!(!arm.contains("peer_cred"), "{arm}");
                }
            }
        }
    }

    #[test]
    fn no_allowed_command_reads_the_peer_uid() {
        for (cmd, _) in every_command() {
            if allowed(&cmd) != Allowed::No {
                assert!(!takes_peer_uid(&cmd), "{}", cmd.action_name());
            }
        }
    }
}
