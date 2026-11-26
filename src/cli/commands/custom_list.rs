use std::io::Write;
use std::path::Path;

use base64::Engine;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::cli::{CustomListAction, OperatorMutationArgs};
use crate::config::custom_list::grammar::compose_line;
use crate::ipc::protocol::{
    CustomListsReadRequest, CustomListsReadResponse, IpcCommand, IpcResponse,
};
use crate::mcp::psl::suffix_warning;
use crate::operator_rules::{
    Actor, BatchRequest, ErrorCode, ExportRequest, Operation, OperatorRulesError, PageRequest,
    PersistenceState, Plan, PlanSummary, Receipt, RuleAction, TransportLimits, CONTRACT_VERSION,
};

const EXIT_OK: i32 = 0;
const EXIT_INPUT: i32 = 2;
const EXIT_CONFLICT: i32 = 3;
const EXIT_PRE_COMMIT: i32 = 4;
const EXIT_COMMITTED_PENDING: i32 = 5;
const EXIT_OUTCOME_UNKNOWN: i32 = 6;

/// How a rerun with the same request id tells applied from not applied.
const OUTCOME_RULE: &str = "within 24 hours. A replay prints the stored receipt: Committed means applied; a stored Aborted receipt exits 4 and means not applied. \"plan is unknown or expired\" means not applied: plan again";

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SavedPlan {
    contract_version: u32,
    transport: String,
    plan_ref: Option<String>,
    plan_hash: String,
    request_id: String,
    request: Option<BatchRequest>,
    summary: PlanSummary,
}

pub async fn run(
    action: CustomListAction,
    offline: bool,
    config_path: &Path,
    socket_path: &Path,
) -> anyhow::Result<i32> {
    let error_json = action_json(&action);
    // Checked here, not by the daemon: the rule an add or a replace sends,
    // when it names no registrable domain. JSON mode keeps stderr for errors.
    let warning = match &action {
        CustomListAction::Add {
            id,
            domain,
            allow,
            mutation,
            ..
        } if !mutation.json => compose_line(domain, *allow)
            .ok()
            .and_then(|line| suffix_warning(id, &line)),
        CustomListAction::AddRule { id, rule, mutation }
        | CustomListAction::ReplaceRule {
            id, rule, mutation, ..
        } if !mutation.json => suffix_warning(id, rule),
        _ => None,
    };
    let result = match action {
        CustomListAction::List {
            cursor,
            limit,
            json,
        } => {
            read_command(
                CustomListsReadRequest::List {
                    page: PageRequest { cursor, limit },
                },
                offline,
                config_path,
                socket_path,
                json,
            )
            .await
        }
        CustomListAction::Show { id, json } => {
            read_command(
                CustomListsReadRequest::Show { id },
                offline,
                config_path,
                socket_path,
                json,
            )
            .await
        }
        CustomListAction::Rules {
            id,
            cursor,
            limit,
            json,
        } => {
            read_command(
                CustomListsReadRequest::Rules {
                    id,
                    page: PageRequest { cursor, limit },
                },
                offline,
                config_path,
                socket_path,
                json,
            )
            .await
        }
        CustomListAction::Create {
            id,
            display_name,
            description,
            into,
            mutation,
        } => {
            mutate(
                vec![Operation::CreateList {
                    id,
                    display_name,
                    description,
                    into,
                }],
                mutation,
                offline,
                config_path,
                socket_path,
            )
            .await
        }
        CustomListAction::Set {
            id,
            display_name,
            description,
            mutation,
        } => {
            if display_name.is_none() && description.is_none() {
                Err(OperatorRulesError::new(
                    ErrorCode::InvalidRequest,
                    "set requires --display-name or --description",
                ))
            } else {
                mutate(
                    vec![Operation::SetMetadata {
                        id,
                        display_name,
                        description,
                    }],
                    mutation,
                    offline,
                    config_path,
                    socket_path,
                )
                .await
            }
        }
        CustomListAction::Add {
            id,
            domain,
            allow,
            deny: _,
            mutation,
        } => {
            mutate(
                vec![Operation::AddDomainRule {
                    id,
                    domain,
                    action: if allow {
                        RuleAction::Allow
                    } else {
                        RuleAction::Deny
                    },
                }],
                mutation,
                offline,
                config_path,
                socket_path,
            )
            .await
        }
        CustomListAction::AddRule { id, rule, mutation } => {
            mutate(
                vec![Operation::AddRawRule { id, rule }],
                mutation,
                offline,
                config_path,
                socket_path,
            )
            .await
        }
        CustomListAction::ReplaceRule {
            id,
            row_ref,
            rule,
            mutation,
        } => {
            mutate(
                vec![Operation::ReplaceRule { id, row_ref, rule }],
                mutation,
                offline,
                config_path,
                socket_path,
            )
            .await
        }
        CustomListAction::RemoveRule {
            id,
            row_ref,
            mutation,
        } => {
            mutate(
                vec![Operation::RemoveRule { id, row_ref }],
                mutation,
                offline,
                config_path,
                socket_path,
            )
            .await
        }
        CustomListAction::Export { id, json } => {
            export(&id, offline, config_path, socket_path, json).await
        }
        CustomListAction::Delete {
            id,
            cascade_unmount,
            mutation,
        } => {
            mutate(
                vec![Operation::DeleteList {
                    id,
                    cascade_unmount,
                }],
                mutation,
                offline,
                config_path,
                socket_path,
            )
            .await
        }
        CustomListAction::Plan {
            operations,
            mutation,
        } => plan_file(&operations, mutation, offline, config_path, socket_path).await,
        CustomListAction::Apply {
            plan,
            expect_plan_hash,
            json,
        } => {
            apply_saved_plan(
                &plan,
                &expect_plan_hash,
                offline,
                config_path,
                socket_path,
                json,
            )
            .await
        }
        CustomListAction::Operation { operation_id, json } => {
            operation(&operation_id, offline, config_path, socket_path, json).await
        }
    };
    Ok(match result {
        Ok(code) => {
            // Planned, or committed even when its activation is pending.
            if matches!(code, EXIT_OK | EXIT_COMMITTED_PENDING) {
                if let Some(warning) = warning {
                    eprintln!("warning: {warning}");
                }
            }
            code
        }
        Err(error) => {
            print_error(&error, error_json)?;
            error_exit(&error)
        }
    })
}

pub async fn run_profile_mount(
    profile_id: String,
    custom_list: String,
    mount: bool,
    mutation: OperatorMutationArgs,
    offline: bool,
    config_path: &Path,
    socket_path: &Path,
) -> anyhow::Result<i32> {
    let error_json = mutation.json;
    let operation = if mount {
        Operation::Mount {
            id: custom_list,
            profile_id,
        }
    } else {
        Operation::Unmount {
            id: custom_list,
            profile_id,
        }
    };
    Ok(
        match mutate(vec![operation], mutation, offline, config_path, socket_path).await {
            Ok(code) => code,
            Err(error) => {
                print_error(&error, error_json)?;
                error_exit(&error)
            }
        },
    )
}

async fn read_command(
    request: CustomListsReadRequest,
    offline: bool,
    config_path: &Path,
    socket_path: &Path,
    json: bool,
) -> Result<i32, OperatorRulesError> {
    let response = if offline {
        let service = crate::operator_rules::OperatorRulesService::new(config_path);
        match request {
            CustomListsReadRequest::List { page } => service
                .read(page, TransportLimits::IPC)
                .map(CustomListsReadResponse::List),
            CustomListsReadRequest::Show { id } => {
                service.show(&id).map(CustomListsReadResponse::Show)
            }
            CustomListsReadRequest::Rules { id, page } => service
                .rules(&id, page, TransportLimits::IPC)
                .map(CustomListsReadResponse::Rules),
        }?
    } else {
        match send(
            socket_path,
            IpcCommand::CustomListsRead {
                request,
                token: None,
            },
        )
        .await?
        {
            IpcResponse::CustomListsRead { response } => response,
            other => return Err(unexpected(other)),
        }
    };
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&response).map_err(storage)?
        );
    } else {
        match response {
            CustomListsReadResponse::List(page) => {
                for list in page.lists {
                    println!(
                        "{}\t{}\t{} rules",
                        list.id,
                        crate::tui::text::terminal_safe(&list.display_name),
                        list.rule_count
                    );
                }
                if let Some(cursor) = page.next_cursor {
                    println!("next cursor: {cursor}");
                }
            }
            CustomListsReadResponse::Show(list) => {
                println!("{}", list.id);
                println!(
                    "  name: {}",
                    crate::tui::text::terminal_safe(&list.display_name)
                );
                println!(
                    "  description: {}",
                    crate::tui::text::terminal_safe(&list.description)
                );
                println!("  rules: {}", list.rule_count);
                println!("  bytes: {}", list.bytes);
                println!("  pack revision: {}", list.pack_revision);
                if !list.profiles.is_empty() {
                    println!("  profiles: {}", list.profiles.join(", "));
                }
            }
            CustomListsReadResponse::Rules(page) => {
                for row in page.rows {
                    println!("{}\t{}\t{}", row.line, row.row_ref, row.raw);
                }
                if let Some(cursor) = page.next_cursor {
                    println!("next cursor: {cursor}");
                }
            }
        }
    }
    Ok(EXIT_OK)
}

async fn mutate(
    operations: Vec<Operation>,
    mutation: OperatorMutationArgs,
    offline: bool,
    config_path: &Path,
    socket_path: &Path,
) -> Result<i32, OperatorRulesError> {
    let request = build_request(operations, &mutation, offline, config_path, socket_path).await?;
    if offline {
        let service = crate::operator_rules::OperatorRulesService::new(config_path);
        let plan = match service.plan(&request, TransportLimits::IPC) {
            Ok(plan) => plan,
            Err(plan_error) if mutation.dry_run => return Err(plan_error),
            Err(plan_error) => {
                let Some(mut receipt) = service.replay_request(
                    &local_actor("offline"),
                    &request,
                    TransportLimits::IPC,
                )?
                else {
                    return Err(plan_error);
                };
                activate_after_offline(&mut receipt, request, socket_path, mutation.json).await;
                print_receipt(&receipt, mutation.json)?;
                return Ok(receipt_exit(&receipt));
            }
        };
        if mutation.dry_run {
            print_plan(&plan, mutation.json)?;
            return Ok(EXIT_OK);
        }
        let mut apply_request = request;
        apply_request.expected_plan_hash = Some(plan.plan_hash);
        let mut receipt = service.apply_with_prepared(
            &local_actor("offline"),
            &apply_request,
            TransportLimits::IPC,
            |_| {},
        )?;
        activate_after_offline(&mut receipt, apply_request, socket_path, mutation.json).await;
        print_receipt(&receipt, mutation.json)?;
        return Ok(receipt_exit(&receipt));
    }

    let request_id = request.request_id.clone();
    let rerun = verb_rerun(&request_id, &request.expected_config_revision);
    let (plan_ref, summary) = match ipc_plan(socket_path, request.clone()).await {
        Ok(plan) => plan,
        Err(plan_error) if mutation.dry_run => return Err(plan_error),
        Err(plan_error) => {
            let Some(receipt) = ipc_replay(socket_path, request, Some(&rerun)).await? else {
                return Err(plan_error);
            };
            print_receipt(&receipt, mutation.json)?;
            return Ok(receipt_exit(&receipt));
        }
    };
    if mutation.dry_run {
        print_value(&summary, mutation.json)?;
        return Ok(EXIT_OK);
    }
    match send_apply(
        socket_path,
        IpcCommand::OperatorRulesApply {
            plan_ref,
            plan_hash: summary.plan_hash,
            request_id,
            token: None,
        },
        &rerun,
    )
    .await?
    {
        IpcResponse::OperatorRulesApply { receipt } => {
            print_receipt(&receipt, mutation.json)?;
            Ok(receipt_exit(&receipt))
        }
        other => Err(unexpected(other)),
    }
}

async fn build_request(
    operations: Vec<Operation>,
    mutation: &OperatorMutationArgs,
    offline: bool,
    config_path: &Path,
    socket_path: &Path,
) -> Result<BatchRequest, OperatorRulesError> {
    let revision = match &mutation.expect_revision {
        Some(revision) => revision.clone(),
        None => current_revision(offline, config_path, socket_path).await?,
    };
    Ok(BatchRequest {
        contract_version: CONTRACT_VERSION,
        request_id: mutation.request_id.clone().unwrap_or_else(new_request_id),
        expected_config_revision: revision,
        operations,
        expected_plan_hash: None,
    })
}

async fn current_revision(
    offline: bool,
    config_path: &Path,
    socket_path: &Path,
) -> Result<String, OperatorRulesError> {
    if offline {
        return crate::operator_rules::OperatorRulesService::new(config_path)
            .read(PageRequest::default(), TransportLimits::IPC)
            .map(|page| page.config_revision);
    }
    match send(
        socket_path,
        IpcCommand::CustomListsRead {
            request: CustomListsReadRequest::List {
                page: PageRequest {
                    cursor: None,
                    limit: Some(1),
                },
            },
            token: None,
        },
    )
    .await?
    {
        IpcResponse::CustomListsRead {
            response: CustomListsReadResponse::List(page),
        } => Ok(page.config_revision),
        other => Err(unexpected(other)),
    }
}

async fn ipc_plan(
    socket_path: &Path,
    request: BatchRequest,
) -> Result<(String, PlanSummary), OperatorRulesError> {
    match send(
        socket_path,
        IpcCommand::OperatorRulesPlan {
            request: Some(request),
            plan_ref: None,
            page: PageRequest::default(),
            token: None,
        },
    )
    .await?
    {
        IpcResponse::OperatorRulesPlan {
            plan_ref, summary, ..
        } => Ok((plan_ref, summary)),
        other => Err(unexpected(other)),
    }
}

/// With `rerun`, a lost replay reply is `OutcomeUnknown` with it, as for an
/// apply: the first run may have committed. Without it every transport error
/// is `StorageUnavailable`.
async fn ipc_replay(
    socket_path: &Path,
    request: BatchRequest,
    rerun: Option<&str>,
) -> Result<Option<Receipt>, OperatorRulesError> {
    let command = IpcCommand::OperatorRulesReplay {
        request,
        token: None,
    };
    let reply = match rerun {
        Some(rerun) => send_apply(socket_path, command, rerun).await,
        None => send(socket_path, command).await,
    };
    match reply {
        Ok(IpcResponse::OperatorRulesApply { receipt }) => Ok(Some(receipt)),
        Ok(other) => Err(unexpected(other)),
        Err(error) if error.code == ErrorCode::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

async fn plan_file(
    operations_path: &Path,
    mutation: OperatorMutationArgs,
    offline: bool,
    config_path: &Path,
    socket_path: &Path,
) -> Result<i32, OperatorRulesError> {
    let bytes = std::fs::read(operations_path).map_err(storage)?;
    let operations: Vec<Operation> = serde_json::from_slice(&bytes).map_err(|error| {
        OperatorRulesError::new(
            ErrorCode::InvalidRequest,
            format!("operations file is not a JSON operation array: {error}"),
        )
    })?;
    let request = build_request(operations, &mutation, offline, config_path, socket_path).await?;
    let saved = if offline {
        let plan = crate::operator_rules::OperatorRulesService::new(config_path)
            .plan(&request, TransportLimits::IPC)?;
        SavedPlan {
            contract_version: CONTRACT_VERSION,
            transport: "offline".into(),
            plan_ref: None,
            plan_hash: plan.plan_hash.clone(),
            request_id: plan.request.request_id.clone(),
            request: Some(plan.request.clone()),
            summary: crate::operator_rules::OperatorRulesService::plan_summary(&plan),
        }
    } else {
        let request_id = request.request_id.clone();
        let (plan_ref, summary) = ipc_plan(socket_path, request).await?;
        SavedPlan {
            contract_version: CONTRACT_VERSION,
            transport: "ipc".into(),
            plan_ref: Some(plan_ref),
            plan_hash: summary.plan_hash.clone(),
            request_id,
            request: None,
            summary,
        }
    };
    print_value(&saved, mutation.json)?;
    Ok(EXIT_OK)
}

async fn apply_saved_plan(
    path: &Path,
    expected_hash: &str,
    offline: bool,
    config_path: &Path,
    socket_path: &Path,
    json: bool,
) -> Result<i32, OperatorRulesError> {
    let saved: SavedPlan =
        serde_json::from_slice(&std::fs::read(path).map_err(storage)?).map_err(|error| {
            OperatorRulesError::new(
                ErrorCode::InvalidRequest,
                format!("invalid plan file: {error}"),
            )
        })?;
    if saved.contract_version != CONTRACT_VERSION || saved.plan_hash != expected_hash {
        return Err(OperatorRulesError::new(
            ErrorCode::PlanConflict,
            "plan file does not match --expect-plan-hash",
        ));
    }
    let mut offline_request = None;
    let mut receipt = if offline {
        let mut request = saved.request.ok_or_else(|| {
            OperatorRulesError::new(
                ErrorCode::PlanConflict,
                "IPC plan files cannot be applied offline; create an offline plan",
            )
        })?;
        request.expected_plan_hash = Some(expected_hash.into());
        offline_request = Some(request.clone());
        crate::operator_rules::OperatorRulesService::new(config_path).apply_with_prepared(
            &local_actor("offline"),
            &request,
            TransportLimits::IPC,
            |_| {},
        )?
    } else {
        let plan_ref = saved.plan_ref.ok_or_else(|| {
            OperatorRulesError::new(
                ErrorCode::PlanConflict,
                "offline plan files cannot cross the IPC boundary; plan again through the daemon",
            )
        })?;
        let rerun = apply_rerun(&saved.request_id, path, expected_hash);
        match send_apply(
            socket_path,
            IpcCommand::OperatorRulesApply {
                plan_ref,
                plan_hash: expected_hash.into(),
                request_id: saved.request_id,
                token: None,
            },
            &rerun,
        )
        .await?
        {
            IpcResponse::OperatorRulesApply { receipt } => receipt,
            other => return Err(unexpected(other)),
        }
    };
    if offline {
        activate_after_offline(
            &mut receipt,
            offline_request.expect("offline apply retains its exact request"),
            socket_path,
            json,
        )
        .await;
    }
    print_receipt(&receipt, json)?;
    Ok(receipt_exit(&receipt))
}

async fn operation(
    operation_id: &str,
    offline: bool,
    config_path: &Path,
    socket_path: &Path,
    json: bool,
) -> Result<i32, OperatorRulesError> {
    let receipt = if offline {
        crate::operator_rules::OperatorRulesService::new(config_path)
            .operation(&local_actor("offline"), operation_id)?
    } else {
        match send(
            socket_path,
            IpcCommand::OperatorRulesOperation {
                operation_id: operation_id.into(),
                token: None,
            },
        )
        .await?
        {
            IpcResponse::OperatorRulesOperation { receipt } => receipt,
            other => return Err(unexpected(other)),
        }
    };
    print_receipt(&receipt, json)?;
    Ok(receipt_exit(&receipt))
}

async fn export(
    id: &str,
    offline: bool,
    config_path: &Path,
    socket_path: &Path,
    json: bool,
) -> Result<i32, OperatorRulesError> {
    let mut bytes = Vec::new();
    let mut revision = None;
    let mut total = None;
    loop {
        let request = ExportRequest {
            id: id.into(),
            offset: bytes.len(),
            max_bytes: TransportLimits::IPC.max_export_bytes,
            expected_pack_revision: revision.clone(),
        };
        let chunk = if offline {
            crate::operator_rules::OperatorRulesService::new(config_path)
                .export(&request, TransportLimits::IPC)?
        } else {
            match send(
                socket_path,
                IpcCommand::CustomListExportChunk {
                    request,
                    token: None,
                },
            )
            .await?
            {
                IpcResponse::CustomListExportChunk { chunk } => chunk,
                other => return Err(unexpected(other)),
            }
        };
        if chunk.offset != bytes.len()
            || revision
                .as_ref()
                .is_some_and(|value| value != &chunk.pack_revision)
            || total.is_some_and(|value| value != chunk.total_bytes)
        {
            return Err(OperatorRulesError::new(
                ErrorCode::RevisionConflict,
                "export chunks do not describe one complete pack revision",
            ));
        }
        revision = Some(chunk.pack_revision);
        total = Some(chunk.total_bytes);
        bytes.extend(
            base64::engine::general_purpose::STANDARD
                .decode(chunk.data_base64)
                .map_err(storage)?,
        );
        if chunk.eof {
            break;
        }
    }
    let revision = revision.unwrap_or_default();
    if bytes.len() != total.unwrap_or_default() || hex::encode(Sha256::digest(&bytes)) != revision {
        return Err(OperatorRulesError::new(
            ErrorCode::RevisionConflict,
            "export length or final SHA-256 verification failed",
        ));
    }
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "contract_version": CONTRACT_VERSION,
                "id": id,
                "pack_revision": revision,
                "data_base64": base64::engine::general_purpose::STANDARD.encode(&bytes),
            }))
            .map_err(storage)?
        );
    } else {
        let mut stdout = std::io::stdout();
        match stdout.write_all(&bytes).and_then(|()| stdout.flush()) {
            Ok(()) => {}
            // A closed stdout (`… export <id> | head`) exits 141 with no
            // text, as the closed-stdout hook in `main` does for `println!`.
            Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => return Ok(141),
            Err(error) => return Err(storage(error)),
        }
    }
    Ok(EXIT_OK)
}

async fn send(socket_path: &Path, command: IpcCommand) -> Result<IpcResponse, OperatorRulesError> {
    match crate::ipc::socket_client::send_command(socket_path, &command).await {
        Ok(IpcResponse::OperatorRulesError { error }) => Err(error),
        Ok(response) => Ok(response),
        Err(error) => Err(storage(error)),
    }
}

fn verb_rerun(request_id: &str, revision: &str) -> String {
    format!(
        "request id {request_id}: rerun this command with --request-id {request_id} --expect-revision {revision} {OUTCOME_RULE}"
    )
}

fn apply_rerun(request_id: &str, plan: &Path, plan_hash: &str) -> String {
    format!(
        "request id {request_id}: rerun apply with --plan {} --expect-plan-hash {plan_hash} {OUTCOME_RULE}",
        plan.display()
    )
}

/// Like [`send`], but a lost reply is `OutcomeUnknown` with the `rerun` that
/// tells whether the change was applied.
async fn send_apply(
    socket_path: &Path,
    command: IpcCommand,
    rerun: &str,
) -> Result<IpcResponse, OperatorRulesError> {
    match crate::ipc::socket_client::send_command(socket_path, &command).await {
        Ok(IpcResponse::OperatorRulesError { error }) => Err(error),
        Ok(response) => Ok(response),
        Err(error) if crate::ipc::socket_client::reply_lost(&error) => Err(
            OperatorRulesError::new(ErrorCode::OutcomeUnknown, format!("{error:#}; {rerun}")),
        ),
        Err(error) => Err(storage(error)),
    }
}

async fn activate_after_offline(
    receipt: &mut Receipt,
    request: BatchRequest,
    socket_path: &Path,
    quiet: bool,
) {
    if !receipt.changed || receipt.persistence != PersistenceState::Committed {
        return;
    }
    // The commit is known, so a lost reply leaves only the activation open:
    // no rerun text, which would also not fit an offline `apply --plan`.
    match ipc_replay(socket_path, request, None).await {
        Ok(Some(active)) => *receipt = active,
        Ok(None) => {
            receipt.activation.reload_outcome = Some("receipt_not_visible".into());
            if !quiet {
                eprintln!(
                    "committed change is pending activation; daemon could not correlate its receipt"
                );
            }
        }
        Err(error) => {
            receipt.activation.reload_outcome = Some("activation_unavailable".into());
            receipt
                .diagnostics
                .push(format!("activation request failed: {}", error.message));
            if !quiet {
                eprintln!(
                    "committed change is pending activation; daemon did not acknowledge it: {}",
                    error.message
                );
            }
        }
    }
}

fn local_actor(origin: &str) -> Actor {
    Actor {
        identity: format!("uid:{}", crate::ipc::socket_server::current_euid()),
        origin: origin.into(),
    }
}

fn new_request_id() -> String {
    use rand_core::{OsRng, RngCore};
    let mut bytes = [0_u8; 16];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

fn print_plan(plan: &Plan, json: bool) -> Result<(), OperatorRulesError> {
    if json {
        println!("{}", serde_json::to_string_pretty(plan).map_err(storage)?);
    } else {
        println!("plan {}", plan.plan_hash);
        println!("  changed: {}", plan.changed);
        println!("  operations: {}", plan.request.operations.len());
        println!("  affected profiles: {}", plan.impacted_profiles.len());
    }
    Ok(())
}

fn print_receipt(receipt: &Receipt, json: bool) -> Result<(), OperatorRulesError> {
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(receipt).map_err(storage)?
        );
    } else {
        println!("operation {}", receipt.operation_id);
        println!("  persistence: {:?}", receipt.persistence);
        println!("  activation: {}", receipt.activation.state);
        println!("  config revision: {}", receipt.config_revision);
    }
    Ok(())
}

fn print_value(value: &impl Serialize, json: bool) -> Result<(), OperatorRulesError> {
    if json {
        println!("{}", serde_json::to_string_pretty(value).map_err(storage)?);
    } else {
        println!("{}", serde_json::to_string(value).map_err(storage)?);
    }
    Ok(())
}

fn print_error(error: &OperatorRulesError, json: bool) -> anyhow::Result<()> {
    let error = &shown_error(error);
    if json {
        eprintln!("{}", serde_json::to_string(error)?);
    } else {
        eprintln!("{error}");
    }
    Ok(())
}

/// An offline command ran the service in this process, so the operator sees
/// the full config lock error that a remote client gets only as fixed text.
fn shown_error(error: &OperatorRulesError) -> OperatorRulesError {
    let mut shown = error.clone();
    if let Some(detail) = shown.detail.take() {
        shown.message = detail;
    }
    shown
}

fn receipt_exit(receipt: &Receipt) -> i32 {
    match (receipt.persistence, receipt.changed) {
        (PersistenceState::Committed, false) => EXIT_OK,
        (PersistenceState::Committed, true)
            if matches!(
                receipt.activation.state.as_str(),
                "applied" | "not_required"
            ) =>
        {
            EXIT_OK
        }
        (PersistenceState::Committed | PersistenceState::DurabilityUncertain, true) => {
            EXIT_COMMITTED_PENDING
        }
        (PersistenceState::Prepared | PersistenceState::Aborted, _) => EXIT_PRE_COMMIT,
        (PersistenceState::DurabilityUncertain, false) => EXIT_COMMITTED_PENDING,
    }
}

fn error_exit(error: &OperatorRulesError) -> i32 {
    match error.code {
        ErrorCode::UnsupportedContract
        | ErrorCode::InvalidRequest
        | ErrorCode::InvalidId
        | ErrorCode::InvalidRule
        | ErrorCode::SchemaUpgradeRequired
        | ErrorCode::BudgetExceeded
        | ErrorCode::ValidationFailed => EXIT_INPUT,
        ErrorCode::RevisionConflict
        | ErrorCode::RowConflict
        | ErrorCode::PlanConflict
        | ErrorCode::IdempotencyConflict
        | ErrorCode::StaleCursor
        | ErrorCode::AlreadyExists
        | ErrorCode::ListMounted => EXIT_CONFLICT,
        ErrorCode::PolicyOwnedByPrimary
        | ErrorCode::NotFound
        | ErrorCode::TransportLimitExceeded
        | ErrorCode::UnsafePath
        | ErrorCode::TreeChanged
        | ErrorCode::StorageUnavailable
        | ErrorCode::RecoveryRequired
        | ErrorCode::RecoveryConflict
        | ErrorCode::AdmissionRejected => EXIT_PRE_COMMIT,
        ErrorCode::OutcomeUnknown => EXIT_OUTCOME_UNKNOWN,
    }
}

fn unexpected(response: IpcResponse) -> OperatorRulesError {
    match response {
        IpcResponse::Error { message } => {
            OperatorRulesError::new(ErrorCode::StorageUnavailable, message)
        }
        other => OperatorRulesError::new(
            ErrorCode::UnsupportedContract,
            format!("unexpected daemon response: {other:?}"),
        ),
    }
}

fn storage(error: impl std::fmt::Display) -> OperatorRulesError {
    OperatorRulesError::new(ErrorCode::StorageUnavailable, error.to_string())
}

fn action_json(action: &CustomListAction) -> bool {
    match action {
        CustomListAction::List { json, .. }
        | CustomListAction::Show { json, .. }
        | CustomListAction::Rules { json, .. }
        | CustomListAction::Export { json, .. }
        | CustomListAction::Apply { json, .. }
        | CustomListAction::Operation { json, .. } => *json,
        CustomListAction::Create { mutation, .. }
        | CustomListAction::Set { mutation, .. }
        | CustomListAction::Add { mutation, .. }
        | CustomListAction::AddRule { mutation, .. }
        | CustomListAction::ReplaceRule { mutation, .. }
        | CustomListAction::RemoveRule { mutation, .. }
        | CustomListAction::Delete { mutation, .. }
        | CustomListAction::Plan { mutation, .. } => mutation.json,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn add_requires_exactly_one_direction() {
        for args in [
            vec!["warden", "custom-list", "add", "local", "ads.example"],
            vec![
                "warden",
                "custom-list",
                "add",
                "local",
                "ads.example",
                "--allow",
                "--deny",
            ],
        ] {
            assert!(crate::cli::Cli::try_parse_from(args).is_err());
        }
        assert!(crate::cli::Cli::try_parse_from([
            "warden",
            "custom-list",
            "add",
            "local",
            "ads.example",
            "--allow",
        ])
        .is_ok());
    }

    #[test]
    fn receipt_exit_codes_keep_commit_uncertainty_distinct() {
        let mut receipt = Receipt {
            contract_version: 1,
            operation_id: "operation".into(),
            request_id: "request".into(),
            changed: true,
            persistence: PersistenceState::Committed,
            config_revision: "revision".into(),
            operator_policy_hash: None,
            activation: crate::operator_rules::Activation {
                state: "pending".into(),
                correlation_id: None,
                reload_outcome: None,
                active_config_revision: None,
                active_policy_hash: None,
                daemon_instance_id: None,
                superseded_by: None,
            },
            replication: "unavailable".into(),
            audit: "intent_recorded".into(),
            diagnostics: vec![],
        };
        assert_eq!(receipt_exit(&receipt), 5);
        // A committed change is done once it is live or needs no activation;
        // every other state still owes the operator a check.
        for (state, code) in [
            ("applied", 0),
            ("not_required", 0),
            ("pending", 5),
            ("failed", 5),
            ("unknown", 5),
            ("superseded", 5),
        ] {
            receipt.activation.state = state.into();
            assert_eq!(receipt_exit(&receipt), code, "{state}");
        }
        receipt.activation.state = "applied".into();
        receipt.persistence = PersistenceState::DurabilityUncertain;
        assert_eq!(receipt_exit(&receipt), 5);
        receipt.persistence = PersistenceState::Committed;
        receipt.changed = false;
        assert_eq!(receipt_exit(&receipt), 0);
        receipt.persistence = PersistenceState::Aborted;
        assert_eq!(receipt_exit(&receipt), 4);
        // A lost apply reply is neither "before the commit" nor "committed".
        assert_eq!(
            error_exit(&OperatorRulesError::new(ErrorCode::OutcomeUnknown, "lost")),
            6
        );
        assert_eq!(
            error_exit(&OperatorRulesError::new(
                ErrorCode::StorageUnavailable,
                "down"
            )),
            4
        );
    }

    fn apply_command() -> IpcCommand {
        IpcCommand::OperatorRulesApply {
            plan_ref: "plan".into(),
            plan_hash: "hash".into(),
            request_id: "request".into(),
            token: Some("test".into()),
        }
    }

    #[tokio::test]
    async fn a_lost_apply_reply_exits_6_with_the_rerun_and_a_refused_connect_exits_4() {
        use tokio::io::AsyncBufReadExt;
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("apply.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut line = String::new();
            tokio::io::BufReader::new(stream)
                .read_line(&mut line)
                .await
                .unwrap();
        });
        let lost = send_apply(&socket, apply_command(), "RERUN")
            .await
            .unwrap_err();
        server.await.unwrap();
        assert_eq!(lost.code, ErrorCode::OutcomeUnknown);
        assert!(
            lost.message
                .starts_with("daemon closed connection without response; "),
            "{lost}"
        );
        assert!(lost.message.ends_with("; RERUN"), "{lost}");
        assert_eq!(error_exit(&lost), 6);

        let refused = send_apply(&dir.path().join("missing.sock"), apply_command(), "RERUN")
            .await
            .unwrap_err();
        assert_eq!(refused.code, ErrorCode::StorageUnavailable);
        assert!(!refused.message.contains("RERUN"), "{refused}");
        assert_eq!(error_exit(&refused), 4);
    }

    #[test]
    fn the_rerun_texts_give_the_request_id_and_the_flags_to_repeat() {
        let verb = verb_rerun("req-1", "rev-9");
        assert_eq!(
            verb,
            format!("request id req-1: rerun this command with --request-id req-1 --expect-revision rev-9 {OUTCOME_RULE}")
        );
        let apply = apply_rerun("req-2", Path::new("plans/mount.json"), "abc123");
        assert_eq!(
            apply,
            format!("request id req-2: rerun apply with --plan plans/mount.json --expect-plan-hash abc123 {OUTCOME_RULE}")
        );
        assert!(OUTCOME_RULE.starts_with("within 24 hours. "));
        assert!(OUTCOME_RULE.contains("Committed means applied"));
        assert!(OUTCOME_RULE.contains("Aborted receipt exits 4 and means not applied"));
        assert!(OUTCOME_RULE.ends_with("means not applied: plan again"));
    }

    #[tokio::test]
    async fn an_offline_command_shows_the_config_lock_detail() {
        let dir = tempfile::tempdir().unwrap();
        let lock = dir
            .path()
            .canonicalize()
            .unwrap()
            .join(crate::config::write_lock::WRITE_LOCK_FILE);
        std::os::unix::fs::symlink("/dev/null", &lock).unwrap();
        let error = operation(
            &"0".repeat(32),
            true,
            &dir.path().join("config.toml"),
            &dir.path().join("missing.sock"),
            false,
        )
        .await
        .unwrap_err();
        assert_eq!(error.code, ErrorCode::StorageUnavailable);
        assert!(!error.message.contains("unsafe config lock"), "{error}");
        let shown = shown_error(&error).to_string();
        assert!(shown.starts_with("StorageUnavailable: "), "{shown}");
        assert!(shown.contains("unsafe config lock"), "{shown}");
        assert!(shown.contains(&lock.display().to_string()), "{shown}");
        let json = serde_json::to_string(&shown_error(&error)).unwrap();
        assert!(json.contains("unsafe config lock"), "{json}");
    }

    #[test]
    fn invalid_id_is_an_input_error() {
        assert_eq!(
            error_exit(&OperatorRulesError::new(ErrorCode::InvalidId, "redacted")),
            2
        );
    }

    #[tokio::test]
    async fn a_lost_replay_reply_on_the_rerun_exits_6_and_a_refused_connect_exits_4() {
        use super::super::hr2_test_support::{env_home, seed_token_for_test};
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
        let dir = tempfile::tempdir().unwrap();
        let _env = env_home(dir.path()).await;
        seed_token_for_test(dir.path());
        let socket = dir.path().join("rerun.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        // The plan fails on the moved revision; the replay is read and the
        // connection closes without a reply.
        let server = tokio::spawn(async move {
            let mut commands = Vec::new();
            for reply in [true, false] {
                let (stream, _) = listener.accept().await.unwrap();
                let (reader, mut writer) = stream.into_split();
                let mut line = String::new();
                tokio::io::BufReader::new(reader)
                    .read_line(&mut line)
                    .await
                    .unwrap();
                commands.push(serde_json::from_str::<IpcCommand>(line.trim()).unwrap());
                if reply {
                    let error = OperatorRulesError::new(ErrorCode::RevisionConflict, "moved");
                    let mut body =
                        serde_json::to_string(&IpcResponse::OperatorRulesError { error }).unwrap();
                    body.push('\n');
                    writer.write_all(body.as_bytes()).await.unwrap();
                }
            }
            commands
        });
        let mutation = || OperatorMutationArgs {
            dry_run: false,
            expect_revision: Some("rev-9".into()),
            request_id: Some("req-1".into()),
            json: true,
        };
        let config = dir.path().join("config.toml");
        let lost = mutate(vec![], mutation(), false, &config, &socket)
            .await
            .unwrap_err();
        let commands = server.await.unwrap();
        assert!(matches!(commands[0], IpcCommand::OperatorRulesPlan { .. }));
        assert!(matches!(
            &commands[1],
            IpcCommand::OperatorRulesReplay { request, .. } if request.request_id == "req-1"
        ));
        assert_eq!(lost.code, ErrorCode::OutcomeUnknown);
        assert!(
            lost.message
                .starts_with("daemon closed connection without response; "),
            "{lost}"
        );
        assert!(
            lost.message
                .ends_with(&format!("; {}", verb_rerun("req-1", "rev-9"))),
            "{lost}"
        );
        assert_eq!(error_exit(&lost), 6);

        let refused = mutate(
            vec![],
            mutation(),
            false,
            &config,
            &dir.path().join("missing.sock"),
        )
        .await
        .unwrap_err();
        assert_eq!(refused.code, ErrorCode::StorageUnavailable);
        assert!(!refused.message.contains("--request-id"), "{refused}");
        assert_eq!(error_exit(&refused), 4);
    }

    #[tokio::test]
    async fn a_lost_activation_reply_after_an_offline_commit_gives_no_rerun() {
        use super::super::hr2_test_support::{env_home, seed_token_for_test};
        use tokio::io::AsyncBufReadExt;
        let dir = tempfile::tempdir().unwrap();
        let _env = env_home(dir.path()).await;
        seed_token_for_test(dir.path());
        let socket = dir.path().join("activate.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        // The daemon reads the activation replay and closes without a reply.
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut line = String::new();
            tokio::io::BufReader::new(stream)
                .read_line(&mut line)
                .await
                .unwrap();
            serde_json::from_str::<IpcCommand>(line.trim()).unwrap()
        });
        let mut receipt = Receipt {
            contract_version: CONTRACT_VERSION,
            operation_id: "operation".into(),
            request_id: "req-1".into(),
            changed: true,
            persistence: PersistenceState::Committed,
            config_revision: "rev-10".into(),
            operator_policy_hash: None,
            activation: crate::operator_rules::Activation {
                state: "pending".into(),
                correlation_id: None,
                reload_outcome: None,
                active_config_revision: None,
                active_policy_hash: None,
                daemon_instance_id: None,
                superseded_by: None,
            },
            replication: "not_configured".into(),
            audit: "intent_recorded".into(),
            diagnostics: vec![],
        };
        let request = BatchRequest {
            contract_version: CONTRACT_VERSION,
            request_id: "req-1".into(),
            expected_config_revision: "rev-9".into(),
            operations: vec![],
            expected_plan_hash: Some("hash".into()),
        };
        activate_after_offline(&mut receipt, request, &socket, true).await;
        let command = server.await.unwrap();
        assert!(matches!(
            &command,
            IpcCommand::OperatorRulesReplay { request, .. } if request.request_id == "req-1"
        ));
        assert_eq!(
            receipt.activation.reload_outcome.as_deref(),
            Some("activation_unavailable")
        );
        assert_eq!(receipt.diagnostics.len(), 1, "{:?}", receipt.diagnostics);
        let diagnostic = &receipt.diagnostics[0];
        assert!(
            diagnostic.starts_with(
                "activation request failed: daemon closed connection without response; "
            ),
            "{diagnostic}"
        );
        assert!(!diagnostic.contains("--request-id"), "{diagnostic}");
        assert!(!diagnostic.contains("--expect-plan-hash"), "{diagnostic}");
        assert_eq!(receipt_exit(&receipt), 5);
    }
}
