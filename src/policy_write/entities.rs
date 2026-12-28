//! Device and profile operations on the shared workspace. Each does the
//! document surgery of its IPC request and refuses what that request
//! refuses, with a typed code; the candidate tree is validated as a whole
//! when the plan stages.

use std::net::IpAddr;
use std::path::{Path, PathBuf};

use toml::map::Map;
use toml::Value;

use std::collections::{BTreeMap, BTreeSet};

use super::{
    row_matches, DeviceOp, GroupOp, LabelOp, ListSubscriptionOp, LocalDnsOp, PolicyOp, ProfileOp,
    RewriteOp, ScheduleOp, SubnetOp, UpstreamOp, Workspace,
};
use crate::cli::commands::blocklists::{allow_direction_gates, stage_remove};
use crate::cli::commands::groups::{
    device_not_defined, named_by_devices, profile_not_defined, target_of_schedules,
};
use crate::cli::commands::local_dns::format_local_records_profile_not_found;
use crate::cli::commands::local_dns::profile_scoped::ProfileNotFound;
use crate::cli::commands::rewrite::format_rewrite_profile_not_found;
use crate::cli::commands::target::{
    client_to_v1_value, create_profile, remove_id_keyed, remove_profile, slug_id, upsert_id_keyed,
    EntityClass,
};
use crate::config::policy_revision::PolicyMemberKind as Kind;
use crate::config::schema::blocklist::{Blocklist, ListPolicy};
use crate::config::schema::{BlockResponseV1, ConfigV5, LabelKind};
use crate::config::settings::{EcsMode, UpstreamMode};
use crate::ipc::errors::IpcError;
use crate::ipc::protocol::{DevicePatch, ListPolicyPatch, ProfileUpdatePatch};
use crate::lists::catalog::Catalog;
use crate::operator_rules::{ErrorCode, OperatorRulesError as Error};

impl DeviceOp {
    /// Applies the request to the document that holds the device. An add
    /// goes to `devices.d/<id>.toml` when the tree has a `devices.d`
    /// member, else to the master.
    pub(crate) fn stage(&self, workspace: &mut Workspace) -> Result<(), Error> {
        let key = EntityClass::Devices.toml_key();
        match self {
            Self::Add(client) => {
                let id = device_id(&client.name)?;
                if holder(workspace, EntityClass::Devices, &id).is_some() {
                    return Err(refuse(
                        ErrorCode::AlreadyExists,
                        IpcError::DuplicateDeviceName {
                            name: client.name.clone(),
                        },
                    ));
                }
                let ip_taken = workspace.docs.values().any(|(_, doc)| {
                    rows(doc, key).any(|row| {
                        row.get("ip")
                            .and_then(Value::as_str)
                            .and_then(|ip| ip.parse::<IpAddr>().ok())
                            == Some(client.ip)
                    })
                });
                if ip_taken {
                    return Err(refuse(
                        ErrorCode::AlreadyExists,
                        IpcError::DuplicateDeviceIp {
                            ip: client.ip.to_string(),
                        },
                    ));
                }
                // Checked before the validator, whose duplicate refusal
                // quotes the MAC and the device that holds it: a promote
                // reads the MAC from the network, so the caller may not
                // know either.
                let wanted: Vec<String> = client
                    .mac
                    .iter()
                    .chain(&client.mac_aliases)
                    .map(|mac| mac.to_ascii_uppercase())
                    .collect();
                let mac_taken = workspace.docs.values().any(|(_, doc)| {
                    rows(doc, key).any(|row| {
                        let mac = row.get("mac").and_then(Value::as_str);
                        let aliases = row.get("mac_aliases").and_then(Value::as_array);
                        let aliases = aliases.into_iter().flatten().filter_map(Value::as_str);
                        mac.into_iter()
                            .chain(aliases)
                            .any(|mac| wanted.contains(&mac.to_ascii_uppercase()))
                    })
                });
                if mac_taken {
                    return Err(Error::new(
                        ErrorCode::AlreadyExists,
                        "the address answers with a MAC another device already has; ask the \
                         operator",
                    ));
                }
                if !client.profile.is_empty()
                    && holder(workspace, EntityClass::Profiles, &client.profile).is_none()
                {
                    return Err(refuse(
                        ErrorCode::NotFound,
                        IpcError::ProfileNotFound {
                            id: client.profile.clone(),
                        },
                    ));
                }
                // shortcut: an empty `devices.d` directory is invisible here, so the
                // device lands in the master where the IPC request would use the
                // directory; upgrade when the snapshot records include directories.
                let path = if workspace.docs.keys().any(|p| p.starts_with("devices.d")) {
                    let path = Path::new("devices.d").join(format!("{id}.toml"));
                    workspace
                        .docs
                        .entry(path.clone())
                        .or_insert_with(|| (Kind::Include, Value::Table(Map::new())));
                    path
                } else {
                    workspace.master().to_path_buf()
                };
                let row = client_to_v1_value(client, &id);
                upsert_id_keyed(doc_mut(workspace, &path), key, &id, row).map_err(stage_failed)?;
            }
            Self::Update { name, patch } => {
                let id = device_id(name)?;
                let path = holder(workspace, EntityClass::Devices, &id)
                    .ok_or_else(|| device_not_found(name))?;
                let row = rows_mut(doc_mut(workspace, &path), key)
                    .find(|row| row.get("id").and_then(Value::as_str) == Some(id.as_str()))
                    .and_then(Value::as_table_mut)
                    .ok_or_else(|| device_not_found(name))?;
                apply_device_patch(row, patch);
            }
            Self::Groups {
                name,
                join,
                leave,
                now: _,
            } => {
                let id = device_id(name)?;
                let path = holder(workspace, EntityClass::Devices, &id)
                    .ok_or_else(|| device_not_found(name))?;
                let row = rows_mut(doc_mut(workspace, &path), key)
                    .find(|row| row.get("id").and_then(Value::as_str) == Some(id.as_str()))
                    .and_then(Value::as_table_mut)
                    .ok_or_else(|| device_not_found(name))?;
                let mut groups: Vec<String> = row
                    .get("groups")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect();
                if let Some(group) = leave.iter().find(|group| !groups.contains(group)) {
                    return Err(Error::new(
                        ErrorCode::InvalidRequest,
                        format!(
                            "device \"{name}\" does not name group \"{group}\" in its own groups \
                             field, so it cannot leave it there. A group that lists the device in \
                             its devices field drops it with a group set."
                        ),
                    ));
                }
                groups.retain(|group| !leave.contains(group));
                for group in join {
                    if !groups.contains(group) {
                        groups.push(group.clone());
                    }
                }
                list_or_clear(row, "groups", &Some(groups));
            }
            Self::Remove { name } => {
                let id = device_id(name)?;
                let path = holder(workspace, EntityClass::Devices, &id)
                    .ok_or_else(|| device_not_found(name))?;
                remove_id_keyed(doc_mut(workspace, &path), key, &id).map_err(stage_failed)?;
            }
        }
        Ok(())
    }
}

impl ProfileOp {
    /// Applies the request to the document that holds the profile; a new
    /// profile goes to the master.
    pub(crate) fn stage(&self, workspace: &mut Workspace) -> Result<(), Error> {
        match self {
            Self::Create { id, display_name } => {
                if holder(workspace, EntityClass::Profiles, id).is_some() {
                    return Err(refuse(
                        ErrorCode::AlreadyExists,
                        IpcError::DuplicateProfileId { id: id.clone() },
                    ));
                }
                let mut entry = Map::new();
                entry.insert("display_name".into(), Value::String(display_name.clone()));
                let master = workspace.master().to_path_buf();
                create_profile(doc_mut(workspace, &master), id, Value::Table(entry))
                    .map_err(stage_failed)?;
            }
            Self::Update { id, patch } => {
                let path = holder(workspace, EntityClass::Profiles, id)
                    .ok_or_else(|| profile_not_found(id))?;
                if let Some(lists) = &patch.lists {
                    check_list_policy(workspace, id, lists)?;
                }
                let entry = doc_mut(workspace, &path)
                    .get_mut(EntityClass::Profiles.toml_key())
                    .and_then(|profiles| profiles.get_mut(id))
                    .and_then(Value::as_table_mut)
                    .ok_or_else(|| profile_not_found(id))?;
                apply_profile_patch(entry, patch);
            }
            Self::Delete { id } => {
                let path = holder(workspace, EntityClass::Profiles, id)
                    .ok_or_else(|| profile_not_found(id))?;
                remove_profile(doc_mut(workspace, &path), id).map_err(stage_failed)?;
            }
        }
        Ok(())
    }
}

impl PolicyOp {
    /// Stages an operation other than a custom list one on `workspace`.
    pub(crate) fn stage_entity(&self, workspace: &mut Workspace) -> Result<(), Error> {
        match self {
            Self::Group(op) => op.stage_in(workspace),
            Self::Label(op) => op.stage_in(workspace),
            Self::Device(op) => op.stage(workspace),
            Self::Profile(op) => op.stage(workspace),
            Self::Tracking(patch) => patch.stage(workspace),
            Self::LocalDns(op) => {
                let (LocalDnsOp::Add { profile, .. } | LocalDnsOp::Remove { profile, .. }) = op;
                let path = match profile {
                    None => workspace.master().to_path_buf(),
                    Some(id) => {
                        profile_holder(workspace, id, format_local_records_profile_not_found)?
                    }
                };
                // An add of a record already there, or a remove of none, changes nothing.
                op.stage(doc_mut(workspace, &path)).map_err(stage_refused)?;
                Ok(())
            }
            Self::Rewrite(op) => {
                let (RewriteOp::Add { profile, .. } | RewriteOp::Remove { profile, .. }) = op;
                let path = profile_holder(workspace, profile, format_rewrite_profile_not_found)?;
                // An add of a rule already there, or a remove of none, changes nothing.
                op.stage(doc_mut(workspace, &path)).map_err(stage_refused)?;
                Ok(())
            }
            Self::Security(op) => {
                let path = workspace.master().to_path_buf();
                // A key at its value, or a domain exempt or not as asked, changes nothing.
                op.stage(doc_mut(workspace, &path)).map_err(stage_refused)?;
                Ok(())
            }
            Self::Subnet(op) => op.stage_in(workspace),
            Self::Schedule(op) => op.stage_in(workspace),
            Self::ListSubscription(op) => op.stage_in(workspace),
            Self::Upstream(op) => op.stage_in(workspace),
            // The plan stages these with their packs, never here.
            Self::CustomList(_) => Err(Error::new(
                ErrorCode::InvalidRequest,
                "custom list operations stage with their packs",
            )),
        }
    }
}

/// The words of the refusal of an unsubscription that leaves a
/// `[lists].sources` entry naming the list, which an agent reads in its own
/// words.
pub(crate) const SOURCES_FORM_KEPT: &str = "is also in the older `[lists].sources` form";

impl ListSubscriptionOp {
    /// Applies the operation to the candidate tree. A subscription writes
    /// the row of `lists add` where `blocklist add` puts it, checked against
    /// every row and `[lists].sources` entry of the tree. An unsubscription
    /// removes the row as `blocklist remove` does, its profile overrides
    /// included, clears the `[lists].sources` entries `lists remove` clears,
    /// and refuses one it leaves. A catalog id resolves through the
    /// built-in catalog, as `lists add` resolves it.
    fn stage_in(&self, workspace: &mut Workspace) -> Result<(), Error> {
        let class = EntityClass::Blocklists;
        let lists = workspace
            .docs
            .values()
            .flat_map(|(_, doc)| rows(doc, class.toml_key()))
            .map(|row| row.clone().try_into::<Blocklist>().map_err(stage_failed))
            .collect::<Result<Vec<_>, _>>()?;
        let catalog = Catalog::fallback();
        let source = match self {
            Self::Subscribe { source } => {
                // A list already subscribed changes nothing, whatever the
                // target: `lists add` checks that before it picks one.
                let row = Self::new_subscription(source, &lists, &sources(workspace), &catalog)
                    .map_err(stage_refused)?;
                if let Some((id, row)) = row {
                    let path = add_target(workspace, class)?;
                    let doc = doc_mut(workspace, &path);
                    upsert_id_keyed(doc, class.toml_key(), &id, Value::Table(row))
                        .map_err(stage_failed)?;
                }
                return Ok(());
            }
            Self::Unsubscribe { source } => source,
        };
        let row = Self::subscribed(source, &lists, &catalog);
        let master = workspace.master().to_path_buf();
        Self::remove_from_sources(doc_mut(workspace, &master), source, &catalog)
            .map_err(stage_refused)?;
        if Self::in_sources(source, row, &sources(workspace), &catalog) {
            return Err(Error::new(
                ErrorCode::InvalidRequest,
                format!(
                    "\"{source}\" {SOURCES_FORM_KEPT}, in an entry `warden lists remove` does not \
                     clear (another spelling, or a file the config includes). Remove that entry \
                     from the file that holds it — nothing written"
                ),
            ));
        }
        // An unsubscription of a list that is not subscribed changes nothing.
        let Some(id) = row.map(|row| row.id.to_string()) else {
            return Ok(());
        };
        let target = holder(workspace, class, &id)
            .ok_or_else(|| stage_failed(format!("blocklist \"{id}\" has no member")))?;
        let profiles = EntityClass::Profiles;
        let overriding: BTreeSet<&String> = workspace
            .docs
            .values()
            .filter_map(|(_, doc)| doc.get(profiles.toml_key())?.as_table())
            .flatten()
            .filter(|(_, entry)| {
                let lists = entry.get("lists").and_then(Value::as_table);
                lists.is_some_and(|lists| lists.contains_key(&id))
            })
            .map(|(profile, _)| profile)
            .collect();
        let overrides: Vec<(String, PathBuf)> = overriding
            .into_iter()
            .filter_map(|profile| Some((profile.clone(), holder(workspace, profiles, profile)?)))
            .collect();
        let mut docs: BTreeMap<&Path, &mut Value> = workspace
            .docs
            .iter_mut()
            .map(|(path, (_, doc))| (path.as_path(), doc))
            .collect();
        stage_remove(&mut docs, &id, &target, &overrides).map_err(stage_refused)?;
        Ok(())
    }
}

/// Every `[lists].sources` entry of the tree, in any member.
fn sources(workspace: &Workspace) -> Vec<String> {
    workspace
        .docs
        .values()
        .filter_map(|(_, doc)| doc.get("lists")?.get("sources")?.as_array())
        .flatten()
        .filter_map(|source| source.as_str().map(str::to_owned))
        .collect()
}

impl GroupOp {
    /// Applies the operation to the document that holds the group; a new
    /// group goes where the CLI verb puts it.
    fn stage_in(&self, workspace: &mut Workspace) -> Result<(), Error> {
        let class = EntityClass::Groups;
        let path = match self {
            Self::Add { id, .. } => {
                if holder(workspace, class, id).is_some() {
                    return Err(Error::new(
                        ErrorCode::AlreadyExists,
                        format!("group \"{id}\" already exists"),
                    ));
                }
                add_target(workspace, class)?
            }
            Self::Set { id, .. } | Self::Remove { id } => holder(workspace, class, id)
                .ok_or_else(|| Error::new(ErrorCode::NotFound, format!("group not found: {id}")))?,
        };
        let staged = self
            .stage(doc_mut(workspace, &path))
            .map_err(|error| Error::new(ErrorCode::InvalidRequest, format!("{error:#}")))?;
        debug_assert!(staged, "the holder check decides an add, set or remove");
        Ok(())
    }
}

impl SubnetOp {
    /// Applies the operation to the document that holds the subnet; a new
    /// subnet goes where the CLI verb puts it. A remove of a subnet that is
    /// not there changes nothing, as the CLI verb does.
    fn stage_in(&self, workspace: &mut Workspace) -> Result<(), Error> {
        let class = EntityClass::Subnets;
        let (Self::Add { id, .. } | Self::Set { id, .. } | Self::Remove { id }) = self;
        let path = match (self, holder(workspace, class, id)) {
            (Self::Add { .. }, Some(_)) => {
                return Err(Error::new(
                    ErrorCode::AlreadyExists,
                    format!("subnet \"{id}\" already exists"),
                ));
            }
            (_, Some(path)) => path,
            // The CLI verbs fall back to the add target, so an ambiguous
            // one refuses a set or remove too.
            (_, None) => add_target(workspace, class)?,
        };
        let staged = self
            .stage(doc_mut(workspace, &path))
            .map_err(stage_refused)?;
        match self {
            Self::Set { .. } if !staged => Err(Error::new(
                ErrorCode::NotFound,
                format!("subnet \"{id}\" not found"),
            )),
            _ => Ok(()),
        }
    }
}

impl ScheduleOp {
    /// Applies the operation to the document that holds the schedule; a new
    /// schedule goes where `warden device quiet` puts it without `--into`.
    fn stage_in(&self, workspace: &mut Workspace) -> Result<(), Error> {
        let class = EntityClass::Schedules;
        let (Self::Add { id, .. } | Self::Set { id, .. } | Self::Remove { id }) = self;
        let path = match (self, holder(workspace, class, id)) {
            (Self::Add { .. }, Some(_)) => {
                return Err(Error::new(
                    ErrorCode::AlreadyExists,
                    format!("schedule \"{id}\" already exists"),
                ));
            }
            (Self::Add { .. }, None) => add_target(workspace, class)?,
            (_, Some(path)) => path,
            // An agent cannot run the CLI, so the refusal names no command.
            (_, None) => {
                return Err(Error::new(
                    ErrorCode::NotFound,
                    format!("no schedule has the id \"{id}\""),
                ));
            }
        };
        let staged = self
            .stage(doc_mut(workspace, &path))
            .map_err(stage_refused)?;
        debug_assert!(staged, "the holder check decides an add, set or remove");
        Ok(())
    }
}

impl LabelOp {
    /// Applies the operation to the document that holds the `(kind, id)`
    /// pair; a new label goes where the CLI verb puts it.
    fn stage_in(&self, workspace: &mut Workspace) -> Result<(), Error> {
        let (Self::Add { id, kind, .. } | Self::Set { id, kind, .. } | Self::Remove { id, kind }) =
            self;
        let held = label_holder(workspace, *kind, id);
        let path = match (self, held) {
            (Self::Add { .. }, Some(_)) => {
                return Err(Error::new(
                    ErrorCode::AlreadyExists,
                    format!("label \"{id}\" already exists with kind \"{kind}\""),
                ));
            }
            (Self::Add { .. }, None) => add_target(workspace, EntityClass::Labels)?,
            (_, Some(path)) => path,
            (_, None) => {
                return Err(Error::new(
                    ErrorCode::NotFound,
                    format!("label not found: {id} (kind {kind})"),
                ));
            }
        };
        let staged = self
            .stage(doc_mut(workspace, &path))
            .map_err(|error| Error::new(ErrorCode::InvalidRequest, format!("{error:#}")))?;
        debug_assert!(staged, "the holder check decides an add, set or remove");
        Ok(())
    }
}

/// Runs the reference checks of the CLI group, label and subnet verbs on
/// the candidate tree, once every operation of a plan is staged: a plan may
/// clear a reference and drop what it names in either order. A group
/// delete is also refused while the group's own devices array names a
/// device, which the CLI verb does not check, and a profile delete while
/// anything names the profile. Every delete is checked, also when a later
/// operation creates the id again: that replaces the object, and what uses
/// it would use the new one.
pub(crate) fn check_references(ops: &[PolicyOp], workspace: &Workspace) -> Result<(), Error> {
    let all_rows = |class: EntityClass| {
        workspace
            .docs
            .values()
            .flat_map(move |(_, doc)| rows(doc, class.toml_key()))
    };
    let row_id = |row: &Value| {
        row.get("id")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string()
    };
    for op in ops {
        match op {
            PolicyOp::Group(GroupOp::Add {
                profile, devices, ..
            }) => {
                if holder(workspace, EntityClass::Profiles, profile).is_none() {
                    return Err(Error::new(
                        ErrorCode::NotFound,
                        profile_not_defined(profile),
                    ));
                }
                if let Some(device) = devices
                    .iter()
                    .find(|device| holder(workspace, EntityClass::Devices, device).is_none())
                {
                    return Err(Error::new(ErrorCode::NotFound, device_not_defined(device)));
                }
            }
            PolicyOp::Subnet(SubnetOp::Add { profile, .. })
                if holder(workspace, EntityClass::Profiles, profile).is_none() =>
            {
                return Err(Error::new(
                    ErrorCode::NotFound,
                    format!(
                        "profile \"{profile}\" is not defined. Create it first with \
                         `warden profile add {profile} ...`."
                    ),
                ));
            }
            PolicyOp::Group(GroupOp::Remove { id }) => {
                let devices: Vec<_> = all_rows(EntityClass::Devices)
                    .filter(|row| holds(row, "groups", id))
                    .map(row_id)
                    .collect();
                if !devices.is_empty() {
                    return Err(Error::new(
                        ErrorCode::ValidationFailed,
                        named_by_devices(id, &devices),
                    ));
                }
                let schedules: Vec<_> = all_rows(EntityClass::Schedules)
                    .filter(|row| {
                        row.get("target_type").and_then(Value::as_str) == Some("group")
                            && row.get("target_id").and_then(Value::as_str) == Some(id.as_str())
                    })
                    .map(row_id)
                    .collect();
                if !schedules.is_empty() {
                    return Err(Error::new(
                        ErrorCode::ValidationFailed,
                        target_of_schedules(id, &schedules),
                    ));
                }
                // The members are read from the snapshot, as a group added
                // again may list others; a member the plan deletes too does not
                // count.
                let mut members: Vec<_> = workspace
                    .before()
                    .values()
                    .flat_map(|(_, doc)| rows(doc, EntityClass::Groups.toml_key()))
                    .filter(|group| group.get("id").and_then(Value::as_str) == Some(id.as_str()))
                    .flat_map(|group| rows(group, "devices"))
                    .filter_map(Value::as_str)
                    .filter(|device| holder(workspace, EntityClass::Devices, device).is_some())
                    .collect();
                // A loaded array may list one id twice: name it once.
                members.sort_unstable();
                members.dedup();
                if !members.is_empty() {
                    return Err(Error::new(
                        ErrorCode::ValidationFailed,
                        format!(
                            "group \"{id}\" still lists device(s) in its devices field: {}. \
                             Apply a plan that empties its devices (a group set with no \
                             devices) first, then remove the group in a new plan.",
                            members.join(", ")
                        ),
                    ));
                }
            }
            PolicyOp::Profile(ProfileOp::Delete { id }) => check_profile_unused(workspace, id)?,
            PolicyOp::Label(LabelOp::Remove { id, kind }) => {
                // A device names a label by its id or its display name: the
                // one before the plan, or one the plan gives it on the way.
                let mut names: BTreeSet<&str> = workspace
                    .before()
                    .values()
                    .chain(workspace.docs.values())
                    .flat_map(|(_, doc)| rows(doc, EntityClass::Labels.toml_key()))
                    .filter(|row| row_matches(row, *kind, id))
                    .filter_map(|row| row.get("display_name").and_then(Value::as_str))
                    .collect();
                names.insert(id);
                names.extend(ops.iter().filter_map(|op| match op {
                    PolicyOp::Label(LabelOp::Set {
                        id: named,
                        kind: of,
                        field,
                        value,
                    }) if named == id && of == kind && field == "display_name" => {
                        Some(value.as_str())
                    }
                    PolicyOp::Label(LabelOp::Add {
                        id: named,
                        kind: of,
                        display_name: Some(name),
                        ..
                    }) if named == id && of == kind => Some(name.as_str()),
                    _ => None,
                }));
                let field = kind.device_field();
                let refs: Vec<_> = all_rows(EntityClass::Devices)
                    .filter(|row| {
                        row.get(field)
                            .and_then(Value::as_str)
                            .is_some_and(|value| names.contains(value))
                    })
                    .map(|row| format!("device {}.{field}", row_id(row)))
                    .collect();
                if !refs.is_empty() {
                    return Err(Error::new(
                        ErrorCode::ValidationFailed,
                        format!(
                            "label \"{id}\" (kind {kind}) is still used by {}. Change or clear \
                             those values first — warden will not rewrite them for you.",
                            crate::cli::commands::labels::elide(&refs)
                        ),
                    ));
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// Refuses the delete of profile `id` while a device, group, subnet or
/// schedule names it, or `[server].default_profile` does. A reference
/// before the plan counts while its object stays, so a plan that moves the
/// last device off the profile cannot delete it too: the move is a plan of
/// its own, which its reader sees before the profile goes. No plan
/// operation changes `[server].default_profile`, so the text sends that one
/// to the operator.
fn check_profile_unused(workspace: &Workspace, id: &str) -> Result<(), Error> {
    let classes = [
        (EntityClass::Devices, "device(s)"),
        (EntityClass::Groups, "group(s)"),
        (EntityClass::Subnets, "subnet(s)"),
        (EntityClass::Schedules, "schedule(s)"),
    ];
    let mut uses = Vec::new();
    for (class, name) in classes {
        let users = |docs: &BTreeMap<PathBuf, (Kind, Value)>| -> Vec<String> {
            docs.values()
                .flat_map(|(_, doc)| rows(doc, class.toml_key()))
                .filter(|row| row.get("profile").and_then(Value::as_str) == Some(id))
                .filter_map(|row| row.get("id").and_then(Value::as_str))
                .map(str::to_owned)
                .collect()
        };
        let mut ids = users(&workspace.docs);
        let stayed = users(workspace.before())
            .into_iter()
            .filter(|user| holder(workspace, class, user).is_some());
        ids.extend(stayed);
        ids.sort_unstable();
        ids.dedup();
        if !ids.is_empty() {
            uses.push(format!(
                "{name} {}",
                crate::cli::commands::labels::elide(&ids)
            ));
        }
    }
    let default = |docs: &BTreeMap<PathBuf, (Kind, Value)>| {
        docs.values().any(|(_, doc)| {
            let server = doc.get("server");
            server.and_then(|server| server.get("default_profile")?.as_str()) == Some(id)
        })
    };
    let operator = "Only the operator can change [server].default_profile, by editing the \
                    config; once it names another profile, delete this one.";
    let is_default = default(&workspace.docs) || default(workspace.before());
    let next = match (uses.is_empty(), is_default) {
        (true, false) => return Ok(()),
        (false, false) => "Move each of them to another profile in a separate plan first, then \
                           delete the profile."
            .to_owned(),
        (true, true) => operator.to_owned(),
        (false, true) => format!(
            "Move each device, group, subnet or schedule that uses it to another profile in a \
             separate plan first. {operator}"
        ),
    };
    if is_default {
        uses.push("it is the default profile ([server].default_profile)".to_owned());
    }
    Err(Error::new(
        ErrorCode::ValidationFailed,
        format!("profile \"{id}\" is in use: {}. {next}", uses.join("; ")),
    ))
}

/// `ops`, each change of a device's groups showing the groups the device
/// is in on `after`, the tree with the plan staged: the ones its own
/// groups field names and the ones whose devices field lists it.
pub(crate) fn with_groups_now(ops: &[PolicyOp], after: &ConfigV5) -> Vec<PolicyOp> {
    let mut ops = ops.to_vec();
    for op in &mut ops {
        if let PolicyOp::Device(DeviceOp::Groups { name, now, .. }) = op {
            let device = device_id(name)
                .ok()
                .and_then(|id| after.devices.iter().find(|device| device.id.as_str() == id));
            *now = device.map(|device| {
                let groups = after.groups.iter().filter(|group| {
                    device.groups.contains(&group.id) || group.devices.contains(&device.id)
                });
                let ids: BTreeSet<String> = groups.map(|group| group.id.to_string()).collect();
                ids.into_iter().collect()
            });
        }
    }
    ops
}

/// The warning for each device that an operation of `ops` adds or gives a
/// profile, groups or the opt-out, when `after` leaves it with an address
/// and no MAC under `enforce_device_mac`: the resolver then ignores all
/// three. The test is the one `is_ip_only_under_enforcement` runs on a
/// loaded device, and the warning the one an agent reads.
pub(crate) fn ip_only_warnings(ops: &[PolicyOp], after: &ConfigV5) -> Vec<String> {
    if !after.server.enforce_device_mac {
        return Vec::new();
    }
    let named: BTreeSet<String> = ops
        .iter()
        .filter_map(|op| match op {
            PolicyOp::Device(DeviceOp::Add(client)) => Some(&client.name),
            PolicyOp::Device(DeviceOp::Update { name, patch })
                if patch.profile.is_some()
                    || patch.groups.is_some()
                    || patch.unfiltered.is_some() =>
            {
                Some(name)
            }
            PolicyOp::Device(DeviceOp::Groups { name, .. }) => Some(name),
            _ => None,
        })
        .filter_map(|name| device_id(name).ok())
        .collect();
    after
        .devices
        .iter()
        .filter(|device| named.contains(device.id.as_str()))
        .filter(|device| {
            device.ip.is_some() && device.mac.is_none() && device.mac_aliases.is_empty()
        })
        .map(|device| ip_only_warning(device.id.as_str()))
        .collect()
}

/// The warning of [`ip_only_warnings`]. An agent reads it, and only the
/// operator can pin a MAC, so it names no command; the CLI prints its own.
fn ip_only_warning(id: &str) -> String {
    format!(
        "device \"{id}\" has no MAC pin, so under enforce_device_mac its profile, groups and \
         opt-out are ignored; ask the operator to pin its MAC"
    )
}

/// The warnings of the node-wide settings an operation of `ops` changes,
/// each said once. They name no device, so they cannot sit in the impact.
/// On a cluster `primary` the lines of the settings that replicate say the
/// change reaches every secondary, and a subnet or schedule change, which
/// warns of nothing elsewhere, gets a line, as does a doq upstream, which a
/// secondary built without DNS-over-QUIC cannot load. The text names no
/// node, so it stays the same for a plan and for its approval.
pub(crate) fn setting_warnings(ops: &[PolicyOp], primary: bool) -> Vec<String> {
    let reach = if primary {
        "; it reaches every secondary of this cluster at the next sync"
    } else {
        ""
    };
    let mut lines: Vec<String> = Vec::new();
    for op in ops {
        let line = match op {
            PolicyOp::LocalDns(LocalDnsOp::Add {
                domain,
                profile: Some(profile),
                match_subdomains,
                ..
            }) => {
                let under = if *match_subdomains {
                    " and every name under it"
                } else {
                    ""
                };
                Some(format!(
                    "local DNS \"{domain}\": the record answers the clients of profile \
                     \"{profile}\" before any blocklist, so a list that blocks \"{domain}\"{under} \
                     no longer blocks it for them{reach}"
                ))
            }
            PolicyOp::Security(_) => Some(format!(
                "security settings apply to every client of this node{reach}"
            )),
            PolicyOp::Tracking(_) => Some(
                "log and tracking settings change what Warden records for every client; with \
                 the query log off, the operator has less to audit later"
                    .into(),
            ),
            PolicyOp::Subnet(_) if primary => Some(format!(
                "subnet changes apply to the clients in their ranges{reach}"
            )),
            PolicyOp::Schedule(_) if primary => Some(format!(
                "schedule changes apply to their target devices{reach}"
            )),
            PolicyOp::Upstream(UpstreamOp::Set {
                mode: UpstreamMode::Doq,
                servers: _,
            }) if primary => Some(
                "an upstream in mode doq reaches every secondary of this cluster at the next \
                 sync, so every secondary must be built with DNS-over-QUIC"
                    .into(),
            ),
            _ => None,
        };
        if let Some(line) = line.filter(|line| !lines.contains(line)) {
            lines.push(line);
        }
    }
    lines
}

/// What the entity operations of a plan impact: the profiles they add,
/// change or remove, and those that inherit a list row they add, change or
/// remove, then the devices, groups, subnets and schedules they add, change
/// or remove, with the devices of those groups and the target of those
/// schedules.
pub(crate) fn entity_impact(workspace: &Workspace) -> (BTreeSet<String>, BTreeSet<String>) {
    let mut recipients = BTreeSet::new();
    // A group and its devices: the ones its own list names and the ones
    // whose groups field names it, read on both sides of the plan.
    let add_group = |id: &str, recipients: &mut BTreeSet<String>| {
        for (_, doc) in workspace.before().values().chain(workspace.docs.values()) {
            for group in rows(doc, EntityClass::Groups.toml_key()) {
                if group.get("id").and_then(Value::as_str) == Some(id) {
                    let members = group.get("devices").and_then(Value::as_array);
                    for device in members.into_iter().flatten().filter_map(Value::as_str) {
                        recipients.insert(format!("device:{device}"));
                    }
                }
            }
            for device in rows(doc, EntityClass::Devices.toml_key()) {
                if holds(device, "groups", id) {
                    if let Some(device) = device.get("id").and_then(Value::as_str) {
                        recipients.insert(format!("device:{device}"));
                    }
                }
            }
        }
        recipients.insert(format!("group:{id}"));
    };
    for id in changed_ids(workspace, EntityClass::Devices) {
        recipients.insert(format!("device:{id}"));
    }
    for id in changed_ids(workspace, EntityClass::Groups) {
        add_group(&id, &mut recipients);
    }
    for id in changed_ids(workspace, EntityClass::Subnets) {
        recipients.insert(format!("subnet:{id}"));
    }
    // A removed schedule is only in the snapshot, a retargeted one names
    // two targets: both sides are read.
    for id in changed_ids(workspace, EntityClass::Schedules) {
        for (_, doc) in workspace.before().values().chain(workspace.docs.values()) {
            for row in rows(doc, EntityClass::Schedules.toml_key()) {
                if row.get("id").and_then(Value::as_str) != Some(id.as_str()) {
                    continue;
                }
                let target = row.get("target_id").and_then(Value::as_str);
                match (row.get("target_type").and_then(Value::as_str), target) {
                    (Some("device"), Some(target)) => {
                        recipients.insert(format!("device:{target}"));
                    }
                    (Some("group"), Some(target)) => add_group(target, &mut recipients),
                    _ => {}
                }
            }
        }
        recipients.insert(format!("schedule:{id}"));
    }
    let mut profiles = changed_ids(workspace, EntityClass::Profiles);
    // A profile that sets no direction for a list takes the row's own, so a
    // row added, changed or removed changes what it filters. The profiles
    // are read on the side of the plan that holds the row.
    let key = EntityClass::Blocklists.toml_key();
    for id in changed_ids(workspace, EntityClass::Blocklists) {
        let holds_row = |docs: &BTreeMap<PathBuf, (Kind, Value)>| {
            docs.values().any(|(_, doc)| {
                rows(doc, key).any(|row| row.get("id").and_then(Value::as_str) == Some(id.as_str()))
            })
        };
        let docs = if holds_row(&workspace.docs) {
            &workspace.docs
        } else {
            workspace.before()
        };
        for (_, doc) in docs.values() {
            let all = doc
                .get(EntityClass::Profiles.toml_key())
                .and_then(Value::as_table);
            for (profile, entry) in all.into_iter().flatten() {
                let lists = entry.get("lists").and_then(Value::as_table);
                if !lists.is_some_and(|lists| lists.contains_key(&id)) {
                    profiles.insert(profile.clone());
                }
            }
        }
    }
    (profiles, recipients)
}

/// The ids of the rows of `class` that differ between the snapshot and the
/// candidate, added and removed rows included.
fn changed_ids(workspace: &Workspace, class: EntityClass) -> BTreeSet<String> {
    let index = |docs: &BTreeMap<PathBuf, (Kind, Value)>| {
        let mut index = BTreeMap::new();
        for (_, doc) in docs.values() {
            match doc.get(class.toml_key()) {
                Some(Value::Array(rows)) => {
                    for row in rows {
                        if let Some(id) = row.get("id").and_then(Value::as_str) {
                            index.insert(id.to_string(), row.clone());
                        }
                    }
                }
                Some(Value::Table(map)) => {
                    index.extend(map.iter().map(|(id, row)| (id.clone(), row.clone())));
                }
                _ => {}
            }
        }
        index
    };
    let (before, after) = (index(workspace.before()), index(&workspace.docs));
    before
        .keys()
        .chain(after.keys())
        .filter(|id| before.get(*id) != after.get(*id))
        .cloned()
        .collect()
}

/// Whether the string array `key` of `row` holds `id`.
fn holds(row: &Value, key: &str, id: &str) -> bool {
    row.get(key)
        .and_then(Value::as_array)
        .is_some_and(|items| items.iter().any(|item| item.as_str() == Some(id)))
}

/// The document that holds the `(kind, id)` label pair.
fn label_holder(workspace: &Workspace, kind: LabelKind, id: &str) -> Option<PathBuf> {
    workspace.docs.iter().find_map(|(path, (_, doc))| {
        rows(doc, EntityClass::Labels.toml_key())
            .any(|row| row_matches(row, kind, id))
            .then(|| path.clone())
    })
}

/// Where a new group or label goes, as the CLI verb picks it without
/// `--into`: the one member under the class directory, else the master.
fn add_target(workspace: &Workspace, class: EntityClass) -> Result<PathBuf, Error> {
    let members: Vec<_> = workspace
        .docs
        .keys()
        .filter(|path| path.starts_with(class.dir_name()))
        .collect();
    match members.as_slice() {
        [] => Ok(workspace.master().to_path_buf()),
        [member] => Ok((*member).clone()),
        many => Err(Error::new(
            ErrorCode::InvalidRequest,
            format!(
                "ambiguous {} target: {} files in {}",
                class.label(),
                many.len(),
                class.dir_name()
            ),
        )),
    }
}

/// The device field surgery of the IPC device update and of `warden device
/// set`. An omitted field is left alone; an empty value removes its key.
pub(crate) fn apply_device_patch(row: &mut Map<String, Value>, patch: &DevicePatch) {
    if let Some(new_name) = &patch.new_name {
        row.insert("display_name".into(), Value::String(new_name.clone()));
    }
    if let Some(ip) = patch.ip {
        row.insert("ip".into(), Value::String(ip.to_string()));
    }
    if let Some(profile) = &patch.profile {
        row.insert("profile".into(), Value::String(profile.clone()));
    }
    set_or_clear(row, "mac", &patch.mac);
    set_or_clear(row, "network_name", &patch.network_name);
    if let Some(wildcard) = patch.network_name_wildcard {
        row.insert("network_name_wildcard".into(), Value::Boolean(wildcard));
    }
    list_or_clear(row, "mac_aliases", &patch.mac_aliases);
    set_or_clear(row, "owner", &patch.owner);
    set_or_clear(row, "device_type", &patch.device_type);
    set_or_clear(row, "department", &patch.department);
    list_or_clear(row, "groups", &patch.groups);
    set_or_clear(row, "notes", &patch.notes);
    if let Some(unfiltered) = patch.unfiltered {
        row.insert("unfiltered".into(), Value::Boolean(unfiltered));
    }
}

/// The profile field surgery of the IPC profile update, after its
/// refusals.
pub(crate) fn apply_profile_patch(entry: &mut Map<String, Value>, patch: &ProfileUpdatePatch) {
    if let Some(name) = &patch.display_name {
        entry.insert("display_name".into(), Value::String(name.clone()));
    }
    match patch.block_response {
        Some(Some(response)) => {
            let response = match response {
                BlockResponseV1::Zero => "zero",
                BlockResponseV1::Nxdomain => "nxdomain",
                BlockResponseV1::Refused => "refused",
                BlockResponseV1::SoaNodata => "soa_nodata",
            };
            entry.insert("block_response".into(), Value::String(response.into()));
        }
        Some(None) => {
            entry.remove("block_response");
        }
        None => {}
    }
    match patch.blocked_ttl_secs {
        Some(Some(ttl)) => {
            entry.insert("blocked_ttl_secs".into(), Value::Integer(i64::from(ttl)));
        }
        Some(None) => {
            entry.remove("blocked_ttl_secs");
        }
        None => {}
    }
    if let Some(block_all) = patch.block_all {
        entry.insert("block_all".into(), Value::Boolean(block_all));
    }
    if let Some(lists) = &patch.lists {
        let mut current = entry
            .get("lists")
            .and_then(Value::as_table)
            .cloned()
            .unwrap_or_default();
        // `set` before `clear`, frozen: a key in both ends removed.
        for (list_id, policy) in &lists.set {
            current.insert(list_id.clone(), Value::String(policy.wire_str().into()));
        }
        for list_id in &lists.clear {
            current.remove(list_id);
        }
        // An empty map is removed, never written as `lists = {}`.
        // `Profile::lists` carries `skip_serializing_if =
        // BTreeMap::is_empty` precisely so an empty override table never
        // appears in an operator's file; a handler that inserted one
        // would put back what that attribute exists to keep out, and an
        // all-empty patch is documented as a no-op that writes nothing.
        if current.is_empty() {
            entry.remove("lists");
        } else {
            entry.insert("lists".into(), Value::Table(current));
        }
    }
    if let Some(ecs) = &patch.ecs {
        if ecs.clear {
            entry.remove("ecs");
        } else if let Value::Table(table) = entry
            .entry("ecs".to_string())
            .or_insert_with(|| Value::Table(Map::new()))
        {
            if let Some(mode) = ecs.mode {
                let mode = match mode {
                    EcsMode::Off => "off",
                    EcsMode::Coarse => "coarse",
                    EcsMode::Subnet => "subnet",
                };
                table.insert("mode".into(), Value::String(mode.into()));
            }
            if let Some(prefix) = ecs.source_prefix_v4 {
                table.insert("source_prefix_v4".into(), Value::Integer(i64::from(prefix)));
            }
            if let Some(prefix) = ecs.source_prefix_v6 {
                table.insert("source_prefix_v6".into(), Value::Integer(i64::from(prefix)));
            }
        }
    }
}

/// The consent gate of the IPC profile update: every list the patch sets
/// exists, and an `allow` on a remote unsigned list needs
/// `accept_unsigned_allow` on its row. Consent is never declared here; a
/// plan cannot give it.
fn check_list_policy(
    workspace: &Workspace,
    profile: &str,
    lists: &ListPolicyPatch,
) -> Result<(), Error> {
    let key = EntityClass::Blocklists.toml_key();
    for (list_id, policy) in &lists.set {
        let row = workspace
            .docs
            .values()
            .flat_map(|(_, doc)| rows(doc, key))
            .find(|row| row.get("id").and_then(Value::as_str) == Some(list_id.as_str()))
            .ok_or_else(|| {
                refuse(
                    ErrorCode::NotFound,
                    IpcError::ListPolicyUnknownList {
                        id: profile.to_string(),
                        list: list_id.clone(),
                    },
                )
            })?;
        if *policy != ListPolicy::Allow {
            continue;
        }
        let list: Blocklist = row.clone().try_into().map_err(stage_failed)?;
        if allow_direction_gates(list.trust, list.accept_unsigned_allow, false).needs_consent {
            return Err(refuse(
                ErrorCode::InvalidRequest,
                IpcError::OverrideAllowNeedsConsent {
                    id: profile.to_string(),
                    list: list_id.clone(),
                },
            ));
        }
    }
    Ok(())
}

/// `Some(Some(v))` with a non-empty `v` sets the key; any other `Some`
/// removes it.
fn set_or_clear(row: &mut Map<String, Value>, key: &str, value: &Option<Option<String>>) {
    match value {
        Some(Some(v)) if !v.is_empty() => {
            row.insert(key.into(), Value::String(v.clone()));
        }
        Some(_) => {
            row.remove(key);
        }
        None => {}
    }
}

/// `Some` replaces the whole list; an empty list removes the key.
fn list_or_clear(row: &mut Map<String, Value>, key: &str, value: &Option<Vec<String>>) {
    match value {
        Some(items) if items.is_empty() => {
            row.remove(key);
        }
        Some(items) => {
            let items = items.iter().cloned().map(Value::String).collect();
            row.insert(key.into(), Value::Array(items));
        }
        None => {}
    }
}

/// The document that holds `id` in the class: a row of an array of
/// tables, or a key of a named map. The master is searched first, as the
/// CLI owner lookups do; a tree that loads holds an id in one member only,
/// so the order of the others never picks another one.
fn holder(workspace: &Workspace, class: EntityClass, id: &str) -> Option<PathBuf> {
    let master = workspace.master();
    let others = workspace.docs.keys().filter(|path| *path != master);
    std::iter::once(master)
        .chain(others.map(PathBuf::as_path))
        .find(|path| {
            let doc = workspace.docs.get(*path).map(|(_, doc)| doc);
            match doc.and_then(|doc| doc.get(class.toml_key())) {
                Some(Value::Array(rows)) => rows
                    .iter()
                    .any(|row| row.get("id").and_then(Value::as_str) == Some(id)),
                Some(Value::Table(map)) => map.contains_key(id),
                _ => false,
            }
        })
        .map(Path::to_path_buf)
}

/// The document that holds profile `id`, as the profile-scoped CLI verbs
/// find it; a missing profile is refused with the words of the verb.
fn profile_holder(
    workspace: &Workspace,
    id: &str,
    not_found: ProfileNotFound,
) -> Result<PathBuf, Error> {
    holder(workspace, EntityClass::Profiles, id).ok_or_else(|| {
        let known: BTreeSet<&str> = workspace
            .docs
            .values()
            .filter_map(|(_, doc)| doc.get(EntityClass::Profiles.toml_key())?.as_table())
            .flat_map(|profiles| profiles.keys().map(String::as_str))
            .collect();
        let known: Vec<&str> = known.into_iter().collect();
        Error::new(ErrorCode::NotFound, not_found(id, &known))
    })
}

fn rows<'a>(doc: &'a Value, key: &str) -> impl Iterator<Item = &'a Value> {
    doc.get(key).and_then(Value::as_array).into_iter().flatten()
}

fn rows_mut<'a>(doc: &'a mut Value, key: &str) -> impl Iterator<Item = &'a mut Value> {
    doc.get_mut(key)
        .and_then(Value::as_array_mut)
        .into_iter()
        .flatten()
}

pub(super) fn doc_mut<'a>(workspace: &'a mut Workspace, path: &Path) -> &'a mut Value {
    &mut workspace.docs.get_mut(path).unwrap().1
}

/// The device id the IPC requests derive from the operator-typed name.
pub(crate) fn device_id(name: &str) -> Result<String, Error> {
    slug_id(name).map_err(|message| Error::new(ErrorCode::InvalidRequest, message))
}

fn device_not_found(name: &str) -> Error {
    refuse(
        ErrorCode::NotFound,
        IpcError::DeviceNotFound {
            name: name.to_string(),
        },
    )
}

fn profile_not_found(id: &str) -> Error {
    refuse(
        ErrorCode::NotFound,
        IpcError::ProfileNotFound { id: id.to_string() },
    )
}

/// An IPC refusal, with the words the IPC request answers.
fn refuse(code: ErrorCode, error: IpcError) -> Error {
    Error::new(code, error.operator_message())
}

fn stage_failed(error: impl std::fmt::Display) -> Error {
    Error::new(ErrorCode::ValidationFailed, error.to_string())
}

/// A refusal of a shared stage function, with its words.
pub(super) fn stage_refused(error: anyhow::Error) -> Error {
    Error::new(ErrorCode::InvalidRequest, format!("{error:#}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::policy_revision::{
        capture_coherent_loaded_v5_under_read_guard, PolicyMemberState, PolicyRevisionSnapshot,
    };
    use crate::config::settings::ClientConfig;
    use crate::ipc::protocol::TagsPatch;
    use crate::policy_write::PolicyOp;

    /// The master of `tests/ipc_policy/ipc_profile_mutate_roundtrip.rs` before each
    /// pinned IPC write (`IPC_WRITES`), and after the last one.
    const SEED: &str = r#"schema_version = 5

[server]
default_profile = "default"

[profiles.default]
display_name = "Default"

[upstream]
servers = ["192.0.2.1:53"]
"#;

    const KIDS: &str = r#"schema_version = 5

[server]
default_profile = "default"

[profiles.default]
display_name = "Default"

[profiles.kids]
display_name = "Kids"

[upstream]
servers = ["192.0.2.1:53"]
"#;

    const KIDS_ROOM: &str = r#"schema_version = 5

[server]
default_profile = "default"

[profiles.default]
display_name = "Default"

[profiles.kids]
display_name = "Kids room"
blocked_ttl_secs = 120

[upstream]
servers = ["192.0.2.1:53"]
"#;

    const TV: &str = r#"schema_version = 5

[server]
default_profile = "default"

[profiles.default]
display_name = "Default"

[profiles.kids]
display_name = "Kids room"
blocked_ttl_secs = 120

[upstream]
servers = ["192.0.2.1:53"]

[[devices]]
device_type = "TV"
display_name = "tv"
id = "tv"
ip = "192.0.2.20"
mac = "02:00:00:00:00:20"
profile = "kids"
"#;

    const TV_MOVED: &str = r#"schema_version = 5

[server]
default_profile = "default"

[profiles.default]
display_name = "Default"

[profiles.kids]
display_name = "Kids room"
blocked_ttl_secs = 120

[upstream]
servers = ["192.0.2.1:53"]

[[devices]]
device_type = "TV"
display_name = "tv"
id = "tv"
ip = "192.0.2.21"
mac = "02:00:00:00:00:20"
profile = "default"
"#;

    /// After the pinned tracking write, which this module does not stage.
    const TRACKED: &str = r#"schema_version = 5

[server]
default_profile = "default"

[profiles.default]
display_name = "Default"

[profiles.kids]
display_name = "Kids room"
blocked_ttl_secs = 120

[upstream]
servers = ["192.0.2.1:53"]

[[devices]]
device_type = "TV"
display_name = "tv"
id = "tv"
ip = "192.0.2.21"
mac = "02:00:00:00:00:20"
profile = "default"

[tracking]
query_log_enabled = false
retention_days = 7
"#;

    const NO_TV: &str = r#"schema_version = 5
devices= []

[server]
default_profile = "default"

[profiles.default]
display_name = "Default"

[profiles.kids]
display_name = "Kids room"
blocked_ttl_secs = 120

[upstream]
servers = ["192.0.2.1:53"]

[tracking]
query_log_enabled = false
retention_days = 7
"#;

    const NO_KIDS: &str = r#"schema_version = 5
devices= []

[server]
default_profile = "default"

[profiles.default]
display_name = "Default"

[upstream]
servers = ["192.0.2.1:53"]

[tracking]
query_log_enabled = false
retention_days = 7
"#;

    /// A snapshot of a one-file tree holding `master`.
    fn tree(master: &str) -> (tempfile::TempDir, PolicyRevisionSnapshot) {
        tree_of(&[("config.toml", master)])
    }

    /// A snapshot of a tree of `(relative path, text)` files; the first
    /// is the master.
    fn tree_of(files: &[(&str, &str)]) -> (tempfile::TempDir, PolicyRevisionSnapshot) {
        let temp = tempfile::tempdir().unwrap();
        for (name, text) in files {
            let path = temp.path().join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        let (path, master) = (temp.path().join(files[0].0), files[0].1);
        let now = time::OffsetDateTime::now_utc();
        let guard = crate::config::write_lock::acquire_for_read(&path).unwrap();
        let loaded =
            crate::config::loader::load_config_v5_with_policy_overlays_under_service_read_guard(
                &guard, &path, now, None, None,
            )
            .unwrap_or_else(|_| panic!("the fixture loads:\n{master}"));
        let (snapshot, _) =
            capture_coherent_loaded_v5_under_read_guard(&guard, &loaded, now).unwrap();
        (temp, snapshot)
    }

    fn rendered_master(workspace: &Workspace) -> String {
        let members = workspace.render().unwrap();
        let master = members
            .iter()
            .find(|member| member.path() == workspace.master())
            .unwrap();
        let PolicyMemberState::Present(bytes) = master.state() else {
            panic!("the master is present");
        };
        String::from_utf8(bytes.clone()).unwrap()
    }

    /// One staged operation, so device and profile steps share a list.
    type Stage = Box<dyn Fn(&mut Workspace) -> Result<(), Error>>;

    fn device(op: DeviceOp) -> Stage {
        Box::new(move |workspace| op.stage(workspace))
    }

    fn profile(op: ProfileOp) -> Stage {
        Box::new(move |workspace| op.stage(workspace))
    }

    #[test]
    fn documents_equal_the_ipc_pin_fixtures() {
        let client: ClientConfig = toml::from_str(
            "name = \"tv\"\nip = \"192.0.2.20\"\nmac = \"02:00:00:00:00:20\"\n\
             profile = \"kids\"\ndevice_type = \"TV\"\n",
        )
        .unwrap();
        let steps = [
            (
                SEED,
                profile(ProfileOp::Create {
                    id: "kids".into(),
                    display_name: "Kids".into(),
                }),
                KIDS,
            ),
            (
                KIDS,
                profile(ProfileOp::Update {
                    id: "kids".into(),
                    patch: Box::new(ProfileUpdatePatch {
                        display_name: Some("Kids room".into()),
                        blocked_ttl_secs: Some(Some(120)),
                        ..Default::default()
                    }),
                }),
                KIDS_ROOM,
            ),
            (KIDS_ROOM, device(DeviceOp::Add(client)), TV),
            (
                TV,
                device(DeviceOp::Update {
                    name: "tv".into(),
                    patch: DevicePatch {
                        ip: Some("192.0.2.21".parse().unwrap()),
                        profile: Some("default".into()),
                        ..Default::default()
                    },
                }),
                TV_MOVED,
            ),
            (
                TRACKED,
                device(DeviceOp::Remove { name: "tv".into() }),
                NO_TV,
            ),
            (
                NO_TV,
                profile(ProfileOp::Delete { id: "kids".into() }),
                NO_KIDS,
            ),
        ];
        for (before, stage, after) in steps {
            let (_temp, snapshot) = tree(before);
            let mut workspace = Workspace::open(&snapshot).unwrap().0;
            stage(&mut workspace).unwrap();
            assert_eq!(rendered_master(&workspace), after);
        }
    }

    #[test]
    fn an_add_in_a_devices_d_tree_gets_its_own_member() {
        let master = SEED.replace(
            "\n\n[server]",
            "\nincludes = [\"devices.d/*.toml\"]\n\n[server]",
        );
        let phone = "[[devices]]\nid = \"phone\"\ndisplay_name = \"phone\"\nip = \"192.0.2.40\"\n";
        let (_temp, snapshot) =
            tree_of(&[("config.toml", &master), ("devices.d/phone.toml", phone)]);
        let mut workspace = Workspace::open(&snapshot).unwrap().0;
        let client = "name = \"tv\"\nip = \"192.0.2.20\"\nprofile = \"default\"\n";
        DeviceOp::Add(toml::from_str(client).unwrap())
            .stage(&mut workspace)
            .unwrap();
        let (kind, doc) = &workspace.docs[Path::new("devices.d/tv.toml")];
        assert_eq!(*kind, Kind::Include);
        assert_eq!(doc["devices"][0]["id"].as_str(), Some("tv"));
        assert_eq!(
            rendered_master(&workspace),
            master,
            "the master is untouched"
        );
    }

    #[test]
    fn refusals_carry_the_ipc_words_and_a_typed_code() {
        let (_temp, snapshot) = tree(TV);
        let mut workspace = Workspace::open(&snapshot).unwrap().0;
        let add = |ip: &str, profile_id: &str| {
            let client = format!("name = \"tv 2\"\nip = \"{ip}\"\nprofile = \"{profile_id}\"\n");
            DeviceOp::Add(toml::from_str(&client).unwrap())
        };
        let refusals = [
            (
                device(add("192.0.2.20", "kids")),
                ErrorCode::AlreadyExists,
                IpcError::DuplicateDeviceIp {
                    ip: "192.0.2.20".into(),
                },
            ),
            (
                device(add("192.0.2.30", "guests")),
                ErrorCode::NotFound,
                IpcError::ProfileNotFound {
                    id: "guests".into(),
                },
            ),
            (
                device(DeviceOp::Remove {
                    name: "phone".into(),
                }),
                ErrorCode::NotFound,
                IpcError::DeviceNotFound {
                    name: "phone".into(),
                },
            ),
            (
                profile(ProfileOp::Create {
                    id: "kids".into(),
                    display_name: "Kids".into(),
                }),
                ErrorCode::AlreadyExists,
                IpcError::DuplicateProfileId { id: "kids".into() },
            ),
        ];
        for (stage, code, ipc) in refusals {
            let error = stage(&mut workspace).unwrap_err();
            assert_eq!(error, refuse(code, ipc));
        }
        assert_eq!(rendered_master(&workspace), TV, "a refusal stages nothing");
    }

    #[test]
    fn fields_the_ipc_update_refuses_are_refused_before_staging() {
        let update = |patch: ProfileUpdatePatch| {
            PolicyOp::Profile(ProfileOp::Update {
                id: "kids".into(),
                patch: Box::new(patch),
            })
        };
        let tags = TagsPatch {
            add: vec!["guest".into()],
            remove: vec![],
        };
        let refused = [
            (
                update(ProfileUpdatePatch {
                    admin_rules: Some(Default::default()),
                    ..Default::default()
                }),
                ErrorCode::InvalidRequest,
            ),
            (
                update(ProfileUpdatePatch {
                    custom_lists: Some(Default::default()),
                    ..Default::default()
                }),
                ErrorCode::InvalidRequest,
            ),
            (
                update(ProfileUpdatePatch {
                    retired_tags: Some(tags),
                    ..Default::default()
                }),
                ErrorCode::InvalidRequest,
            ),
            (
                update(ProfileUpdatePatch {
                    lists: Some(ListPolicyPatch {
                        set: Default::default(),
                        clear: vec!["Not an id".into()],
                    }),
                    ..Default::default()
                }),
                ErrorCode::InvalidId,
            ),
            (
                PolicyOp::Device(DeviceOp::Update {
                    name: "tv".into(),
                    patch: DevicePatch {
                        retired_tags: Some(vec!["guest".into()]),
                        ..Default::default()
                    },
                }),
                ErrorCode::InvalidRequest,
            ),
        ];
        for (op, code) in refused {
            assert_eq!(op.validate().unwrap_err().code, code, "{op:?}");
        }
        // A device's owner and notes are tier 3, set or cleared.
        let device = |patch: DevicePatch| {
            PolicyOp::Device(DeviceOp::Update {
                name: "tv".into(),
                patch,
            })
        };
        let client = |extra: &str| {
            let text = format!("name = \"tv\"\nip = \"192.0.2.20\"\nprofile = \"kids\"\n{extra}");
            PolicyOp::Device(DeviceOp::Add(toml::from_str(&text).unwrap()))
        };
        let tier_three = [
            device(DevicePatch {
                owner: Some(Some("edo".into())),
                ..Default::default()
            }),
            device(DevicePatch {
                notes: Some(Some("x".into())),
                ..Default::default()
            }),
            device(DevicePatch {
                owner: Some(None),
                ..Default::default()
            }),
            client("owner = \"edo\"\n"),
            client("notes = \"x\"\n"),
        ];
        for op in tier_three {
            let error = op.validate().unwrap_err();
            assert_eq!(error.code, ErrorCode::InvalidRequest, "{op:?}");
            assert!(
                error.message.contains("owner or notes"),
                "{op:?}: {error:?}"
            );
        }
        client("").validate().unwrap();
        update(ProfileUpdatePatch {
            display_name: Some("Kids".into()),
            ..Default::default()
        })
        .validate()
        .unwrap();
    }

    /// The opt-out is written as asked, also when it goes back to off, and
    /// a patch that leaves it out leaves it alone.
    #[test]
    fn a_device_patch_sets_and_clears_unfiltered() {
        let mut row = Map::new();
        let patch = |unfiltered| DevicePatch {
            unfiltered,
            ..Default::default()
        };
        apply_device_patch(&mut row, &patch(Some(true)));
        assert_eq!(row.get("unfiltered"), Some(&Value::Boolean(true)));
        apply_device_patch(&mut row, &patch(None));
        assert_eq!(row.get("unfiltered"), Some(&Value::Boolean(true)));
        apply_device_patch(&mut row, &patch(Some(false)));
        assert_eq!(row.get("unfiltered"), Some(&Value::Boolean(false)));
    }

    #[test]
    fn an_allow_override_on_an_unsigned_list_needs_consent_on_its_row() {
        let (_temp, snapshot) = tree(&format!(
            "{SEED}\n[[blocklists]]\nid = \"unsigned\"\ndisplay_name = \"Unsigned\"\n\
             url = \"https://lists.example/ads.txt\"\n\n[[blocklists]]\nid = \"consented\"\n\
             display_name = \"Consented\"\nurl = \"https://lists.example/trackers.txt\"\n\
             accept_unsigned_allow = true\n"
        ));
        let mut workspace = Workspace::open(&snapshot).unwrap().0;
        let allow = |list: &str| ProfileOp::Update {
            id: "default".into(),
            patch: Box::new(ProfileUpdatePatch {
                lists: Some(ListPolicyPatch {
                    set: [(list.to_string(), ListPolicy::Allow)].into(),
                    clear: vec![],
                }),
                ..Default::default()
            }),
        };
        let error = allow("unsigned").stage(&mut workspace).unwrap_err();
        let ipc = IpcError::OverrideAllowNeedsConsent {
            id: "default".into(),
            list: "unsigned".into(),
        };
        assert_eq!(error, refuse(ErrorCode::InvalidRequest, ipc));
        let error = allow("missing").stage(&mut workspace).unwrap_err();
        assert_eq!(error.code, ErrorCode::NotFound);
        allow("consented").stage(&mut workspace).unwrap();
        let master: Value = toml::from_str(&rendered_master(&workspace)).unwrap();
        assert_eq!(
            master["profiles"]["default"]["lists"]["consented"].as_str(),
            Some("allow")
        );
    }
}

impl crate::ipc::protocol::TrackingPatch {
    /// Applies the patch to the master's `[tracking]` table, as the IPC
    /// tracking update does: a field the patch leaves out keeps its value,
    /// and so does every other key of the table.
    pub(crate) fn stage(&self, workspace: &mut Workspace) -> Result<(), Error> {
        if let Some(error) = self.out_of_range() {
            return Err(refuse(ErrorCode::InvalidRequest, error));
        }
        let master = workspace.master().to_path_buf();
        self.stage_doc(doc_mut(workspace, &master))
    }

    /// The refusal of the IPC tracking update for a value out of range,
    /// checked on the patch alone: retention days first, then the sampled
    /// rate.
    pub(crate) fn out_of_range(&self) -> Option<IpcError> {
        use crate::config::settings::LogMode;

        if self
            .retention_days
            .is_some_and(|days| !(1..=365).contains(&days))
        {
            return Some(IpcError::RetentionDaysOutOfRange);
        }
        if let Some(LogMode::Sampled { allowed_rate }) = &self.log_mode {
            if !(0.0..=1.0).contains(allowed_rate) || !allowed_rate.is_finite() {
                return Some(IpcError::LogModeRateOutOfRange);
            }
        }
        None
    }

    /// The `[tracking]` surgery of the IPC tracking update on `doc`, the
    /// master, with no range check.
    pub(crate) fn stage_doc(&self, doc: &mut Value) -> Result<(), Error> {
        let tracking = doc
            .as_table_mut()
            .ok_or_else(|| stage_failed("config root is not a TOML table"))?
            .entry("tracking")
            .or_insert_with(|| Value::Table(Map::new()))
            .as_table_mut()
            .ok_or_else(|| stage_failed("[tracking] is not a table"))?;
        if let Some(flag) = self.query_log_enabled {
            tracking.insert("query_log_enabled".into(), Value::Boolean(flag));
        }
        if let Some(days) = self.retention_days {
            tracking.insert("retention_days".into(), Value::Integer(i64::from(days)));
        }
        if let Some(mode) = &self.log_mode {
            let mode = Value::try_from(mode).map_err(stage_failed)?;
            tracking.insert("log_mode".into(), mode);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tracking_tests {
    use super::*;
    use crate::config::policy_revision::{
        capture_coherent_loaded_v5_under_read_guard, PolicyMemberState,
    };
    use crate::config::settings::LogMode;
    use crate::ipc::protocol::TrackingPatch;

    /// The master of `tests/ipc_policy/ipc_profile_mutate_roundtrip.rs` before its
    /// pinned tracking write.
    const BEFORE: &str = r#"schema_version = 5

[server]
default_profile = "default"

[profiles.default]
display_name = "Default"

[profiles.kids]
display_name = "Kids room"
blocked_ttl_secs = 120

[upstream]
servers = ["192.0.2.1:53"]

[[devices]]
device_type = "TV"
display_name = "tv"
id = "tv"
ip = "192.0.2.21"
mac = "02:00:00:00:00:20"
profile = "default"
"#;

    /// Stages `patch` on a one-file tree holding `master` and renders the
    /// master.
    fn staged(master: &str, patch: &TrackingPatch) -> Result<String, Error> {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("config.toml");
        std::fs::write(&path, master).unwrap();
        let now = time::OffsetDateTime::now_utc();
        let guard = crate::config::write_lock::acquire_for_read(&path).unwrap();
        let loaded =
            crate::config::loader::load_config_v5_with_policy_overlays_under_service_read_guard(
                &guard, &path, now, None, None,
            )
            .unwrap_or_else(|_| panic!("the fixture loads:\n{master}"));
        let (snapshot, _) =
            capture_coherent_loaded_v5_under_read_guard(&guard, &loaded, now).unwrap();
        let mut workspace = Workspace::open(&snapshot).unwrap().0;
        patch.stage(&mut workspace)?;
        let members = workspace.render().unwrap();
        let master = members
            .iter()
            .find(|member| member.path() == workspace.master())
            .unwrap();
        let PolicyMemberState::Present(bytes) = master.state() else {
            panic!("the master is present");
        };
        Ok(String::from_utf8(bytes.clone()).unwrap())
    }

    #[test]
    fn tracking_document_equals_the_ipc_pin_fixture() {
        let patch = TrackingPatch {
            query_log_enabled: Some(false),
            retention_days: Some(7),
            log_mode: None,
        };
        let after =
            format!("{BEFORE}\n[tracking]\nquery_log_enabled = false\nretention_days = 7\n");
        assert_eq!(staged(BEFORE, &patch).unwrap(), after);

        // A field the patch leaves out keeps its value.
        let patch = TrackingPatch {
            retention_days: Some(30),
            ..Default::default()
        };
        let kept = staged(
            &format!("{BEFORE}\n[tracking]\nquery_log_enabled = false\n"),
            &patch,
        );
        let kept: Value = toml::from_str(&kept.unwrap()).unwrap();
        assert_eq!(kept["tracking"]["query_log_enabled"].as_bool(), Some(false));
        assert_eq!(kept["tracking"]["retention_days"].as_integer(), Some(30));
    }

    #[test]
    fn tracking_refusals_carry_the_ipc_words() {
        let days = |days| TrackingPatch {
            retention_days: Some(days),
            ..Default::default()
        };
        for patch in [days(0), days(366)] {
            let ipc = IpcError::RetentionDaysOutOfRange;
            let error = staged(BEFORE, &patch).unwrap_err();
            assert_eq!(error, refuse(ErrorCode::InvalidRequest, ipc));
        }
        for allowed_rate in [1.5, f32::NAN] {
            let patch = TrackingPatch {
                log_mode: Some(LogMode::Sampled { allowed_rate }),
                ..Default::default()
            };
            let ipc = IpcError::LogModeRateOutOfRange;
            let error = staged(BEFORE, &patch).unwrap_err();
            assert_eq!(error, refuse(ErrorCode::InvalidRequest, ipc));
        }
    }

    /// A plan of one tracking operation writes the master of the pinned IPC
    /// tracking update; a repeat applies and changes nothing.
    #[test]
    fn a_tracking_plan_writes_the_ipc_pin_bytes() {
        use crate::policy_write::tests::applied;

        let temp = tempfile::tempdir().unwrap();
        let master = temp.path().join("config.toml");
        std::fs::write(&master, BEFORE).unwrap();
        let service = crate::operator_rules::OperatorRulesService::new(master.clone());
        let op = PolicyOp::Tracking(TrackingPatch {
            query_log_enabled: Some(false),
            retention_days: Some(7),
            log_mode: None,
        });
        let after =
            format!("{BEFORE}\n[tracking]\nquery_log_enabled = false\nretention_days = 7\n");
        applied(&service, "track", vec![op.clone()]);
        assert_eq!(std::fs::read_to_string(&master).unwrap(), after);
        let repeat = applied(&service, "repeat", vec![op]);
        assert_eq!(repeat.impact_lines(), ["no change"]);
        assert_eq!(std::fs::read_to_string(&master).unwrap(), after);
    }
}
