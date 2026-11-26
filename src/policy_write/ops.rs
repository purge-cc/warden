//! The operations a policy plan holds: one typed variant per kind of policy
//! an agent can write, each with a validator and a short line.

use anyhow::bail;
use serde::Serialize;
use toml::Value;

use crate::cli::commands::entity_tags::TAGS_RETIRED;
use crate::cli::commands::rules::LEGACY_RULES_RETIRED;
use crate::cli::commands::target::{remove_id_keyed, slug_id, upsert_id_keyed, EntityClass};
use crate::common::domain::is_valid_domain;
use crate::config::schema::{Id, LabelKind};
use crate::config::settings::{ClientConfig, UpstreamMode};
use crate::ipc::protocol::{DevicePatch, ProfileUpdatePatch, TrackingPatch};
use crate::operator_rules::{ErrorCode, Operation, OperatorRulesError as Error, RuleAction};
use crate::tui::text::is_terminal_unsafe;

/// One operation of a policy plan.
#[derive(Debug, Clone, PartialEq)]
pub enum PolicyOp {
    /// A custom list operation, as the operator-rules contract defines it.
    CustomList(Operation),
    Group(GroupOp),
    Label(LabelOp),
    Device(DeviceOp),
    Profile(ProfileOp),
    Tracking(TrackingPatch),
    LocalDns(LocalDnsOp),
    Rewrite(RewriteOp),
    Security(SecurityOp),
    Subnet(SubnetOp),
    Schedule(ScheduleOp),
    ListSubscription(ListSubscriptionOp),
    Upstream(UpstreamOp),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GroupOp {
    Add {
        id: String,
        display_name: Option<String>,
        profile: String,
        priority: Option<i32>,
        devices: Vec<String>,
    },
    Set {
        id: String,
        field: String,
        value: String,
    },
    Remove {
        id: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LabelOp {
    Add {
        id: String,
        kind: LabelKind,
        display_name: Option<String>,
        description: Option<String>,
    },
    Set {
        id: String,
        kind: LabelKind,
        field: String,
        value: String,
    },
    Remove {
        id: String,
        kind: LabelKind,
    },
}

/// Device operations, in the shape of the IPC device requests, and a
/// change of a device's own groups by the ones it joins and leaves.
#[derive(Debug, Clone, PartialEq)]
pub enum DeviceOp {
    Add(ClientConfig),
    Update {
        name: String,
        patch: DevicePatch,
    },
    /// Joins and leaves groups in the device's own `groups` field of the
    /// tree the plan stages on; every other group stays. `now` is the
    /// engine's to fill: the groups the device is in once the plan is
    /// staged.
    Groups {
        name: String,
        join: Vec<String>,
        leave: Vec<String>,
        now: Option<Vec<String>>,
    },
    Remove {
        name: String,
    },
}

/// Profile operations, in the shape of the IPC profile requests.
#[derive(Debug, Clone, PartialEq)]
pub enum ProfileOp {
    Create {
        id: String,
        display_name: String,
    },
    Update {
        id: String,
        patch: Box<ProfileUpdatePatch>,
    },
    Delete {
        id: String,
    },
}

/// A local DNS record; `profile: None` is the global table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalDnsOp {
    Add {
        domain: String,
        record_type: String,
        value: String,
        profile: Option<String>,
        match_subdomains: bool,
        ttl_secs: Option<u32>,
    },
    Remove {
        domain: String,
        profile: Option<String>,
        record_type: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RewriteOp {
    Add {
        from: String,
        to: String,
        profile: String,
        match_subdomains: bool,
    },
    Remove {
        from: String,
        profile: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecurityOp {
    Set { key: String, value: String },
    TunnelingExempt { domain: String },
    TunnelingUnexempt { domain: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubnetOp {
    Add {
        id: String,
        display_name: Option<String>,
        cidrs: Vec<String>,
        profile: String,
        priority: Option<i32>,
    },
    Set {
        id: String,
        field: String,
        value: String,
    },
    Remove {
        id: String,
    },
}

/// A `[[schedules]]` row. A retarget is a remove and an add in one plan:
/// `target_type` and `target_id` change together. The new row goes where
/// any add goes (the one `schedules.d` member, else the master), not back
/// to the file the old row left. A set never clears a field, so it cannot
/// drop an `expires_at`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScheduleOp {
    Add {
        id: String,
        display_name: String,
        target_type: String,
        target_id: String,
        profile: String,
        days: Vec<String>,
        hours: String,
        expires_at: Option<String>,
    },
    Set {
        id: String,
        field: String,
        value: String,
    },
    Remove {
        id: String,
    },
}

/// A list subscription. `source` is a list URL or a catalog id; an
/// unsubscription also takes a row id. A catalog id resolves through the
/// built-in catalog, as `lists add` resolves it, and names its row with `/`
/// turned into `-`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListSubscriptionOp {
    Subscribe { source: String },
    Unsubscribe { source: String },
}

/// The `[upstream]` settings of this node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpstreamOp {
    /// Sets the mode and the servers together: a mode needs servers in its
    /// own shape.
    Set {
        mode: UpstreamMode,
        servers: Vec<String>,
    },
}

impl PolicyOp {
    /// The kind name that leads the short line.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::CustomList(_) => "custom list",
            Self::Group(_) => "group",
            Self::Label(_) => "label",
            Self::Device(_) => "device",
            Self::Profile(_) => "profile",
            Self::Tracking(_) => "tracking",
            Self::LocalDns(_) => "local DNS",
            Self::Rewrite(_) => "rewrite",
            Self::Security(_) => "security",
            Self::Subnet(_) => "subnet",
            Self::Schedule(_) => "schedule",
            Self::ListSubscription(_) => "list",
            Self::Upstream(_) => "upstream",
        }
    }

    /// Checks what the operation says on its own: ids, names and text.
    /// What it means against the tree is checked when it is staged.
    pub fn validate(&self) -> Result<(), Error> {
        match self {
            Self::CustomList(op) => match op {
                Operation::CreateList { id, .. }
                | Operation::SetMetadata { id, .. }
                | Operation::AddDomainRule { id, .. }
                | Operation::AddRawRule { id, .. }
                | Operation::ReplaceRule { id, .. }
                | Operation::RemoveRule { id, .. }
                | Operation::DeleteList { id, .. } => valid_id(id),
                Operation::Mount { id, profile_id } | Operation::Unmount { id, profile_id } => {
                    valid_id(id)?;
                    valid_id(profile_id)
                }
            },
            Self::Group(op) => match op {
                GroupOp::Add {
                    id,
                    display_name,
                    profile,
                    devices,
                    ..
                } => {
                    valid_id(id)?;
                    optional_text("display_name", display_name.as_deref())?;
                    valid_id(profile)?;
                    devices.iter().try_for_each(|device| valid_id(device))
                }
                GroupOp::Set { id, field, value } => {
                    valid_id(id)?;
                    text("field", field)?;
                    showable_text("value", value)
                }
                GroupOp::Remove { id } => valid_id(id),
            },
            Self::Label(op) => match op {
                LabelOp::Add {
                    kind: LabelKind::Owner,
                    ..
                }
                | LabelOp::Set {
                    kind: LabelKind::Owner,
                    ..
                }
                | LabelOp::Remove {
                    kind: LabelKind::Owner,
                    ..
                } => Err(owner_label()),
                LabelOp::Set { field, value, .. }
                    if field == "kind"
                        && matches!(value.parse::<LabelKind>(), Ok(LabelKind::Owner)) =>
                {
                    Err(owner_label())
                }
                // The CLI checks a move against the destination kind and the
                // devices that read the kind being left; a plan has no such
                // checks, and the validator only warns on a stranded value.
                LabelOp::Set { field, .. } if field == "kind" => Err(invalid(
                    "a label kind move never applies through a plan; only the operator moves \
                     a label to another kind",
                )),
                op => op.check_text(),
            },
            Self::Device(op) => match op {
                DeviceOp::Add(client) => {
                    text("name", &client.name)?;
                    if client.owner.is_some() || client.notes.is_some() {
                        return Err(owner_or_notes());
                    }
                    optional_text("device_type", client.device_type.as_deref())?;
                    optional_text("department", client.department.as_deref())?;
                    client.group.as_deref().map_or(Ok(()), valid_id)?;
                    valid_id(&client.profile)
                }
                DeviceOp::Update { name, patch } => {
                    text("name", name)?;
                    if patch.owner.is_some() || patch.notes.is_some() {
                        return Err(owner_or_notes());
                    }
                    optional_text("new_name", patch.new_name.as_deref())?;
                    patch.profile.as_deref().map_or(Ok(()), valid_id)?;
                    patched_text("device_type", &patch.device_type)?;
                    patched_text("department", &patch.department)?;
                    patched_text("network_name", &patch.network_name)?;
                    if let Some(groups) = &patch.groups {
                        groups.iter().try_for_each(|group| valid_id(group))?;
                    }
                    if patch
                        .retired_tags
                        .as_ref()
                        .is_some_and(|tags| !tags.is_empty())
                    {
                        return Err(invalid(TAGS_RETIRED));
                    }
                    changes(patch)
                }
                DeviceOp::Groups {
                    name,
                    join,
                    leave,
                    now: _,
                } => {
                    text("name", name)?;
                    if join.is_empty() && leave.is_empty() {
                        return Err(invalid(
                            "a groups change joins or leaves at least one group",
                        ));
                    }
                    if join.iter().any(|group| leave.contains(group)) {
                        return Err(invalid(
                            "a groups change cannot join and leave the same group",
                        ));
                    }
                    join.iter()
                        .chain(leave)
                        .try_for_each(|group| valid_id(group))
                }
                DeviceOp::Remove { name } => text("name", name),
            },
            Self::Profile(op) => match op {
                ProfileOp::Create { id, display_name } => {
                    valid_id(id)?;
                    text("display_name", display_name)
                }
                ProfileOp::Update { id, patch } => {
                    valid_id(id)?;
                    optional_text("display_name", patch.display_name.as_deref())?;
                    if patch.admin_rules.is_some() {
                        return Err(invalid(LEGACY_RULES_RETIRED));
                    }
                    if patch.custom_lists.is_some() {
                        return Err(invalid(
                            "custom_lists is not a profile field in a plan; mount and unmount \
                             with custom list operations",
                        ));
                    }
                    if patch
                        .retired_tags
                        .as_ref()
                        .is_some_and(|tags| !tags.add.is_empty() || !tags.remove.is_empty())
                    {
                        return Err(invalid(TAGS_RETIRED));
                    }
                    if let Some(lists) = &patch.lists {
                        lists
                            .set
                            .keys()
                            .chain(&lists.clear)
                            .try_for_each(|list| valid_id(list))?;
                    }
                    changes(patch.as_ref())
                }
                ProfileOp::Delete { id } => valid_id(id),
            },
            Self::Tracking(patch) => changes(patch),
            Self::LocalDns(op) => match op {
                LocalDnsOp::Add {
                    domain,
                    record_type,
                    value,
                    profile,
                    ..
                } => {
                    valid_domain(domain)?;
                    text("record_type", record_type)?;
                    text("value", value)?;
                    profile.as_deref().map_or(Ok(()), valid_id)
                }
                LocalDnsOp::Remove {
                    domain,
                    profile,
                    record_type,
                } => {
                    valid_domain(domain)?;
                    optional_text("record_type", record_type.as_deref())?;
                    profile.as_deref().map_or(Ok(()), valid_id)
                }
            },
            Self::Rewrite(op) => match op {
                RewriteOp::Add {
                    from, to, profile, ..
                } => {
                    valid_domain(from)?;
                    valid_domain(to)?;
                    valid_id(profile)
                }
                RewriteOp::Remove { from, profile } => {
                    valid_domain(from)?;
                    valid_id(profile)
                }
            },
            Self::Security(op) => match op {
                SecurityOp::Set { key, value } => {
                    text("key", key)?;
                    text("value", value)
                }
                SecurityOp::TunnelingExempt { domain }
                | SecurityOp::TunnelingUnexempt { domain } => valid_domain(domain),
            },
            Self::Subnet(op) => match op {
                SubnetOp::Add {
                    id,
                    display_name,
                    cidrs,
                    profile,
                    ..
                } => {
                    valid_id(id)?;
                    optional_text("display_name", display_name.as_deref())?;
                    if cidrs.is_empty() {
                        return Err(invalid("cidrs must not be empty"));
                    }
                    cidrs.iter().try_for_each(|cidr| text("cidr", cidr))?;
                    valid_id(profile)
                }
                SubnetOp::Set { id, field, value } => {
                    valid_id(id)?;
                    text("field", field)?;
                    text("value", value)
                }
                SubnetOp::Remove { id } => valid_id(id),
            },
            Self::Schedule(op) => match op {
                ScheduleOp::Add {
                    id,
                    display_name,
                    target_type,
                    target_id,
                    profile,
                    days,
                    hours,
                    expires_at,
                } => {
                    valid_id(id)?;
                    text("display_name", display_name)?;
                    text("target_type", target_type)?;
                    valid_id(target_id)?;
                    valid_id(profile)?;
                    if days.is_empty() {
                        return Err(invalid("days must not be empty"));
                    }
                    days.iter().try_for_each(|day| text("day", day))?;
                    text("hours", hours)?;
                    optional_text("expires_at", expires_at.as_deref())
                }
                ScheduleOp::Set { id, field, value } => {
                    valid_id(id)?;
                    text("field", field)?;
                    text("value", value)?;
                    // The stage splits days on commas: each entry is checked as an add's.
                    if field == "days" {
                        value
                            .split(',')
                            .try_for_each(|day| text("day", day.trim()))?;
                    }
                    Ok(())
                }
                ScheduleOp::Remove { id } => valid_id(id),
            },
            Self::ListSubscription(
                ListSubscriptionOp::Subscribe { source }
                | ListSubscriptionOp::Unsubscribe { source },
            ) => text("source", source),
            Self::Upstream(op) => op.validate(),
        }
    }

    /// One line with the action and its target, for the plan, the apply
    /// prompt and the journal.
    pub fn short_line(&self) -> String {
        let kind = self.kind();
        match self {
            Self::CustomList(op) => match op {
                Operation::CreateList { id, .. } => format!("{kind} {id}: create"),
                Operation::SetMetadata { id, .. } => format!("{kind} {id}: set metadata"),
                Operation::AddDomainRule { id, domain, action } => {
                    let action = match action {
                        RuleAction::Allow => "allow",
                        RuleAction::Deny => "deny",
                    };
                    format!("{kind} {id}: {action} {domain}")
                }
                Operation::AddRawRule { id, rule } => format!("{kind} {id}: add rule {rule}"),
                Operation::ReplaceRule { id, row_ref, rule } => {
                    format!("{kind} {id}: replace row {} with {rule}", row(row_ref))
                }
                Operation::RemoveRule { id, row_ref } => {
                    format!("{kind} {id}: remove row {}", row(row_ref))
                }
                Operation::Mount { id, profile_id } => {
                    format!("{kind} {id}: mount on profile {profile_id}")
                }
                Operation::Unmount { id, profile_id } => {
                    format!("{kind} {id}: unmount from profile {profile_id}")
                }
                Operation::DeleteList {
                    id,
                    cascade_unmount,
                } => {
                    let unmount = if *cascade_unmount { " and unmount" } else { "" };
                    format!("{kind} {id}: delete{unmount}")
                }
            },
            Self::Group(op) => match op {
                GroupOp::Add { id, profile, .. } => {
                    format!("{kind} {id}: add on profile {profile}")
                }
                GroupOp::Set { id, field, value } => format!("{kind} {id}: set {field} = {value}"),
                GroupOp::Remove { id } => format!("{kind} {id}: remove"),
            },
            Self::Label(op) => match op {
                LabelOp::Add { id, kind: k, .. } => {
                    format!("{kind} {id} ({}): add", k.as_str())
                }
                LabelOp::Set {
                    id,
                    kind: k,
                    field,
                    value,
                } => format!("{kind} {id} ({}): set {field} = {value}", k.as_str()),
                LabelOp::Remove { id, kind: k } => {
                    format!("{kind} {id} ({}): remove", k.as_str())
                }
            },
            Self::Device(op) => match op {
                DeviceOp::Add(client) => {
                    // The MAC itself stays out of the line an agent reads.
                    let pinned = if client.mac.is_some() {
                        ", pinned by MAC"
                    } else {
                        ""
                    };
                    format!(
                        "{kind} {}: add {} on profile {}{pinned}",
                        client.name, client.ip, client.profile
                    )
                }
                DeviceOp::Update { name, patch } => {
                    format!("{kind} {}: update {}", device(name), fields(patch))
                }
                DeviceOp::Groups {
                    name,
                    join,
                    leave,
                    now,
                } => {
                    let moves: Vec<String> = [("join", join), ("leave", leave)]
                        .into_iter()
                        .filter(|(_, groups)| !groups.is_empty())
                        .map(|(verb, groups)| format!("{verb} {}", groups.join(", ")))
                        .collect();
                    let now = match now.as_deref() {
                        Some([]) => " (groups now: none)".to_owned(),
                        Some(groups) => format!(" (groups now: {})", groups.join(", ")),
                        None => String::new(),
                    };
                    format!("{kind} {}: {}{now}", device(name), moves.join("; "))
                }
                DeviceOp::Remove { name } => format!("{kind} {}: remove", device(name)),
            },
            Self::Profile(op) => match op {
                ProfileOp::Create { id, .. } => format!("{kind} {id}: create"),
                ProfileOp::Update { id, patch } => format!("{kind} {id}: update {}", fields(patch)),
                ProfileOp::Delete { id } => format!("{kind} {id}: delete"),
            },
            Self::Tracking(patch) => format!("{kind}: update {}", fields(patch)),
            Self::LocalDns(op) => match op {
                LocalDnsOp::Add {
                    domain,
                    record_type,
                    value,
                    profile,
                    ..
                } => format!(
                    "{kind} {domain}: add {record_type} {value} {}",
                    scope(profile.as_deref())
                ),
                LocalDnsOp::Remove {
                    domain, profile, ..
                } => format!("{kind} {domain}: remove {}", scope(profile.as_deref())),
            },
            Self::Rewrite(op) => match op {
                RewriteOp::Add {
                    from, to, profile, ..
                } => format!("{kind} {from}: add to {to} on profile {profile}"),
                RewriteOp::Remove { from, profile } => {
                    format!("{kind} {from}: remove from profile {profile}")
                }
            },
            Self::Security(op) => match op {
                SecurityOp::Set { key, value } => format!("{kind} {key}: set {value}"),
                SecurityOp::TunnelingExempt { domain } => {
                    format!("{kind} tunneling: exempt {domain}")
                }
                SecurityOp::TunnelingUnexempt { domain } => {
                    format!("{kind} tunneling: unexempt {domain}")
                }
            },
            Self::Subnet(op) => match op {
                SubnetOp::Add {
                    id, cidrs, profile, ..
                } => format!("{kind} {id}: add {} on profile {profile}", cidrs.join(", ")),
                SubnetOp::Set { id, field, value } => format!("{kind} {id}: set {field} = {value}"),
                SubnetOp::Remove { id } => format!("{kind} {id}: remove"),
            },
            Self::Schedule(op) => match op {
                ScheduleOp::Add {
                    id,
                    target_type,
                    target_id,
                    profile,
                    days,
                    hours,
                    ..
                } => format!(
                    "{kind} {id}: add for {target_type} {target_id} on profile {profile}, {} {hours}",
                    days.join(",")
                ),
                ScheduleOp::Set { id, field, value } => {
                    format!("{kind} {id}: set {field} = {value}")
                }
                ScheduleOp::Remove { id } => format!("{kind} {id}: remove"),
            },
            Self::ListSubscription(op) => match op {
                ListSubscriptionOp::Subscribe { source } => format!("{kind} {source}: subscribe"),
                ListSubscriptionOp::Unsubscribe { source } => {
                    format!("{kind} {source}: unsubscribe")
                }
            },
            Self::Upstream(op) => op.short_line(),
        }
    }
}

impl GroupOp {
    /// Applies the operation to `doc`, the member that holds the group or
    /// receives a new one. `false` means `doc` already holds the group of an
    /// add, or lacks the group of a set or remove; the caller refuses an add
    /// or a set then and writes nothing.
    pub(crate) fn stage(&self, doc: &mut Value) -> anyhow::Result<bool> {
        let key = EntityClass::Groups.toml_key();
        match self {
            Self::Add {
                id,
                display_name,
                profile,
                priority,
                devices,
            } => {
                let mut tbl = toml::map::Map::new();
                tbl.insert("id".into(), Value::String(id.clone()));
                tbl.insert(
                    "display_name".into(),
                    Value::String(display_name.as_deref().unwrap_or(id).to_string()),
                );
                tbl.insert("profile".into(), Value::String(profile.clone()));
                if let Some(p) = priority {
                    tbl.insert("priority".into(), Value::Integer(i64::from(*p)));
                }
                if !devices.is_empty() {
                    tbl.insert(
                        "devices".into(),
                        Value::Array(devices.iter().map(|d| Value::String(d.clone())).collect()),
                    );
                }
                // `tags` is deliberately NOT written here: it is a delta primitive owned
                // by `entity_tags::TagEntity::Group`, and `apply_group_field` refuses it
                // too. A new group starts with no tags; the caller adds them as a second
                // write.
                upsert_id_keyed(doc, key, id, Value::Table(tbl))
            }
            Self::Set { id, field, value } => {
                let Some(entry) = find_id_entry_mut(doc, key, id)? else {
                    return Ok(false);
                };
                apply_group_field(entry, field, value)?;
                Ok(true)
            }
            Self::Remove { id } => remove_id_keyed(doc, key, id),
        }
    }
}

fn apply_group_field(entry: &mut Value, field: &str, value: &str) -> anyhow::Result<()> {
    let tbl = entry
        .as_table_mut()
        .ok_or_else(|| anyhow::anyhow!("group entry is not a TOML table"))?;
    match field {
        "display_name" => {
            if value.is_empty() {
                bail!("display_name cannot be empty");
            }
            tbl.insert("display_name".into(), Value::String(value.to_string()));
        }
        "profile" => {
            tbl.insert("profile".into(), Value::String(value.to_string()));
        }
        "priority" => {
            let n: i32 = value.parse().map_err(|_| {
                anyhow::anyhow!("priority must be a signed integer, got \"{value}\"")
            })?;
            tbl.insert("priority".into(), Value::Integer(n as i64));
        }
        "devices" => {
            let parts: Vec<Value> = value
                .split(',')
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .map(|s| Value::String(s.to_string()))
                .collect();
            if parts.is_empty() {
                tbl.remove("devices");
            } else {
                tbl.insert("devices".into(), Value::Array(parts));
            }
        }
        other => bail!("unknown field: {other}. Valid: display_name, profile, priority, devices"),
    }
    Ok(())
}

/// Find a mutable reference to an id-keyed entry inside an array-of-tables.
pub(crate) fn find_id_entry_mut<'a>(
    doc: &'a mut Value,
    key: &str,
    find_value: &str,
) -> anyhow::Result<Option<&'a mut Value>> {
    let table = doc
        .as_table_mut()
        .ok_or_else(|| anyhow::anyhow!("config root is not a TOML table"))?;
    let Some(array) = table.get_mut(key) else {
        return Ok(None);
    };
    let arr = array
        .as_array_mut()
        .ok_or_else(|| anyhow::anyhow!("`{key}` must be an array of tables"))?;
    for item in arr.iter_mut() {
        if let Some(id) = item.get("id").and_then(|v| v.as_str()) {
            if id == find_value {
                return Ok(Some(item));
            }
        }
    }
    Ok(None)
}

impl LabelOp {
    /// Checks the id and the text of the operation, as a plan does; the CLI
    /// label verbs run it too.
    pub(crate) fn check_text(&self) -> Result<(), Error> {
        match self {
            Self::Add {
                id,
                display_name,
                description,
                ..
            } => {
                valid_id(id)?;
                optional_text("display_name", display_name.as_deref())?;
                optional_text("description", description.as_deref())
            }
            Self::Set {
                id, field, value, ..
            } => {
                valid_id(id)?;
                text("field", field)?;
                showable_text("value", value)
            }
            Self::Remove { id, .. } => valid_id(id),
        }
    }

    /// Applies the operation to `doc`, the member that holds the label or
    /// receives a new one; a label is keyed on its `(kind, id)` pair.
    /// `false` means `doc` already holds the pair of an add, or lacks the
    /// pair of a set or remove; the caller refuses then and writes nothing.
    pub(crate) fn stage(&self, doc: &mut Value) -> anyhow::Result<bool> {
        match self {
            Self::Add {
                id,
                kind,
                display_name,
                description,
            } => {
                let mut tbl = toml::map::Map::new();
                tbl.insert("id".into(), Value::String(id.clone()));
                tbl.insert("kind".into(), Value::String(kind.as_str().to_string()));
                tbl.insert(
                    "display_name".into(),
                    Value::String(display_name.as_deref().unwrap_or(id).to_string()),
                );
                if let Some(d) = description {
                    tbl.insert("description".into(), Value::String(d.clone()));
                }
                upsert_label(doc, *kind, id, Value::Table(tbl))
            }
            Self::Set {
                id,
                kind,
                field,
                value,
            } => {
                let Some(entry) = find_label_entry_mut(doc, *kind, id)? else {
                    return Ok(false);
                };
                apply_label_field(entry, field, value)?;
                Ok(true)
            }
            Self::Remove { id, kind } => remove_label(doc, *kind, id),
        }
    }
}

// ── pair-keyed TOML surgery ────────────────────────────────────

/// Identity predicate on a raw row: the `(kind, id)` PAIR. Every helper
/// below routes through it, so none of them can confuse an `owner`
/// entry with a `tag` entry that happens to share an id.
///
/// Crate-visible for one caller outside this module: the label file finder
/// in `cli::commands::labels`, which scans the include files for the pair.
/// The predicate travels to its callers rather than being re-spelled
/// there, since a copy would be a second definition of identity, the exact
/// confusion this function exists to prevent.
pub(crate) fn row_matches(item: &Value, kind: LabelKind, id: &str) -> bool {
    item.get("id").and_then(|v| v.as_str()) == Some(id)
        && item.get("kind").and_then(|v| v.as_str()) == Some(kind.as_str())
}

/// Pair-keyed counterpart of
/// [`upsert_id_keyed`](crate::cli::commands::target::upsert_id_keyed). Returns `true`
/// if a new row was appended, `false` if an existing one was replaced.
fn upsert_label(doc: &mut Value, kind: LabelKind, id: &str, entry: Value) -> anyhow::Result<bool> {
    let table = doc
        .as_table_mut()
        .ok_or_else(|| anyhow::anyhow!("config root is not a TOML table"))?;
    let array = table
        .entry(EntityClass::Labels.toml_key().to_string())
        .or_insert_with(|| Value::Array(Vec::new()));
    let arr = labels_array_mut(array)?;
    for item in arr.iter_mut() {
        if row_matches(item, kind, id) {
            *item = entry;
            return Ok(false);
        }
    }
    arr.push(entry);
    Ok(true)
}

fn remove_label(doc: &mut Value, kind: LabelKind, id: &str) -> anyhow::Result<bool> {
    let table = doc
        .as_table_mut()
        .ok_or_else(|| anyhow::anyhow!("config root is not a TOML table"))?;
    let Some(array) = table.get_mut(EntityClass::Labels.toml_key()) else {
        return Ok(false);
    };
    let arr = labels_array_mut(array)?;
    let before = arr.len();
    arr.retain(|item| !row_matches(item, kind, id));
    Ok(arr.len() < before)
}

fn find_label_entry_mut<'a>(
    doc: &'a mut Value,
    kind: LabelKind,
    id: &str,
) -> anyhow::Result<Option<&'a mut Value>> {
    let table = doc
        .as_table_mut()
        .ok_or_else(|| anyhow::anyhow!("config root is not a TOML table"))?;
    let Some(array) = table.get_mut(EntityClass::Labels.toml_key()) else {
        return Ok(None);
    };
    Ok(labels_array_mut(array)?
        .iter_mut()
        .find(|item| row_matches(item, kind, id)))
}

fn labels_array_mut(value: &mut Value) -> anyhow::Result<&mut Vec<Value>> {
    value.as_array_mut().ok_or_else(|| {
        anyhow::anyhow!(
            "`{}` must be an array of tables",
            EntityClass::Labels.toml_key()
        )
    })
}

fn apply_label_field(entry: &mut Value, field: &str, value: &str) -> anyhow::Result<()> {
    let tbl = entry
        .as_table_mut()
        .ok_or_else(|| anyhow::anyhow!("label entry is not a TOML table"))?;
    match field {
        "display_name" => {
            if value.is_empty() {
                bail!("display_name cannot be empty");
            }
            tbl.insert("display_name".into(), Value::String(value.to_string()));
        }
        "description" => {
            // An empty string clears the field rather than storing "",
            // so `set description ""` is the way to undo one.
            if value.is_empty() {
                tbl.remove("description");
            } else {
                tbl.insert("description".into(), Value::String(value.to_string()));
            }
        }
        "kind" => {
            let parsed = value
                .parse::<LabelKind>()
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            tbl.insert("kind".into(), Value::String(parsed.as_str().to_string()));
        }
        other => bail!("unknown field: {other}. Valid: display_name, description, kind"),
    }
    Ok(())
}

pub(super) fn invalid(message: impl Into<String>) -> Error {
    Error::new(ErrorCode::InvalidRequest, message)
}

/// An `owner` label is tier 3: it never applies through an agent.
fn owner_label() -> Error {
    invalid("owner labels never apply through an agent; the operator writes them")
}

/// A device's owner and notes are tier 3: they never apply through an agent.
fn owner_or_notes() -> Error {
    invalid("a device owner or notes never apply through an agent; the operator writes them")
}

fn valid_id(id: &str) -> Result<(), Error> {
    Id::new(id)
        .map(|_| ())
        .map_err(|e| Error::new(ErrorCode::InvalidId, e.to_string()))
}

fn valid_domain(domain: &str) -> Result<(), Error> {
    if is_valid_domain(domain) {
        Ok(())
    } else {
        Err(invalid(format!("{domain:?} is not a valid domain name")))
    }
}

/// Refuses empty text, or text that would act on the terminal of the
/// operator who lists it.
pub(super) fn text(name: &str, value: &str) -> Result<(), Error> {
    if value.is_empty() || value.chars().any(is_terminal_unsafe) {
        return Err(invalid(format!(
            "{name} must be non-empty text without control or bidi characters"
        )));
    }
    Ok(())
}

/// Refuses text that would act on the terminal of the operator who lists
/// it. An empty value, which clears a field, passes: the value of a group
/// or label `set`, which the shared stage clears on an empty value as the
/// CLI does, and the text the CLI device verbs write.
pub(crate) fn showable_text(name: &str, value: &str) -> Result<(), Error> {
    if value.chars().any(is_terminal_unsafe) {
        return Err(invalid(format!(
            "{name} must be text without control or bidi characters"
        )));
    }
    Ok(())
}

fn optional_text(name: &str, value: Option<&str>) -> Result<(), Error> {
    value.map_or(Ok(()), |value| text(name, value))
}

/// A text field of a patch, which an empty value or `null` clears.
fn patched_text(name: &str, value: &Option<Option<String>>) -> Result<(), Error> {
    match value {
        Some(Some(value)) if !value.is_empty() => text(name, value),
        _ => Ok(()),
    }
}

/// Refuses a patch that leaves every field alone.
fn changes<T: Default + PartialEq>(patch: &T) -> Result<(), Error> {
    if *patch == T::default() {
        return Err(invalid("the patch changes nothing"));
    }
    Ok(())
}

/// The names of the fields a patch sets, sorted; a patch serializes only those.
pub(crate) fn fields(patch: &impl Serialize) -> String {
    let mut names: Vec<String> = serde_json::to_value(patch)
        .ok()
        .and_then(|value| value.as_object().map(|map| map.keys().cloned().collect()))
        .unwrap_or_default();
    names.sort();
    names.join(", ")
}

/// The id of the device an operation names by `name`, as the engine
/// derives it, so the line shows the device it acts on; the name itself
/// when no id derives, which the stage refuses.
pub(crate) fn device(name: &str) -> String {
    slug_id(name).unwrap_or_else(|_| name.to_owned())
}

/// The line number inside a row reference (`id:revision:line:digest`).
pub(crate) fn row(row_ref: &str) -> &str {
    row_ref.rsplit(':').nth(1).unwrap_or(row_ref)
}

fn scope(profile: Option<&str>) -> String {
    profile.map_or_else(|| "globally".into(), |id| format!("on profile {id}"))
}
