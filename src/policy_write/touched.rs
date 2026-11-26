//! The touched digest of a plan: the state before the plan of every object
//! it writes. A plan that waits for the operator's approval binds to it,
//! not to the config revision, so a write to other objects meanwhile
//! leaves the plan valid.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::config::loader::LoadedConfigV5;
use crate::operator_rules::OperatorRulesError as Error;

/// The default profile is always in the digest: it decides what a plan
/// does to the clients that no device, group or subnet claims.
const DEFAULT_PROFILE: (&str, &str) = ("server", "default_profile");

/// The digest of the objects that differ between `before` and `after`,
/// with their state in `before` (absent for a new object).
pub(crate) fn digest(before: &LoadedConfigV5, after: &LoadedConfigV5) -> Result<String, Error> {
    let (before, after) = (objects(before)?, objects(after)?);
    let mut digest = Sha256::new();
    digest.update(b"warden/policy/touched/v1\0");
    let keys = before.keys().chain(after.keys()).collect::<BTreeSet<_>>();
    for key in keys {
        let state = before.get(key);
        if state == after.get(key) && (key.0.as_str(), key.1.as_str()) != DEFAULT_PROFILE {
            continue;
        }
        digest.update(format!("{}\0{}\0", key.0, key.1));
        match state {
            Some(value) => digest.update(format!("1{value}\0")),
            None => digest.update(b"0\0"),
        }
    }
    Ok(hex::encode(digest.finalize()))
}

/// One tree as objects keyed by (section, id): each profile, each element
/// of an array whose elements carry distinct ids, each list body, and each
/// other top-level section whole. `[server].default_profile` stands apart
/// from the rest of `[server]`.
fn objects(loaded: &LoadedConfigV5) -> Result<BTreeMap<(String, String), Value>, Error> {
    let mut objects = BTreeMap::new();
    let Value::Object(sections) = serde_json::to_value(&loaded.config).map_err(Error::storage)?
    else {
        return Err(Error::storage("config did not serialize to a table"));
    };
    for (section, value) in sections {
        match value {
            Value::Object(profiles) if section == "profiles" => {
                for (id, profile) in profiles {
                    objects.insert((section.clone(), id), profile);
                }
            }
            Value::Object(mut server) if section == DEFAULT_PROFILE.0 => {
                let default = server.remove(DEFAULT_PROFILE.1).unwrap_or(Value::Null);
                objects.insert((section.clone(), DEFAULT_PROFILE.1.into()), default);
                objects.insert((section, String::new()), Value::Object(server));
            }
            Value::Array(items) => {
                let keyed = items
                    .iter()
                    .filter_map(|item| Some((id(item)?, item.clone())))
                    .collect::<BTreeMap<_, _>>();
                // An element with no id, or a repeated id, would hide a
                // change: such an array counts as one object.
                if keyed.len() != items.len() {
                    objects.insert((section, String::new()), Value::Array(items));
                    continue;
                }
                for (id, item) in keyed {
                    objects.insert((section.clone(), id), item);
                }
            }
            value => {
                objects.insert((section, String::new()), value);
            }
        }
    }
    for (id, body) in loaded.pack_bodies.iter() {
        let hash = hex::encode(Sha256::digest(body.as_bytes()));
        objects.insert(
            ("custom_list_body".into(), id.to_string()),
            Value::String(hash),
        );
    }
    Ok(objects)
}

/// The key of an array element: its `id`, after its `kind` when it has one
/// (a label id is unique only within its kind).
fn id(item: &Value) -> Option<String> {
    let item = item.as_object()?;
    let id = item.get("id")?.as_str()?;
    Some(match item.get("kind").and_then(Value::as_str) {
        Some(kind) => format!("{kind}/{id}"),
        None => id.to_string(),
    })
}
