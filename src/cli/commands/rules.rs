//! Compatibility surface for retired loose admin-rule commands.
//!
//! The CLI clap subcommands
//! (`warden {profile,device,group,subnet,default} {allow,deny}`,
//! `warden rule undo`, `warden device rules prune`) still parse, and every
//! one of them refuses with [`LEGACY_RULES_RETIRED`]. Current operator policy
//! is expressed by Custom Lists mounted on profiles.

use anyhow::bail;

/// The direction that the Query Log rule picker adds to a Custom List.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Allow,
    Deny,
}

/// Prompt for `warden default {allow,deny}` without `--yes`.
pub const RULES_BATCH_DEFAULT_CONFIRM: &str =
    "This affects every unknown device on your network. Type DEFAULT to confirm: ";

/// Legacy loose admin rules and per-device allow/deny overlays no longer
/// participate in operator policy. Keep this error at every old writer so an
/// upgrade cannot acknowledge a policy edit that has no supported home.
pub const LEGACY_RULES_RETIRED: &str =
    "Legacy allow/deny rules and device overlays are retired. Create a Custom List and mount it on the target profile instead.";

/// The answer of every retired rule command.
pub fn reject_legacy_rule_write() -> anyhow::Result<()> {
    bail!(LEGACY_RULES_RETIRED)
}
