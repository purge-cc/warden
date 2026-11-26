//! The daemon's health: one level and its reasons, for every surface.
//!
//! `warden status`, `/healthz` and `/metrics` all read [`evaluate`], so they
//! cannot disagree about a host. The level answers one question first: would
//! DNS filter? Only "no" is [`HealthLevel::Failing`]. Anything else that needs
//! the operator is [`HealthLevel::Degraded`], because a load balancer should
//! keep a host that filters.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

use crate::api::operator_rule_jobs::OperatorRuleJobClient;
#[cfg(feature = "cluster")]
use crate::cluster::node_control::NodeController;
use crate::filter::FilterEngine;
use crate::lists::readiness::ReadinessGate;
use crate::lists::status::ListStatusRegistry;
use crate::upstream::ReloadableUpstream;

const SERVING_LAST_KNOWN_GOOD: &str = "serving_last_known_good";

/// Why a daemon that left the copy still needs a restart.
pub const RESTART_DUE_SENTENCE: &str = "This daemon booted on the last good copy, so Nodes and \
     the IP list refresh stay off. Run `systemctl restart purge-warden`.";

/// The discriminants are the values of `purge_warden_health_level`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HealthLevel {
    Ok = 0,
    /// DNS filters, and at least one reason needs the operator.
    Degraded = 1,
    /// DNS would not filter.
    Failing = 2,
}

impl HealthLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Degraded => "degraded",
            Self::Failing => "failing",
        }
    }
}

/// The code is the stable part: scripts and `/healthz` read it. Both are
/// strings on the wire, so an older client still shows a reason added later.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthReason {
    pub code: String,
    pub sentence: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Health {
    pub level: HealthLevel,
    pub reasons: Vec<HealthReason>,
}

impl Health {
    /// The sentence of the reason that this daemon serves the last good copy.
    pub fn last_known_good(&self) -> Option<&str> {
        self.reasons
            .iter()
            .find(|reason| reason.code == SERVING_LAST_KNOWN_GOOD)
            .map(|reason| reason.sentence.as_str())
    }

    /// Give that reason the words of the boot that set it.
    #[must_use]
    pub fn naming_the_copy(mut self, registry: Option<&ListStatusRegistry>) -> Self {
        let line = registry.and_then(|registry| registry.health().last_known_good_line.get());
        if let Some(line) = line {
            self.reasons
                .iter_mut()
                .filter(|reason| reason.code == SERVING_LAST_KNOWN_GOOD)
                .for_each(|reason| reason.sentence.clone_from(line));
        }
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HealthInputs {
    /// The readiness gate is open. An intentionally empty list counts. Safe
    /// mode leaves the gate open and refuses anyway, so it has its own input.
    pub filter_ready: bool,
    pub safe_mode: bool,
    pub primary_upstream_healthy: bool,
    pub serving_last_known_good: bool,
    pub restart_due: bool,
    pub copy_refresh_failed: bool,
    pub api_listener_failed: bool,
    pub nodes_runtime_problem: bool,
    pub operator_recovery_failed: bool,
}

/// Turn the inputs into a level and its reasons. Pure: no disk and no lock,
/// so a status poll stays cheap.
pub fn evaluate(inputs: HealthInputs) -> Health {
    let table = [
        (
            inputs.safe_mode,
            "safe_mode",
            "Safe mode refuses every DNS query. Fix the config and restart.",
        ),
        (
            !inputs.filter_ready,
            "filter_not_ready",
            "No filter generation is installed yet, so DNS refuses queries.",
        ),
        (
            inputs.serving_last_known_good,
            SERVING_LAST_KNOWN_GOOD,
            "DNS filters from the last-known-good copy of the config.",
        ),
        (inputs.restart_due, "restart_due", RESTART_DUE_SENTENCE),
        (
            inputs.copy_refresh_failed,
            "copy_refresh_failed",
            "The last refresh of the config copy failed; the journal has the error.",
        ),
        (
            !inputs.primary_upstream_healthy,
            "primary_upstream_down",
            "The primary upstream is failing. Blocked names stay blocked; allowed names need a working fallback upstream.",
        ),
        (
            inputs.api_listener_failed,
            "api_listener_not_started",
            "The API listener did not start; the journal has the error.",
        ),
        (
            inputs.nodes_runtime_problem,
            "nodes_runtime_problem",
            "The Nodes runtime reports a problem; `warden node status` shows it.",
        ),
        (
            inputs.operator_recovery_failed,
            "operator_rule_recovery_failed",
            "Operator-rule recovery failed, so rule changes stay unavailable; the journal has the error.",
        ),
    ];
    let reasons: Vec<HealthReason> = table
        .into_iter()
        .filter(|(active, ..)| *active)
        .map(|(_, code, sentence)| HealthReason {
            code: code.to_string(),
            sentence: sentence.to_string(),
        })
        .collect();
    let level = if !inputs.filter_ready || inputs.safe_mode {
        HealthLevel::Failing
    } else if reasons.is_empty() {
        HealthLevel::Ok
    } else {
        HealthLevel::Degraded
    };
    Health { level, reasons }
}

/// What the rest of the daemon reports. One per daemon, on the
/// [`ListStatusRegistry`] handle that IPC and HTTP readers already share and
/// that survives a reload.
#[derive(Debug, Default)]
pub struct HealthSignals {
    /// The gate the DNS handler reads. Set once at start.
    pub filter_gate: OnceLock<ReadinessGate>,
    /// Never cleared: restart is the supported way out of safe mode.
    pub safe_mode: AtomicBool,
    pub serving_last_known_good: AtomicBool,
    /// What the status surfaces say while that flag is set. Set once, by the
    /// boot that sets the flag.
    pub last_known_good_line: OnceLock<String>,
    /// Never cleared: a restart is what it asks for.
    pub restart_due: AtomicBool,
    pub copy_refresh_failed: AtomicBool,
    pub api_listener_failed: AtomicBool,
}

/// Read the inputs from what the daemon already holds. Atomics only.
///
/// Without a gate there is no readiness to read, so a loaded corpus is the
/// only evidence that DNS filters.
pub fn read_inputs(
    registry: Option<&ListStatusRegistry>,
    filter: &FilterEngine,
    upstream: Option<&ReloadableUpstream>,
    operator_rules: Option<&OperatorRuleJobClient>,
    #[cfg(feature = "cluster")] nodes: Option<&NodeController>,
) -> HealthInputs {
    #[cfg(feature = "cluster")]
    let nodes_runtime_problem = nodes.is_some_and(NodeController::has_runtime_problems);
    #[cfg(not(feature = "cluster"))]
    let nodes_runtime_problem = false;
    let unset = HealthSignals::default();
    let signals = registry.map_or(&unset, ListStatusRegistry::health);
    HealthInputs {
        filter_ready: signals
            .filter_gate
            .get()
            .map_or_else(|| filter.domain_count() > 0, ReadinessGate::is_open),
        safe_mode: signals.safe_mode.load(Ordering::Relaxed),
        primary_upstream_healthy: upstream.is_none_or(ReloadableUpstream::is_primary_healthy),
        serving_last_known_good: signals.serving_last_known_good.load(Ordering::Relaxed),
        restart_due: signals.restart_due.load(Ordering::Relaxed),
        copy_refresh_failed: signals.copy_refresh_failed.load(Ordering::Relaxed),
        api_listener_failed: signals.api_listener_failed.load(Ordering::Relaxed),
        nodes_runtime_problem,
        operator_recovery_failed: operator_rules
            .is_some_and(OperatorRuleJobClient::recovery_failed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inputs_of(registry: &ListStatusRegistry, filter: &FilterEngine) -> HealthInputs {
        read_inputs(
            Some(registry),
            filter,
            None,
            None,
            #[cfg(feature = "cluster")]
            None,
        )
    }

    const HEALTHY: HealthInputs = HealthInputs {
        filter_ready: true,
        safe_mode: false,
        primary_upstream_healthy: true,
        serving_last_known_good: false,
        restart_due: false,
        copy_refresh_failed: false,
        api_listener_failed: false,
        nodes_runtime_problem: false,
        operator_recovery_failed: false,
    };

    #[test]
    fn inputs_map_to_a_level_and_stable_codes() {
        let degraded_one =
            |inputs: HealthInputs, code: &'static str| (inputs, HealthLevel::Degraded, vec![code]);
        let table = [
            (HEALTHY, HealthLevel::Ok, vec![]),
            degraded_one(
                HealthInputs {
                    serving_last_known_good: true,
                    ..HEALTHY
                },
                "serving_last_known_good",
            ),
            degraded_one(
                HealthInputs {
                    restart_due: true,
                    ..HEALTHY
                },
                "restart_due",
            ),
            degraded_one(
                HealthInputs {
                    copy_refresh_failed: true,
                    ..HEALTHY
                },
                "copy_refresh_failed",
            ),
            degraded_one(
                HealthInputs {
                    primary_upstream_healthy: false,
                    ..HEALTHY
                },
                "primary_upstream_down",
            ),
            degraded_one(
                HealthInputs {
                    api_listener_failed: true,
                    ..HEALTHY
                },
                "api_listener_not_started",
            ),
            degraded_one(
                HealthInputs {
                    nodes_runtime_problem: true,
                    ..HEALTHY
                },
                "nodes_runtime_problem",
            ),
            degraded_one(
                HealthInputs {
                    operator_recovery_failed: true,
                    ..HEALTHY
                },
                "operator_rule_recovery_failed",
            ),
            (
                HealthInputs {
                    filter_ready: false,
                    ..HEALTHY
                },
                HealthLevel::Failing,
                vec!["filter_not_ready"],
            ),
            (
                HealthInputs {
                    safe_mode: true,
                    ..HEALTHY
                },
                HealthLevel::Failing,
                vec!["safe_mode"],
            ),
            (
                HealthInputs {
                    copy_refresh_failed: true,
                    primary_upstream_healthy: false,
                    ..HEALTHY
                },
                HealthLevel::Degraded,
                vec!["copy_refresh_failed", "primary_upstream_down"],
            ),
            (
                HealthInputs {
                    filter_ready: false,
                    primary_upstream_healthy: false,
                    ..HEALTHY
                },
                HealthLevel::Failing,
                vec!["filter_not_ready", "primary_upstream_down"],
            ),
        ];
        for (inputs, level, codes) in table {
            let health = evaluate(inputs);
            assert_eq!(health.level, level, "{inputs:?}");
            let got: Vec<&str> = health.reasons.iter().map(|r| r.code.as_str()).collect();
            assert_eq!(got, codes, "{inputs:?}");
            for reason in &health.reasons {
                assert!(reason.sentence.ends_with('.'), "{reason:?}");
            }
        }
    }

    #[test]
    fn the_readiness_gate_decides_whether_dns_filters() {
        let filter = FilterEngine::new();
        let registry = ListStatusRegistry::new(&[]);
        assert!(
            !inputs_of(&registry, &filter).filter_ready,
            "no gate and no corpus"
        );

        let gate = ReadinessGate::new(false);
        registry.health().filter_gate.set(gate.clone()).unwrap();
        assert!(!inputs_of(&registry, &filter).filter_ready);

        gate.open();
        let inputs = inputs_of(&registry, &filter);
        assert!(inputs.filter_ready, "an empty list with an open gate");
        assert_eq!(inputs, HEALTHY);
    }

    #[test]
    fn signals_reach_the_inputs() {
        let registry = ListStatusRegistry::new(&[]);
        let signals = registry.health();
        for flag in [
            &signals.safe_mode,
            &signals.serving_last_known_good,
            &signals.restart_due,
            &signals.copy_refresh_failed,
            &signals.api_listener_failed,
        ] {
            flag.store(true, Ordering::Relaxed);
        }
        let inputs = inputs_of(&registry, &FilterEngine::new());
        assert_eq!(
            inputs,
            HealthInputs {
                filter_ready: false,
                safe_mode: true,
                primary_upstream_healthy: true,
                serving_last_known_good: true,
                restart_due: true,
                copy_refresh_failed: true,
                api_listener_failed: true,
                nodes_runtime_problem: false,
                operator_recovery_failed: false,
            }
        );
    }
}
