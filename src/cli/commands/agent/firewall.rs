//! The firewall part of `warden agent enable` and `warden agent disable`.
//!
//! Warden changes no firewall rule: the binary runs as the daemon's user,
//! and the rule is the operator's. firewalld refuses that user every
//! rich-rule read, so Warden never knows whether a rule is there. This
//! module reads only where firewall-cmd and systemctl are, whether systemd
//! says firewalld runs, its active zones and default zone, and the route
//! tables. Then it prints the commands root runs on this host, in order, the
//! root commands that check them, and the section of the firewall guide for
//! the case. A read that fails or runs out of time leaves the zone unknown,
//! and an unknown zone prints as ZONE, never as a guess.

use std::cell::OnceCell;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use super::setup::{route, RTF_REJECT};
use crate::api::listener::same_socket;
use crate::config::cidr::Cidr;
use crate::config::schema::ConfigV1;

/// The indent of a command line, which holds one command. Prose lines have
/// none.
pub const INDENT: &str = "  ";
/// The command that prints the `disable` block again, each command on one
/// line.
pub const DISABLE_COMMAND: &str = "warden agent disable";
/// The last line of each block: the section of the firewall guide for its
/// case.
pub const GUIDE_OPEN: &str = "Firewall guide: https://docs.purge.cc/agent/set-up/#firewall-open";
pub const GUIDE_ZONE: &str = "Firewall guide: https://docs.purge.cc/agent/set-up/#firewall-zone";
pub const GUIDE_UNCLEAR: &str =
    "Firewall guide: https://docs.purge.cc/agent/set-up/#firewall-unclear";
pub const GUIDE_STOPPED: &str =
    "Firewall guide: https://docs.purge.cc/agent/set-up/#firewall-stopped";
pub const GUIDE_CLOSE: &str = "Firewall guide: https://docs.purge.cc/agent/set-up/#firewall-close";
/// The first line when systemd says firewalld runs.
pub const HEAD_RUNNING: &str = "Firewall: firewalld is running. Warden changes no firewall rule.";
/// The first lines when nothing says whether firewalld runs, then
/// [`STATE_COMMAND`] and what it prints.
pub const HEAD_UNCLEAR: [&str; 2] = [
    "Firewall: Warden changes no firewall rule. It could not tell whether",
    "firewalld runs. First, run this command as root on this Warden host:",
];
/// Printed as [`INDENT`], the sudo prefix, then this.
pub const STATE_COMMAND: &str = "firewall-cmd --state";
pub const STATE_RESULT: [&str; 3] = [
    "It prints running, or not running after about 10 seconds.",
    "If it prints running, do the steps below.",
    "If it prints not running, stop here and see the firewall guide below.",
];
/// Before the commands, when a source has no zone.
pub const ZONE_NOTE: [&str; 3] = [
    "Where a command has ZONE, Warden could not find the firewalld zone",
    "of its source. Put that zone in place of ZONE in each command and",
    "in each check. To find the zone, see the firewall guide below.",
];
/// Who runs the commands, where, and in which order.
pub const RUN_ENABLE: [&str; 2] = [
    "Before the agent connects, run these commands as root on this",
    "Warden host, in this order:",
];
pub const RUN_DISABLE: &str = "Run these commands as root on this Warden host, in this order:";
/// After the add lines, and after the remove lines.
pub const ADD_NOTE: [&str; 3] = [
    "A command without --permanent opens the port now.",
    "A command with --permanent keeps it open after a reboot or reload.",
    "No reload is needed.",
];
pub const REMOVE_NOTE: [&str; 4] = [
    "A command without --permanent removes the rule now.",
    "A command with --permanent keeps it removed after a reboot or reload.",
    "No reload is needed.",
    "Another rule, in this zone or another, can still open the port.",
];
/// Before the checks: each is its command with --query-rich-rule.
pub const CHECK: &str = "To check, run these commands as root on this Warden host.";
pub const CHECK_YES: &str = "Each must print yes:";
pub const CHECK_NO: &str = "Each must print no:";
/// The first line when firewalld does not run, or has no firewall-cmd.
pub const NOT_RUNNING_HEAD: &str = "Firewall: firewalld is not running on this Warden host.";
pub const NO_FIREWALL_CMD_HEAD: &str =
    "Firewall: Warden found no firewall-cmd on this Warden host.";
/// Printed as this, then one source, a line for each.
pub const SOURCE: &str = "Source: ";
/// What to allow in another firewall, when firewalld does not run.
pub const NOT_RUNNING_ENABLE_HEAD: &str =
    "Warden changes no firewall rule. If another firewall runs on this";
pub const NOT_RUNNING_ENABLE_TAIL: [&str; 2] = [
    "Do this as root on this Warden host. The firewall guide has the",
    "commands for ufw and nftables. With no firewall, nothing is needed.",
];
/// With firewall-cmd there: the run that gives the firewalld commands once
/// firewalld starts.
pub const LATER_ENABLE: &str = "firewalld commands, run this command on this Warden host:";
/// What stays on disable, when firewalld does not run.
pub const NOT_RUNNING_DISABLE_TAIL: [&str; 3] = [
    "firewall that holds it. To close the port, remove that rule as root",
    "on this Warden host. The firewall guide has the commands for ufw",
    "and nftables.",
];
pub const LATER_DISABLE: [&str; 3] = [
    "If firewalld starts later, a rule added with --permanent applies",
    "again. Then, to get the commands that remove it, run this command",
    "on this Warden host:",
];
/// On a shared listener, disable: when agents lose access, on the
/// already-off branch, then on the written one.
pub const SHARED_OFF: [&str; 2] = [
    "Agents cannot connect once the daemon applies the config, because",
    "/mcp is off. warden status shows whether agent access still runs.",
];
pub const SHARED_WRITTEN: &str =
    "Once the reload succeeds, agents cannot connect, because /mcp is off.";
/// The TUI note after a block whose root command lines wrap, then the
/// command that prints them on one line each.
pub const WRAP_NOTE: [&str; 3] = [
    "This window wraps long commands, and a mouse selection breaks them.",
    "To get each command on one line, run this command in a shell on",
    "this Warden host. It changes nothing and issues no new secret:",
];

/// The longest one call may take.
const CALL_CAP: Duration = Duration::from_secs(5);
/// The longest all the calls of one run may take.
const RUN_CAP: Duration = Duration::from_secs(10);
/// More than any zone list holds: longer output reads as unknown, never as
/// a list cut short.
const OUTPUT_CAP: u64 = 1 << 20;

/// Routes of `/proc/net/ipv6_route` that say nothing about where a source
/// comes in: cached host routes and the host's own addresses.
const RTF_CACHE: u32 = 0x0100_0000;
const RTF_LOCAL: u32 = 0x8000_0000;

/// What the firewall part reads of the host. Tests give their own.
pub(crate) trait Host {
    /// The exit code and the stdout of `program` (an absolute path) run with
    /// `args`. `None` when it does not start, ends on a signal, runs past
    /// `timeout`, or prints more than [`OUTPUT_CAP`] or no UTF-8.
    fn run(&self, program: &Path, args: &[&str], timeout: Duration) -> Option<(i32, String)>;
    fn exists(&self, path: &Path) -> bool;
    fn read(&self, path: &Path) -> Option<String>;
}

/// The host the CLI and the TUI read.
#[cfg(not(test))]
pub(crate) fn host() -> &'static dyn Host {
    &System
}

/// Unit tests read nothing of the build host: off loopback they get the
/// text for a host without firewall-cmd.
#[cfg(test)]
pub(crate) fn host() -> &'static dyn Host {
    &Inert
}

/// This host, with no shell: the program by its absolute path, its
/// arguments as they are, no stdin, stderr dropped, the C locale, and a
/// kill at the timeout.
struct System;

impl Host for System {
    fn run(&self, program: &Path, args: &[&str], timeout: Duration) -> Option<(i32, String)> {
        let start = Instant::now();
        let mut child = Command::new(program)
            .args(args)
            .env_clear()
            .env("LC_ALL", "C")
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        let stdout = child.stdout.take()?;
        let (tx, rx) = std::sync::mpsc::channel();
        // A thread drains the pipe, so a full pipe never stalls the child.
        std::thread::spawn(move || {
            let mut out = Vec::new();
            let read = stdout.take(OUTPUT_CAP + 1).read_to_end(&mut out);
            let _ = tx.send(read.map(|_| out));
        });
        let out = rx.recv_timeout(timeout).ok().and_then(Result::ok);
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Some(status),
                Ok(None) if out.is_some() && start.elapsed() < timeout => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                _ => break None,
            }
        };
        if status.is_none() {
            let _ = child.kill();
            let _ = child.wait();
        }
        // No code: a signal ended it.
        let code = status?.code()?;
        let out = out.filter(|out| out.len() as u64 <= OUTPUT_CAP)?;
        Some((code, String::from_utf8(out).ok()?))
    }

    fn exists(&self, path: &Path) -> bool {
        path.exists()
    }

    fn read(&self, path: &Path) -> Option<String> {
        std::fs::read_to_string(path).ok()
    }
}

/// A host with nothing on it.
#[cfg(test)]
struct Inert;

#[cfg(test)]
impl Host for Inert {
    fn run(&self, _: &Path, _: &[&str], _: Duration) -> Option<(i32, String)> {
        None
    }

    fn exists(&self, _: &Path) -> bool {
        false
    }

    fn read(&self, _: &Path) -> Option<String> {
        None
    }
}

/// What else the agent listener serves: a rule for its port admits those
/// too.
#[derive(Clone, Copy, Default)]
pub(crate) struct Shared {
    api: bool,
    nodes: bool,
}

impl Shared {
    /// By `config`, for the agent listener at `listen`.
    pub(crate) fn of(config: &ConfigV1, listen: SocketAddr) -> Self {
        Self {
            api: config.api.enabled,
            nodes: config
                .node
                .control_listen
                .is_some_and(|control| same_socket(control, listen)),
        }
    }

    fn services(self) -> Option<&'static str> {
        match (self.api, self.nodes) {
            (true, true) => Some("the REST API and the Nodes endpoint"),
            (true, false) => Some("the REST API"),
            (false, true) => Some("the Nodes endpoint"),
            (false, false) => None,
        }
    }
}

/// The command that prints the `enable` block again, each command on one
/// line: the same run, which then changes nothing and issues no new secret.
/// An IPv6 listen is quoted, so that no shell reads its brackets as a
/// pattern.
pub(crate) fn enable_command(listen: SocketAddr, name: &str) -> String {
    let listen = match listen {
        SocketAddr::V6(listen) => format!("'{listen}'"),
        SocketAddr::V4(listen) => listen.to_string(),
    };
    format!("warden agent enable --listen {listen} --name {name}")
}

/// Whether `line` is a command line for root: [`INDENT`], the sudo prefix
/// when the host has sudo, then firewall-cmd. A `warden` line is not one.
pub(crate) fn is_root_command(line: &str) -> bool {
    line.strip_prefix(INDENT)
        .map(|rest| rest.strip_prefix("sudo ").unwrap_or(rest))
        .is_some_and(|rest| rest.starts_with("firewall-cmd "))
}

/// The firewall part of `enable` for agents at `listen` from `allow_from`
/// with credential `name`, a line each, the last one blank. Nothing for a
/// loopback listen or when no source needs a rule.
pub(crate) fn enable_lines(
    host: &dyn Host,
    listen: SocketAddr,
    allow_from: &[String],
    shared: Shared,
    name: &str,
) -> Vec<String> {
    let Some(text) = Text::new(host, listen, allow_from) else {
        return Vec::new();
    };
    let shared = text.shared(shared);
    let mut out = match firewalld(host) {
        Firewalld::Absent => text.stopped_enable(None, shared),
        Firewalld::Stopped => text.stopped_enable(Some(&enable_command(listen, name)), shared),
        Firewalld::Unclear => text.enable(false, &survey(host, None, &text, listen), shared),
        Firewalld::Running(probe) => {
            text.enable(true, &survey(host, Some(&probe), &text, listen), shared)
        }
    };
    out.push(String::new());
    out
}

/// The firewall part of `disable`, as [`enable_lines`]: the commands that
/// remove the rules, except on a listener that still serves something else.
/// `written`: this run turned agent access off, so a reload follows; else it
/// was off already.
pub(crate) fn disable_lines(
    host: &dyn Host,
    listen: SocketAddr,
    allow_from: &[String],
    shared: Shared,
    written: bool,
) -> Vec<String> {
    let Some(text) = Text::new(host, listen, allow_from) else {
        return Vec::new();
    };
    // A shared listener needs no call: its rules stay whatever they are.
    let mut out = if let Some(services) = shared.services() {
        text.keep_open(services, written)
    } else {
        match firewalld(host) {
            Firewalld::Absent => text.stopped_disable(false),
            Firewalld::Stopped => text.stopped_disable(true),
            Firewalld::Unclear => text.disable(false, &survey(host, None, &text, listen)),
            Firewalld::Running(probe) => {
                text.disable(true, &survey(host, Some(&probe), &text, listen))
            }
        }
    };
    out.push(String::new());
    out
}

/// The host with the deadline of one run: each call gets what is left, at
/// most [`CALL_CAP`], and none starts once it has passed. A call that runs
/// out of time leaves the next ones their own.
struct Probe<'a> {
    host: &'a dyn Host,
    deadline: Instant,
    firewall_cmd: PathBuf,
}

impl Probe<'_> {
    fn call(&self, program: &Path, args: &[&str]) -> Option<(i32, String)> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        (!left.is_zero()).then_some(())?;
        self.host.run(program, args, left.min(CALL_CAP))
    }

    /// The stdout of firewall-cmd with `args`, when it exits 0.
    fn firewall_cmd(&self, args: &[&str]) -> Option<String> {
        self.call(&self.firewall_cmd, args)
            .and_then(|(code, out)| (code == 0).then_some(out))
    }
}

/// The program `name` in the first of `dirs` that has it: never one from PATH.
fn program(host: &dyn Host, name: &str, dirs: &[&str]) -> Option<PathBuf> {
    dirs.iter()
        .map(|dir| Path::new(dir).join(name))
        .find(|path| host.exists(path))
}

/// What this host says of firewalld. systemd decides.
enum Firewalld<'a> {
    /// No firewall-cmd in /usr/bin or /usr/sbin.
    Absent,
    /// `systemctl is-active firewalld` exits 3 or 4: not active, or no such
    /// unit.
    Stopped,
    /// No systemctl, or `is-active` gives another exit, none, or no answer
    /// in time: `/run/firewalld` outlives a stop, so nothing else says. No
    /// firewall-cmd call, since one to a stopped firewalld waits about 10 s
    /// for D-Bus.
    Unclear,
    Running(Probe<'a>),
}

fn firewalld(host: &dyn Host) -> Firewalld<'_> {
    let Some(firewall_cmd) = program(host, "firewall-cmd", &["/usr/bin", "/usr/sbin"]) else {
        return Firewalld::Absent;
    };
    let Some(systemctl) = program(host, "systemctl", &["/usr/bin", "/bin"]) else {
        return Firewalld::Unclear;
    };
    let probe = Probe {
        host,
        deadline: Instant::now() + RUN_CAP,
        firewall_cmd,
    };
    match probe.call(&systemctl, &["is-active", "firewalld"]) {
        Some((0, _)) => Firewalld::Running(probe),
        Some((3 | 4, _)) => Firewalld::Stopped,
        _ => Firewalld::Unclear,
    }
}

/// One source of a rule, and the zone that gets its traffic now: `None`
/// when unknown.
struct Source {
    cidr: Cidr,
    zone: Option<String>,
}

/// Each source's zone: one `--get-active-zones` call, and one
/// `--get-default-zone` call when a source needs it. No call without
/// `probe`.
fn survey(host: &dyn Host, probe: Option<&Probe>, text: &Text, listen: SocketAddr) -> Vec<Source> {
    let read = |args: &[&str]| probe.and_then(|probe| probe.firewall_cmd(args));
    let zones = read(&["--get-active-zones"]).and_then(|out| active_zones(&out));
    let routes = routes(host);
    let default = OnceCell::new();
    text.cidrs
        .iter()
        .map(|&cidr| {
            let iface = iface_of(cidr, &routes, listen.ip());
            let zone = zones.as_deref().and_then(|zones| {
                zone_of(cidr, zones, iface.as_deref(), || {
                    default
                        .get_or_init(|| {
                            read(&["--get-default-zone"])
                                .map(|out| out.trim().to_owned())
                                .filter(|zone| safe_zone(zone))
                        })
                        .clone()
                })
            });
            Source { cidr, zone }
        })
        .collect()
}

/// A zone of `--get-active-zones`; `name` is `None` when it is not safe to print.
struct Zone {
    name: Option<String>,
    interfaces: Vec<String>,
    sources: Vec<Cidr>,
}

/// `--get-active-zones`: each zone name on a line of its own, then its
/// indented `interfaces:` and `sources:` lines. `None` for a layout this
/// does not know, or for a source that is no address (an `ipset:` or a MAC):
/// its members need another call.
fn active_zones(text: &str) -> Option<Vec<Zone>> {
    let mut zones: Vec<Zone> = Vec::new();
    for line in text.lines().filter(|line| !line.trim().is_empty()) {
        if !line.starts_with(char::is_whitespace) {
            // A note after the name, such as "(default)", is not part of it.
            let name = line.split_whitespace().next()?;
            zones.push(Zone {
                name: safe_zone(name).then(|| name.to_owned()),
                interfaces: Vec::new(),
                sources: Vec::new(),
            });
            continue;
        }
        let zone = zones.last_mut()?;
        match line.trim().split_once(':') {
            Some(("interfaces", names)) => zone
                .interfaces
                .extend(names.split_whitespace().map(str::to_owned)),
            Some(("sources", sources)) => {
                for source in sources.split_whitespace() {
                    zone.sources.push(Cidr::parse(source).ok()?);
                }
            }
            _ => {}
        }
    }
    Some(zones)
}

/// The zone firewalld gives the traffic of `cidr`: that of the one source
/// binding that holds all of it, else that of the zone that lists `iface`,
/// else the default zone. `None` (unknown) for a binding inside it, two
/// that hold it, or no interface.
fn zone_of(
    cidr: Cidr,
    zones: &[Zone],
    iface: Option<&str>,
    default: impl FnOnce() -> Option<String>,
) -> Option<String> {
    let bindings = || {
        zones
            .iter()
            .flat_map(|zone| zone.sources.iter().map(move |source| (zone, *source)))
    };
    if bindings().any(|(_, source)| source.within(cidr) && source != cidr) {
        return None;
    }
    let mut holders = bindings().filter(|(_, source)| cidr.within(*source));
    match (holders.next(), holders.next()) {
        (Some((zone, _)), None) => return zone.name.clone(),
        (Some(_), Some(_)) => return None,
        (None, _) => {}
    }
    let iface = iface?;
    let mut listing = zones
        .iter()
        .filter(|zone| zone.interfaces.iter().any(|name| name == iface));
    match (listing.next(), listing.next()) {
        (Some(zone), None) => zone.name.clone(),
        (None, _) => default(),
        (Some(_), Some(_)) => None,
    }
}

/// The routes of this host, both families: where each goes, its interface
/// and its metric. A table that cannot be read adds none.
fn routes(host: &dyn Host) -> Vec<(Cidr, String, u32)> {
    let table = |path: &str| host.read(Path::new(path)).unwrap_or_default();
    let (v4, v6) = (table("/proc/net/route"), table("/proc/net/ipv6_route"));
    v4.lines()
        .filter_map(route)
        .filter_map(|route| {
            let prefix = route.mask.leading_ones();
            (route.mask.count_ones() == prefix).then_some(())?;
            let network = Ipv4Addr::from(route.destination);
            let cidr = Cidr::parse(&format!("{network}/{prefix}")).ok()?;
            Some((cidr, route.iface.to_owned(), route.metric))
        })
        .chain(v6.lines().filter_map(route6))
        .collect()
}

/// A line of `/proc/net/ipv6_route`: destination, its prefix length, source,
/// its length, next hop, metric, reference and use counts, flags, all hex,
/// then the interface.
fn route6(line: &str) -> Option<(Cidr, String, u32)> {
    let fields: Vec<&str> = line.split_whitespace().collect();
    let hex = |index: usize| u32::from_str_radix(fields.get(index)?, 16).ok();
    let network = Ipv6Addr::from(u128::from_str_radix(fields.first()?, 16).ok()?);
    let (prefix, metric, flags) = (hex(1)?, hex(5)?, hex(8)?);
    let iface = *fields.get(9)?;
    (flags & (RTF_REJECT | RTF_LOCAL | RTF_CACHE) == 0).then_some(())?;
    let cidr = Cidr::parse(&format!("{network}/{prefix}")).ok()?;
    Some((cidr, iface.to_owned(), metric))
}

/// The interface the traffic of `cidr` comes in on: that of the longest route
/// that holds all of it (so a route of its own wins over the default one),
/// else that of the listen address. `None` when a route inside `cidr` uses
/// another interface, since its sources come in on more than one, or when
/// the name is not safe to print.
fn iface_of(cidr: Cidr, routes: &[(Cidr, String, u32)], listen: IpAddr) -> Option<String> {
    let toward = |target: Cidr| {
        routes
            .iter()
            .filter(|(network, ..)| target.within(*network))
            .max_by_key(|(network, _, metric)| (prefix(*network), std::cmp::Reverse(*metric)))
    };
    let listen = listen.to_canonical();
    let own = if listen.is_unspecified() {
        None
    } else {
        Cidr::parse(&listen.to_string()).ok()
    };
    let (_, iface, _) = toward(cidr).or_else(|| own.and_then(&toward))?;
    let split = routes
        .iter()
        .any(|(network, other, _)| network.within(cidr) && other != iface);
    (!split && safe_iface(iface)).then(|| iface.clone())
}

fn prefix(cidr: Cidr) -> u8 {
    match cidr {
        Cidr::V4 { prefix, .. } | Cidr::V6 { prefix, .. } => prefix,
    }
}

fn family(cidr: Cidr) -> &'static str {
    match cidr {
        Cidr::V4 { .. } => "ipv4",
        Cidr::V6 { .. } => "ipv6",
    }
}

/// A zone name firewall-cmd takes and a terminal shows as it is.
fn safe_zone(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.+-".contains(&byte))
}

fn safe_iface(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.:@-".contains(&byte))
}

/// The sources a rule is for, canonical, in `allow_from` order, each once: no
/// loopback one, which firewalld always accepts, and none of a family the
/// listen does not take. A `[::]` listen takes both: the listener clears
/// IPV6_V6ONLY.
fn rule_sources(listen: SocketAddr, allow_from: &[String]) -> Vec<Cidr> {
    let (v4, v6) = match listen.ip().to_canonical() {
        IpAddr::V4(_) => (true, false),
        IpAddr::V6(ip) => (ip.is_unspecified(), true),
    };
    let loopback = Cidr::V4 {
        network: u32::from(Ipv4Addr::new(127, 0, 0, 0)),
        prefix: 8,
    };
    let mut cidrs = Vec::new();
    for cidr in allow_from
        .iter()
        .filter_map(|entry| Cidr::parse(entry).ok())
    {
        let wanted = match cidr {
            Cidr::V4 { .. } => v4 && !cidr.within(loopback),
            Cidr::V6 { network, prefix } => v6 && (network, prefix) != (1, 128),
        };
        if wanted && !cidrs.contains(&cidr) {
            cidrs.push(cidr);
        }
    }
    cidrs
}

/// What every line of a block shares.
struct Text {
    /// Before each root command, when the host has sudo.
    sudo: &'static str,
    port: u16,
    cidrs: Vec<Cidr>,
}

impl Text {
    fn new(host: &dyn Host, listen: SocketAddr, allow_from: &[String]) -> Option<Self> {
        if listen.ip().to_canonical().is_loopback() {
            return None;
        }
        let cidrs = rule_sources(listen, allow_from);
        // shortcut: /usr/bin/sudo only, as on every merged-/usr target; look
        // at /bin/sudo too once a host without merged /usr is reported.
        let sudo = if host.exists(Path::new("/usr/bin/sudo")) {
            "sudo "
        } else {
            ""
        };
        (!cidrs.is_empty()).then_some(Self {
            sudo,
            port: listen.port(),
            cidrs,
        })
    }

    fn root(&self, command: &str) -> String {
        format!("{INDENT}{}{command}", self.sudo)
    }

    /// What else a rule for the port opens, on a listener that serves more
    /// than `/mcp`.
    fn shared(&self, shared: Shared) -> Vec<String> {
        let port = self.port;
        shared.services().map_or_else(Vec::new, |services| {
            vec![
                format!("TCP {port} also serves {services}."),
                format!("A rule for TCP {port} opens the whole port, not only /mcp."),
            ]
        })
    }

    /// Each source's rule with `verb` (add, remove or query): the runtime
    /// line, then the `--permanent` one, in its zone or ZONE. A check line
    /// is the line of its command with the verb query, from the same rule.
    fn lines(&self, sources: &[Source], verb: &str) -> Vec<String> {
        let mut out = Vec::new();
        for source in sources {
            let zone = source.zone.as_deref().unwrap_or("ZONE");
            let rule = format!(
                "rule family=\"{}\" source address=\"{}\" port port=\"{}\" protocol=\"tcp\" \
                 accept",
                family(source.cidr),
                source.cidr,
                self.port
            );
            for permanent in ["", "--permanent "] {
                out.push(self.root(&format!(
                    "firewall-cmd {permanent}--zone={zone} --{verb}-rich-rule='{rule}'"
                )));
            }
        }
        out
    }

    /// The lines of a firewalld block before its commands: the header,
    /// which with `running` false asks root to run `--state` first, then
    /// `shared`, then the ZONE note when a source has no zone.
    fn opening(&self, running: bool, sources: &[Source], shared: Vec<String>) -> Vec<String> {
        let mut out = Vec::new();
        if running {
            out.push(HEAD_RUNNING.to_owned());
        } else {
            out.extend(HEAD_UNCLEAR.map(str::to_owned));
            out.push(self.root(STATE_COMMAND));
            out.extend(STATE_RESULT.map(str::to_owned));
        }
        out.extend(shared);
        if sources.iter().any(|source| source.zone.is_none()) {
            out.extend(ZONE_NOTE.map(str::to_owned));
        }
        out
    }

    /// The add lines of each source, then the checks that must print yes.
    fn enable(&self, running: bool, sources: &[Source], shared: Vec<String>) -> Vec<String> {
        let mut out = self.opening(running, sources, shared);
        out.extend(RUN_ENABLE.map(str::to_owned));
        out.extend(self.lines(sources, "add"));
        out.extend(ADD_NOTE.map(str::to_owned));
        out.extend([CHECK, CHECK_YES].map(str::to_owned));
        out.extend(self.lines(sources, "query"));
        let guide = if !running {
            GUIDE_UNCLEAR
        } else if sources.iter().any(|source| source.zone.is_none()) {
            GUIDE_ZONE
        } else {
            GUIDE_OPEN
        };
        out.push(guide.to_owned());
        out
    }

    /// As [`Text::enable`], with the remove lines and checks that must print
    /// no.
    fn disable(&self, running: bool, sources: &[Source]) -> Vec<String> {
        let mut out = self.opening(running, sources, Vec::new());
        out.push(RUN_DISABLE.to_owned());
        out.extend(self.lines(sources, "remove"));
        out.extend(REMOVE_NOTE.map(str::to_owned));
        out.extend([CHECK, CHECK_NO].map(str::to_owned));
        out.extend(self.lines(sources, "query"));
        out.push(if running { GUIDE_CLOSE } else { GUIDE_UNCLEAR }.to_owned());
        out
    }

    /// The first line when firewalld does not run: `stopped` when systemd
    /// says so, else there is no firewall-cmd.
    fn stopped_head(stopped: bool) -> String {
        if stopped {
            NOT_RUNNING_HEAD
        } else {
            NO_FIREWALL_CMD_HEAD
        }
        .to_owned()
    }

    /// The sources to allow in another firewall. `rerun`, the `warden` line
    /// that gives the firewalld commands once firewalld starts, is there
    /// when firewall-cmd is.
    fn stopped_enable(&self, rerun: Option<&str>, shared: Vec<String>) -> Vec<String> {
        let port = self.port;
        let mut out = vec![Self::stopped_head(rerun.is_some())];
        out.extend(shared);
        out.push(NOT_RUNNING_ENABLE_HEAD.to_owned());
        out.push(format!(
            "Warden host, allow TCP {port} in it from these sources only:"
        ));
        out.extend(self.cidrs.iter().map(|cidr| format!("{SOURCE}{cidr}")));
        out.extend(NOT_RUNNING_ENABLE_TAIL.map(str::to_owned));
        if let Some(rerun) = rerun {
            out.push(format!(
                "If firewalld starts later, it filters TCP {port}. Then, to get the"
            ));
            out.push(LATER_ENABLE.to_owned());
            // A warden line has no sudo: the wrapper switches user itself.
            out.push(format!("{INDENT}{rerun}"));
        }
        out.push(GUIDE_STOPPED.to_owned());
        out
    }

    /// What stays on disable when firewalld does not run: `stopped` when
    /// systemd says so, and firewall-cmd is there.
    fn stopped_disable(&self, stopped: bool) -> Vec<String> {
        let port = self.port;
        let mut out = vec![
            Self::stopped_head(stopped),
            format!("Warden changes no firewall rule. Any rule for TCP {port} stays in the"),
        ];
        out.extend(NOT_RUNNING_DISABLE_TAIL.map(str::to_owned));
        if stopped {
            out.extend(LATER_DISABLE.map(str::to_owned));
            out.push(format!("{INDENT}{DISABLE_COMMAND}"));
        }
        out.push(GUIDE_STOPPED.to_owned());
        out
    }

    /// On disable, a listener that still serves `services` keeps its rules.
    fn keep_open(&self, services: &str, written: bool) -> Vec<String> {
        let port = self.port;
        let mut out = vec![
            format!("Firewall: leave any rule for TCP {port} in place."),
            format!("The port still serves {services}."),
        ];
        if written {
            out.push(SHARED_WRITTEN.to_owned());
        } else {
            out.extend(SHARED_OFF.map(str::to_owned));
        }
        out.push(GUIDE_CLOSE.to_owned());
        out
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::cell::RefCell;

    use super::*;

    const IS_ACTIVE: &str = "/usr/bin/systemctl is-active firewalld";
    const ZONES: &str = "/usr/bin/firewall-cmd --get-active-zones";
    const DEFAULT: &str = "/usr/bin/firewall-cmd --get-default-zone";

    /// The listen and the sources of the pins.
    const LISTEN: &str = "10.77.4.5:8053";
    const ONE: &str = "10.77.4.0/24";
    const TWO: &str = "10.77.5.0/24";

    /// A host as a test sets it up: the paths that exist, the exit code and
    /// the stdout of each argv that gives one (any other gives none, as on a
    /// signal or a timeout), the files, and the calls made with their
    /// timeouts.
    #[derive(Default)]
    struct Fake {
        paths: Vec<String>,
        replies: Vec<(String, i32, String)>,
        files: Vec<(String, String)>,
        calls: RefCell<Vec<(String, Duration)>>,
    }

    impl Host for Fake {
        fn run(&self, program: &Path, args: &[&str], timeout: Duration) -> Option<(i32, String)> {
            let argv = std::iter::once(program.display().to_string())
                .chain(args.iter().map(|arg| (*arg).to_owned()))
                .collect::<Vec<_>>()
                .join(" ");
            self.calls.borrow_mut().push((argv.clone(), timeout));
            self.replies
                .iter()
                .find(|(want, ..)| *want == argv)
                .map(|(_, code, out)| (*code, out.clone()))
        }

        fn exists(&self, path: &Path) -> bool {
            self.paths.iter().any(|have| Path::new(have) == path)
        }

        fn read(&self, path: &Path) -> Option<String> {
            self.files
                .iter()
                .find(|(have, _)| Path::new(have) == path)
                .map(|(_, text)| text.clone())
        }
    }

    impl Fake {
        fn with(paths: &[&str]) -> Self {
            Self {
                paths: paths.iter().map(|path| (*path).to_owned()).collect(),
                ..Self::default()
            }
        }

        /// firewalld running under systemd, sudo, the LAN and the default
        /// route on ens18, and a zone list refused with rc 253, as without
        /// polkit.
        fn running() -> Self {
            Self::with(&[
                "/usr/bin/sudo",
                "/usr/bin/firewall-cmd",
                "/usr/bin/systemctl",
            ])
            .reply(IS_ACTIVE, "active\n")
            .exit(ZONES, 253)
            .routes(&[
                route_line("ens18", "0.0.0.0/0", "10.10.1.1", 100),
                route_line("ens18", "10.10.1.0/24", "0.0.0.0", 100),
            ])
        }

        /// As [`Fake::running`], with ens18 in zone public.
        // The --get-active-zones layout step 0 measured (firewalld 2.4.4, as
        // the daemon's user with polkit): a zone name, maybe "(default)",
        // then two-space-indented "interfaces:" and "sources:" lines.
        fn public() -> Self {
            Self::running().reply(ZONES, "public (default)\n  interfaces: ens18\n")
        }

        /// `argv` exits 0 and prints `out`.
        fn reply(self, argv: &str, out: &str) -> Self {
            self.answer(argv, Some((0, out)))
        }

        /// `argv` exits `code` and prints nothing.
        fn exit(self, argv: &str, code: i32) -> Self {
            self.answer(argv, Some((code, "")))
        }

        /// `argv` gives no exit code: a signal, a spawn failure or the cap.
        fn silent(self, argv: &str) -> Self {
            self.answer(argv, None)
        }

        fn answer(mut self, argv: &str, answer: Option<(i32, &str)>) -> Self {
            self.replies.retain(|(want, ..)| want != argv);
            if let Some((code, out)) = answer {
                self.replies.push((argv.to_owned(), code, out.to_owned()));
            }
            self
        }

        fn routes(mut self, lines: &[String]) -> Self {
            self.files.retain(|(path, _)| path != "/proc/net/route");
            let header = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT";
            self.files.push((
                "/proc/net/route".to_owned(),
                format!("{header}\n{}\n", lines.join("\n")),
            ));
            self
        }

        fn calls(&self) -> Vec<String> {
            self.calls
                .borrow()
                .iter()
                .map(|(argv, _)| argv.clone())
                .collect()
        }
    }

    /// A `/proc/net/route` line: the kernel prints each address word in its
    /// own byte order.
    fn route_line(iface: &str, cidr: &str, gateway: &str, metric: u32) -> String {
        let word = |ip: &str| {
            format!(
                "{:08X}",
                u32::from_ne_bytes(ip.parse::<Ipv4Addr>().unwrap().octets())
            )
        };
        let (network, prefix) = cidr.split_once('/').unwrap();
        let mask = u32::MAX
            .checked_shl(32 - prefix.parse::<u32>().unwrap())
            .unwrap_or(0);
        let flags = if gateway == "0.0.0.0" { 0x1 } else { 0x3 };
        format!(
            "{iface}\t{}\t{}\t{flags:04X}\t0\t0\t{metric}\t{}\t0\t0\t0",
            word(network),
            word(gateway),
            word(&Ipv4Addr::from(mask).to_string())
        )
    }

    fn at(listen: &str) -> SocketAddr {
        listen.parse().unwrap()
    }

    fn allow(list: &[&str]) -> Vec<String> {
        list.iter().map(|entry| (*entry).to_owned()).collect()
    }

    fn cidr(text: &str) -> Cidr {
        Cidr::parse(text).unwrap()
    }

    /// `text`, a line each, then the blank line every block ends with.
    fn block(text: &str) -> Vec<String> {
        text.lines()
            .map(str::to_owned)
            .chain([String::new()])
            .collect()
    }

    /// `pin` for the sources ONE and TWO: each run of lines that name ONE,
    /// then the same lines for TWO.
    fn and_two(pin: &str) -> String {
        let (mut out, mut run) = (Vec::new(), Vec::new());
        for line in pin.lines() {
            if line.contains(ONE) {
                out.push(line.to_owned());
                run.push(line.replace(ONE, TWO));
            } else {
                out.append(&mut run);
                out.push(line.to_owned());
            }
        }
        out.append(&mut run);
        out.join("\n")
    }

    /// The command lines of `out`.
    fn commands(out: &[String]) -> Vec<&str> {
        out.iter()
            .filter(|line| line.starts_with(INDENT))
            .map(String::as_str)
            .collect()
    }

    /// The zone of each add line of `out`, the runtime and the
    /// `--permanent` one of each source.
    fn zones(out: &[String]) -> Vec<&str> {
        commands(out)
            .into_iter()
            .filter(|line| line.contains(" --add-rich-rule='"))
            .filter_map(|line| line.split("--zone=").nth(1)?.split(' ').next())
            .collect()
    }

    fn enable_at(host: &Fake, listen: &str, allow_from: &[&str]) -> Vec<String> {
        enable_lines(
            host,
            at(listen),
            &allow(allow_from),
            Shared::default(),
            "agent",
        )
    }

    fn disable_at(host: &Fake, listen: &str, allow_from: &[&str]) -> Vec<String> {
        disable_lines(
            host,
            at(listen),
            &allow(allow_from),
            Shared::default(),
            true,
        )
    }

    /// The enable block for 10.77.4.0/24 at 10.10.1.5:8053 with credential
    /// agent: on a host where firewalld runs with ens18 in zone public, or on
    /// one with no firewall-cmd.
    pub(crate) fn sample(firewalld: bool) -> Vec<String> {
        let host = if firewalld {
            Fake::public()
        } else {
            Fake::with(&[])
        };
        enable_at(&host, "10.10.1.5:8053", &[ONE])
    }

    /// The enable block for `allow_from` at `listen` with credential agent,
    /// on a host where systemd says firewalld is not active.
    pub(crate) fn sample_stopped(listen: &str, allow_from: &[&str]) -> Vec<String> {
        enable_at(&Fake::public().exit(IS_ACTIVE, 3), listen, allow_from)
    }

    /// The disable block for 10.77.4.0/24 and 10.77.5.0/24 at
    /// 10.10.1.5:8053, where firewalld runs and both are in zone public.
    pub(crate) fn sample_close() -> Vec<String> {
        disable_at(&Fake::public(), "10.10.1.5:8053", &[ONE, TWO])
    }

    /// A host for each case: firewalld running with every zone found, and
    /// with none; an unclear is-active; a stopped firewalld; no systemctl;
    /// no firewall-cmd.
    fn every_host() -> [Fake; 6] {
        [
            Fake::public(),
            Fake::running(),
            Fake::public().exit(IS_ACTIVE, 1),
            Fake::public().exit(IS_ACTIVE, 3),
            Fake::with(&["/usr/bin/sudo", "/usr/bin/firewall-cmd"]),
            Fake::with(&["/usr/bin/sudo"]),
        ]
    }

    /// Every block `host` gives for `allow_from` at `listen`: enable, and
    /// disable on both branches, each on a listener of its own and on one
    /// shared with the REST API and the Nodes endpoint.
    fn blocks_of(host: &Fake, listen: &str, allow_from: &[&str]) -> Vec<Vec<String>> {
        let both = Shared {
            api: true,
            nodes: true,
        };
        let mut blocks = Vec::new();
        for shared in [Shared::default(), both] {
            blocks.push(enable_lines(
                host,
                at(listen),
                &allow(allow_from),
                shared,
                "agent",
            ));
            for written in [true, false] {
                blocks.push(disable_lines(
                    host,
                    at(listen),
                    &allow(allow_from),
                    shared,
                    written,
                ));
            }
        }
        blocks
    }

    /// C4b: firewalld runs, and every source has its zone.
    const C4B: &str = r#"Firewall: firewalld is running. Warden changes no firewall rule.
Before the agent connects, run these commands as root on this
Warden host, in this order:
  sudo firewall-cmd --zone=public --add-rich-rule='rule family="ipv4" source address="10.77.4.0/24" port port="8053" protocol="tcp" accept'
  sudo firewall-cmd --permanent --zone=public --add-rich-rule='rule family="ipv4" source address="10.77.4.0/24" port port="8053" protocol="tcp" accept'
A command without --permanent opens the port now.
A command with --permanent keeps it open after a reboot or reload.
No reload is needed.
To check, run these commands as root on this Warden host.
Each must print yes:
  sudo firewall-cmd --zone=public --query-rich-rule='rule family="ipv4" source address="10.77.4.0/24" port port="8053" protocol="tcp" accept'
  sudo firewall-cmd --permanent --zone=public --query-rich-rule='rule family="ipv4" source address="10.77.4.0/24" port port="8053" protocol="tcp" accept'
Firewall guide: https://docs.purge.cc/agent/set-up/#firewall-open"#;

    /// C4: firewalld runs, and a source has no zone.
    const C4: &str = r#"Firewall: firewalld is running. Warden changes no firewall rule.
Where a command has ZONE, Warden could not find the firewalld zone
of its source. Put that zone in place of ZONE in each command and
in each check. To find the zone, see the firewall guide below.
Before the agent connects, run these commands as root on this
Warden host, in this order:
  sudo firewall-cmd --zone=ZONE --add-rich-rule='rule family="ipv4" source address="10.77.4.0/24" port port="8053" protocol="tcp" accept'
  sudo firewall-cmd --permanent --zone=ZONE --add-rich-rule='rule family="ipv4" source address="10.77.4.0/24" port port="8053" protocol="tcp" accept'
A command without --permanent opens the port now.
A command with --permanent keeps it open after a reboot or reload.
No reload is needed.
To check, run these commands as root on this Warden host.
Each must print yes:
  sudo firewall-cmd --zone=ZONE --query-rich-rule='rule family="ipv4" source address="10.77.4.0/24" port port="8053" protocol="tcp" accept'
  sudo firewall-cmd --permanent --zone=ZONE --query-rich-rule='rule family="ipv4" source address="10.77.4.0/24" port port="8053" protocol="tcp" accept'
Firewall guide: https://docs.purge.cc/agent/set-up/#firewall-zone"#;

    /// C4c: nothing says whether firewalld runs.
    const C4C: &str = r#"Firewall: Warden changes no firewall rule. It could not tell whether
firewalld runs. First, run this command as root on this Warden host:
  sudo firewall-cmd --state
It prints running, or not running after about 10 seconds.
If it prints running, do the steps below.
If it prints not running, stop here and see the firewall guide below.
Where a command has ZONE, Warden could not find the firewalld zone
of its source. Put that zone in place of ZONE in each command and
in each check. To find the zone, see the firewall guide below.
Before the agent connects, run these commands as root on this
Warden host, in this order:
  sudo firewall-cmd --zone=ZONE --add-rich-rule='rule family="ipv4" source address="10.77.4.0/24" port port="8053" protocol="tcp" accept'
  sudo firewall-cmd --permanent --zone=ZONE --add-rich-rule='rule family="ipv4" source address="10.77.4.0/24" port port="8053" protocol="tcp" accept'
A command without --permanent opens the port now.
A command with --permanent keeps it open after a reboot or reload.
No reload is needed.
To check, run these commands as root on this Warden host.
Each must print yes:
  sudo firewall-cmd --zone=ZONE --query-rich-rule='rule family="ipv4" source address="10.77.4.0/24" port port="8053" protocol="tcp" accept'
  sudo firewall-cmd --permanent --zone=ZONE --query-rich-rule='rule family="ipv4" source address="10.77.4.0/24" port port="8053" protocol="tcp" accept'
Firewall guide: https://docs.purge.cc/agent/set-up/#firewall-unclear"#;

    /// C5: systemd says firewalld is not active.
    const C5_STOPPED: &str = r#"Firewall: firewalld is not running on this Warden host.
Warden changes no firewall rule. If another firewall runs on this
Warden host, allow TCP 8053 in it from these sources only:
Source: 10.77.4.0/24
Do this as root on this Warden host. The firewall guide has the
commands for ufw and nftables. With no firewall, nothing is needed.
If firewalld starts later, it filters TCP 8053. Then, to get the
firewalld commands, run this command on this Warden host:
  warden agent enable --listen 10.77.4.5:8053 --name agent
Firewall guide: https://docs.purge.cc/agent/set-up/#firewall-stopped"#;

    /// C5: no firewall-cmd.
    const C5_ABSENT: &str = r#"Firewall: Warden found no firewall-cmd on this Warden host.
Warden changes no firewall rule. If another firewall runs on this
Warden host, allow TCP 8053 in it from these sources only:
Source: 10.77.4.0/24
Do this as root on this Warden host. The firewall guide has the
commands for ufw and nftables. With no firewall, nothing is needed.
Firewall guide: https://docs.purge.cc/agent/set-up/#firewall-stopped"#;

    /// C7 in C4b: the listener also serves the REST API and the Nodes endpoint.
    const C7: &str = r#"Firewall: firewalld is running. Warden changes no firewall rule.
TCP 8053 also serves the REST API and the Nodes endpoint.
A rule for TCP 8053 opens the whole port, not only /mcp.
Before the agent connects, run these commands as root on this
Warden host, in this order:
  sudo firewall-cmd --zone=public --add-rich-rule='rule family="ipv4" source address="10.77.4.0/24" port port="8053" protocol="tcp" accept'
  sudo firewall-cmd --permanent --zone=public --add-rich-rule='rule family="ipv4" source address="10.77.4.0/24" port port="8053" protocol="tcp" accept'
A command without --permanent opens the port now.
A command with --permanent keeps it open after a reboot or reload.
No reload is needed.
To check, run these commands as root on this Warden host.
Each must print yes:
  sudo firewall-cmd --zone=public --query-rich-rule='rule family="ipv4" source address="10.77.4.0/24" port port="8053" protocol="tcp" accept'
  sudo firewall-cmd --permanent --zone=public --query-rich-rule='rule family="ipv4" source address="10.77.4.0/24" port port="8053" protocol="tcp" accept'
Firewall guide: https://docs.purge.cc/agent/set-up/#firewall-open"#;

    /// C9: two sources, one in its zone and one with ZONE.
    const C9: &str = r#"Firewall: firewalld is running. Warden changes no firewall rule.
Where a command has ZONE, Warden could not find the firewalld zone
of its source. Put that zone in place of ZONE in each command and
in each check. To find the zone, see the firewall guide below.
Before the agent connects, run these commands as root on this
Warden host, in this order:
  sudo firewall-cmd --zone=public --add-rich-rule='rule family="ipv4" source address="10.77.4.0/24" port port="8053" protocol="tcp" accept'
  sudo firewall-cmd --permanent --zone=public --add-rich-rule='rule family="ipv4" source address="10.77.4.0/24" port port="8053" protocol="tcp" accept'
  sudo firewall-cmd --zone=ZONE --add-rich-rule='rule family="ipv4" source address="10.77.5.0/24" port port="8053" protocol="tcp" accept'
  sudo firewall-cmd --permanent --zone=ZONE --add-rich-rule='rule family="ipv4" source address="10.77.5.0/24" port port="8053" protocol="tcp" accept'
A command without --permanent opens the port now.
A command with --permanent keeps it open after a reboot or reload.
No reload is needed.
To check, run these commands as root on this Warden host.
Each must print yes:
  sudo firewall-cmd --zone=public --query-rich-rule='rule family="ipv4" source address="10.77.4.0/24" port port="8053" protocol="tcp" accept'
  sudo firewall-cmd --permanent --zone=public --query-rich-rule='rule family="ipv4" source address="10.77.4.0/24" port port="8053" protocol="tcp" accept'
  sudo firewall-cmd --zone=ZONE --query-rich-rule='rule family="ipv4" source address="10.77.5.0/24" port port="8053" protocol="tcp" accept'
  sudo firewall-cmd --permanent --zone=ZONE --query-rich-rule='rule family="ipv4" source address="10.77.5.0/24" port port="8053" protocol="tcp" accept'
Firewall guide: https://docs.purge.cc/agent/set-up/#firewall-zone"#;

    /// C10b: as C4b, on disable.
    const C10B: &str = r#"Firewall: firewalld is running. Warden changes no firewall rule.
Run these commands as root on this Warden host, in this order:
  sudo firewall-cmd --zone=public --remove-rich-rule='rule family="ipv4" source address="10.77.4.0/24" port port="8053" protocol="tcp" accept'
  sudo firewall-cmd --permanent --zone=public --remove-rich-rule='rule family="ipv4" source address="10.77.4.0/24" port port="8053" protocol="tcp" accept'
A command without --permanent removes the rule now.
A command with --permanent keeps it removed after a reboot or reload.
No reload is needed.
Another rule, in this zone or another, can still open the port.
To check, run these commands as root on this Warden host.
Each must print no:
  sudo firewall-cmd --zone=public --query-rich-rule='rule family="ipv4" source address="10.77.4.0/24" port port="8053" protocol="tcp" accept'
  sudo firewall-cmd --permanent --zone=public --query-rich-rule='rule family="ipv4" source address="10.77.4.0/24" port port="8053" protocol="tcp" accept'
Firewall guide: https://docs.purge.cc/agent/set-up/#firewall-close"#;

    /// C10c: as C4, on disable.
    const C10C: &str = r#"Firewall: firewalld is running. Warden changes no firewall rule.
Where a command has ZONE, Warden could not find the firewalld zone
of its source. Put that zone in place of ZONE in each command and
in each check. To find the zone, see the firewall guide below.
Run these commands as root on this Warden host, in this order:
  sudo firewall-cmd --zone=ZONE --remove-rich-rule='rule family="ipv4" source address="10.77.4.0/24" port port="8053" protocol="tcp" accept'
  sudo firewall-cmd --permanent --zone=ZONE --remove-rich-rule='rule family="ipv4" source address="10.77.4.0/24" port port="8053" protocol="tcp" accept'
A command without --permanent removes the rule now.
A command with --permanent keeps it removed after a reboot or reload.
No reload is needed.
Another rule, in this zone or another, can still open the port.
To check, run these commands as root on this Warden host.
Each must print no:
  sudo firewall-cmd --zone=ZONE --query-rich-rule='rule family="ipv4" source address="10.77.4.0/24" port port="8053" protocol="tcp" accept'
  sudo firewall-cmd --permanent --zone=ZONE --query-rich-rule='rule family="ipv4" source address="10.77.4.0/24" port port="8053" protocol="tcp" accept'
Firewall guide: https://docs.purge.cc/agent/set-up/#firewall-close"#;

    /// C10d: as C4c, on disable.
    const C10D: &str = r#"Firewall: Warden changes no firewall rule. It could not tell whether
firewalld runs. First, run this command as root on this Warden host:
  sudo firewall-cmd --state
It prints running, or not running after about 10 seconds.
If it prints running, do the steps below.
If it prints not running, stop here and see the firewall guide below.
Where a command has ZONE, Warden could not find the firewalld zone
of its source. Put that zone in place of ZONE in each command and
in each check. To find the zone, see the firewall guide below.
Run these commands as root on this Warden host, in this order:
  sudo firewall-cmd --zone=ZONE --remove-rich-rule='rule family="ipv4" source address="10.77.4.0/24" port port="8053" protocol="tcp" accept'
  sudo firewall-cmd --permanent --zone=ZONE --remove-rich-rule='rule family="ipv4" source address="10.77.4.0/24" port port="8053" protocol="tcp" accept'
A command without --permanent removes the rule now.
A command with --permanent keeps it removed after a reboot or reload.
No reload is needed.
Another rule, in this zone or another, can still open the port.
To check, run these commands as root on this Warden host.
Each must print no:
  sudo firewall-cmd --zone=ZONE --query-rich-rule='rule family="ipv4" source address="10.77.4.0/24" port port="8053" protocol="tcp" accept'
  sudo firewall-cmd --permanent --zone=ZONE --query-rich-rule='rule family="ipv4" source address="10.77.4.0/24" port port="8053" protocol="tcp" accept'
Firewall guide: https://docs.purge.cc/agent/set-up/#firewall-unclear"#;

    /// C11: disable on a shared listener, which a reload follows.
    const C11_WRITTEN: &str = r#"Firewall: leave any rule for TCP 8053 in place.
The port still serves the REST API and the Nodes endpoint.
Once the reload succeeds, agents cannot connect, because /mcp is off.
Firewall guide: https://docs.purge.cc/agent/set-up/#firewall-close"#;

    /// C11: disable on a shared listener that was off already.
    const C11_OFF: &str = r#"Firewall: leave any rule for TCP 8053 in place.
The port still serves the REST API and the Nodes endpoint.
Agents cannot connect once the daemon applies the config, because
/mcp is off. warden status shows whether agent access still runs.
Firewall guide: https://docs.purge.cc/agent/set-up/#firewall-close"#;

    /// C12b: as C5 with a stopped firewalld, on disable.
    const C12B_STOPPED: &str = r#"Firewall: firewalld is not running on this Warden host.
Warden changes no firewall rule. Any rule for TCP 8053 stays in the
firewall that holds it. To close the port, remove that rule as root
on this Warden host. The firewall guide has the commands for ufw
and nftables.
If firewalld starts later, a rule added with --permanent applies
again. Then, to get the commands that remove it, run this command
on this Warden host:
  warden agent disable
Firewall guide: https://docs.purge.cc/agent/set-up/#firewall-stopped"#;

    /// C12b: as C5 without firewall-cmd, on disable.
    const C12B_ABSENT: &str = r#"Firewall: Warden found no firewall-cmd on this Warden host.
Warden changes no firewall rule. Any rule for TCP 8053 stays in the
firewall that holds it. To close the port, remove that rule as root
on this Warden host. The firewall guide has the commands for ufw
and nftables.
Firewall guide: https://docs.purge.cc/agent/set-up/#firewall-stopped"#;

    #[test]
    fn c4b_every_zone_found_gives_the_pairs_then_their_checks() {
        // A loopback source needs no rule.
        let host = Fake::public();
        assert_eq!(enable_at(&host, LISTEN, &[ONE, "127.0.0.1/32"]), block(C4B));
        // ens18 is in a zone: no default zone read.
        assert_eq!(host.calls(), [IS_ACTIVE, ZONES]);
        let host = Fake::public();
        assert_eq!(enable_at(&host, LISTEN, &[ONE, TWO]), block(&and_two(C4B)));
        assert_eq!(host.calls(), [IS_ACTIVE, ZONES]);
    }

    #[test]
    fn c4_a_zone_list_refused_or_unread_gives_zone_for_every_source() {
        // rc 253, as without polkit; an ipset or a MAC source, which needs
        // another call to read; a layout this does not know.
        let lists = [
            None,
            Some("trusted\n  sources: ipset:agents\npublic\n  interfaces: ens18\n"),
            Some("trusted\n  sources: 02:00:00:00:00:01\npublic\n  interfaces: ens18\n"),
            Some("  interfaces: ens18\n"),
        ];
        for list in lists {
            let host =
                || list.map_or_else(Fake::running, |list| Fake::running().reply(ZONES, list));
            let one = host();
            assert_eq!(enable_at(&one, LISTEN, &[ONE]), block(C4), "{list:?}");
            assert_eq!(one.calls(), [IS_ACTIVE, ZONES], "{list:?}");
            let two = host();
            assert_eq!(
                enable_at(&two, LISTEN, &[ONE, TWO]),
                block(&and_two(C4)),
                "{list:?}"
            );
            assert_eq!(two.calls(), [IS_ACTIVE, ZONES], "{list:?}");
        }
    }

    #[test]
    fn c4c_and_c10d_an_unclear_firewalld_gives_the_state_step_and_zone() {
        // No systemctl: no call, though a zone list is there to read.
        let host = Fake::with(&["/usr/bin/sudo", "/usr/bin/firewall-cmd"])
            .reply(ZONES, "public\n  interfaces: ens18\n")
            .routes(&[route_line("ens18", "0.0.0.0/0", "10.10.1.1", 100)]);
        assert_eq!(enable_at(&host, LISTEN, &[ONE]), block(C4C));
        assert_eq!(enable_at(&host, LISTEN, &[ONE, TWO]), block(&and_two(C4C)));
        assert_eq!(disable_at(&host, LISTEN, &[ONE]), block(C10D));
        assert_eq!(
            disable_at(&host, LISTEN, &[ONE, TWO]),
            block(&and_two(C10D))
        );
        assert!(host.calls().is_empty(), "{:?}", host.calls());
        // An is-active exit other than 0, 3 and 4, or none: no firewall-cmd
        // call.
        let unclear = [
            Fake::public().exit(IS_ACTIVE, 1),
            Fake::public().exit(IS_ACTIVE, 255),
            Fake::public().silent(IS_ACTIVE),
        ];
        for (case, host) in unclear.iter().enumerate() {
            assert_eq!(enable_at(host, LISTEN, &[ONE]), block(C4C), "{case}");
            assert_eq!(disable_at(host, LISTEN, &[ONE]), block(C10D), "{case}");
            assert_eq!(host.calls(), [IS_ACTIVE, IS_ACTIVE], "{case}");
        }
    }

    #[test]
    fn c5_and_c12b_a_stopped_firewalld_lists_the_sources_and_the_rerun() {
        // systemd says not active (3), or knows no such unit (4).
        for code in [3, 4] {
            let host = Fake::public().exit(IS_ACTIVE, code);
            assert_eq!(
                enable_at(&host, LISTEN, &[ONE]),
                block(C5_STOPPED),
                "{code}"
            );
            assert_eq!(
                enable_at(&host, LISTEN, &[ONE, TWO]),
                block(&and_two(C5_STOPPED)),
                "{code}"
            );
            assert_eq!(
                disable_at(&host, LISTEN, &[ONE]),
                block(C12B_STOPPED),
                "{code}"
            );
            assert_eq!(
                disable_at(&host, LISTEN, &[ONE, TWO]),
                block(C12B_STOPPED),
                "{code}"
            );
            assert_eq!(host.calls(), [IS_ACTIVE; 4], "{code}");
        }
        // The other places of the two programs, stopped and running.
        let systemctl = "/bin/systemctl is-active firewalld";
        let host = Fake::with(&["/usr/sbin/firewall-cmd", "/bin/systemctl"]).exit(systemctl, 3);
        assert_eq!(enable_at(&host, LISTEN, &[ONE]), block(C5_STOPPED));
        assert_eq!(host.calls(), [systemctl]);
        let host =
            Fake::with(&["/usr/sbin/firewall-cmd", "/bin/systemctl"]).reply(systemctl, "active\n");
        enable_at(&host, LISTEN, &[ONE]);
        assert_eq!(
            host.calls(),
            [systemctl, "/usr/sbin/firewall-cmd --get-active-zones"]
        );
    }

    #[test]
    fn c5_and_c12b_without_firewall_cmd_call_nothing() {
        // Only /usr/bin and /usr/sbin count, and ufw and nft are not looked
        // for.
        let paths = [
            "/usr/bin/sudo",
            "/usr/bin/systemctl",
            "/usr/local/sbin/firewall-cmd",
            "/usr/sbin/ufw",
            "/usr/sbin/nft",
        ];
        let host = Fake::with(&paths).reply(IS_ACTIVE, "active\n");
        assert_eq!(enable_at(&host, LISTEN, &[ONE]), block(C5_ABSENT));
        assert_eq!(
            enable_at(&host, LISTEN, &[ONE, TWO]),
            block(&and_two(C5_ABSENT))
        );
        assert_eq!(disable_at(&host, LISTEN, &[ONE]), block(C12B_ABSENT));
        assert_eq!(disable_at(&host, LISTEN, &[ONE, TWO]), block(C12B_ABSENT));
        assert!(host.calls().is_empty(), "{:?}", host.calls());
        // The unit-test host.
        let inert = super::host();
        let out = enable_lines(
            inert,
            at(LISTEN),
            &allow(&[ONE]),
            Shared::default(),
            "agent",
        );
        assert_eq!(out, block(C5_ABSENT));
    }

    #[test]
    fn c7_a_shared_listener_says_what_else_the_rule_opens() {
        let both = Shared {
            api: true,
            nodes: true,
        };
        let enable = |host: &Fake, shared: Shared| {
            enable_lines(host, at(LISTEN), &allow(&[ONE]), shared, "agent")
        };
        assert_eq!(enable(&Fake::public(), both), block(C7));
        // Right after line 1, or after the --state lines; the same two lines
        // for each set of services.
        let cases = [
            (Fake::running(), C4, 1),
            (Fake::public().exit(IS_ACTIVE, 1), C4C, 6),
            (Fake::public().exit(IS_ACTIVE, 3), C5_STOPPED, 1),
            (Fake::with(&[]), C5_ABSENT, 1),
        ];
        let services = [
            (
                Shared {
                    api: true,
                    nodes: false,
                },
                "the REST API",
            ),
            (
                Shared {
                    api: false,
                    nodes: true,
                },
                "the Nodes endpoint",
            ),
            (both, "the REST API and the Nodes endpoint"),
        ];
        for (host, pin, after) in &cases {
            for (shared, services) in services {
                let mut want: Vec<String> = pin.lines().map(str::to_owned).collect();
                want.splice(
                    *after..*after,
                    [
                        format!("TCP 8053 also serves {services}."),
                        "A rule for TCP 8053 opens the whole port, not only /mcp.".to_owned(),
                    ],
                );
                assert_eq!(enable(host, shared), block(&want.join("\n")), "{pin}");
            }
        }
    }

    #[test]
    fn c9_several_sources_get_a_pair_each_in_their_own_zone() {
        // A binding inside 10.77.5.0/24 sends part of it to zone drop. An
        // IPv4 listen takes no IPv6 source, and loopback needs no rule.
        let host = || {
            Fake::running().reply(
                ZONES,
                "public (default)\n  interfaces: ens18\ndrop\n  sources: 10.77.5.128/25\n",
            )
        };
        let list = [ONE, TWO, "127.0.0.1/32", "fd00:77:4::/64"];
        let first = host();
        assert_eq!(enable_at(&first, LISTEN, &list), block(C9));
        assert_eq!(first.calls(), [IS_ACTIVE, ZONES]);
        // [::] takes both families: the IPv6 source gets a pair of its own.
        let out = enable_at(&host(), "[::]:8053", &list);
        let v6 = r#"  sudo firewall-cmd --zone=ZONE --add-rich-rule='rule family="ipv6" source address="fd00:77:4::/64" port port="8053" protocol="tcp" accept'"#;
        assert_eq!(commands(&out)[4], v6, "{out:#?}");
    }

    #[test]
    fn c10b_and_c10c_disable_gives_the_remove_lines_and_checks_that_print_no() {
        let host = Fake::public();
        assert_eq!(disable_at(&host, LISTEN, &[ONE]), block(C10B));
        assert_eq!(
            disable_at(&host, LISTEN, &[ONE, TWO]),
            block(&and_two(C10B))
        );
        assert_eq!(host.calls(), [IS_ACTIVE, ZONES, IS_ACTIVE, ZONES]);
        let host = Fake::running();
        assert_eq!(disable_at(&host, LISTEN, &[ONE]), block(C10C));
        assert_eq!(
            disable_at(&host, LISTEN, &[ONE, TWO]),
            block(&and_two(C10C))
        );
        assert_eq!(host.calls(), [IS_ACTIVE, ZONES, IS_ACTIVE, ZONES]);
        // The already-off branch prints the same.
        let off = disable_lines(
            &Fake::public(),
            at(LISTEN),
            &allow(&[ONE]),
            Shared::default(),
            false,
        );
        assert_eq!(off, block(C10B));
    }

    #[test]
    fn c11_a_shared_listener_keeps_its_rules_and_calls_nothing() {
        let services = [
            (
                Shared {
                    api: true,
                    nodes: false,
                },
                "the REST API",
            ),
            (
                Shared {
                    api: false,
                    nodes: true,
                },
                "the Nodes endpoint",
            ),
            (
                Shared {
                    api: true,
                    nodes: true,
                },
                "the REST API and the Nodes endpoint",
            ),
        ];
        // Before any program is looked for: the same without firewall-cmd.
        for host in [Fake::public(), Fake::with(&[])] {
            for (shared, services) in services {
                for (written, pin) in [(true, C11_WRITTEN), (false, C11_OFF)] {
                    let want = block(&pin.replace("the REST API and the Nodes endpoint", services));
                    for list in [&[ONE][..], &[ONE, TWO]] {
                        let out = disable_lines(&host, at(LISTEN), &allow(list), shared, written);
                        assert_eq!(out, want, "{services} {written} {list:?}");
                    }
                }
            }
            assert!(host.calls().is_empty(), "{:?}", host.calls());
        }
    }

    #[test]
    fn the_zone_is_the_binding_then_the_interface_then_the_default() {
        let zone = |host: &Fake, list: &[&str]| -> Vec<String> {
            zones(&enable_at(host, "0.0.0.0:8053", list))
                .into_iter()
                .map(str::to_owned)
                .collect()
        };
        // c. The one binding that holds all of it, or is it.
        for list in [
            "internal\n  sources: 10.77.0.0/16\npublic (default)\n  interfaces: ens18\n",
            "internal\n  sources: 10.77.4.0/24\npublic\n  interfaces: ens18\n",
        ] {
            let host = Fake::running().reply(ZONES, list);
            assert_eq!(zone(&host, &[ONE]), ["internal"; 2], "{list}");
            assert_eq!(host.calls(), [IS_ACTIVE, ZONES], "{list}");
        }
        // c. Two bindings that hold it.
        let host = Fake::running().reply(
            ZONES,
            "a\n  sources: 10.0.0.0/8\nb\n  sources: 10.77.0.0/16\npublic\n  interfaces: ens18\n",
        );
        assert_eq!(zone(&host, &[ONE]), ["ZONE"; 2]);
        assert_eq!(host.calls(), [IS_ACTIVE, ZONES]);
        // b. A binding inside it sends part of it to another zone.
        let host = Fake::running().reply(
            ZONES,
            "drop\n  sources: 10.77.4.82/32\npublic\n  interfaces: ens18\n",
        );
        assert_eq!(zone(&host, &[ONE]), ["ZONE"; 2]);
        assert_eq!(host.calls(), [IS_ACTIVE, ZONES]);
        // d. The one zone that lists the interface.
        let host = Fake::public();
        assert_eq!(zone(&host, &[ONE]), ["public"; 2]);
        assert_eq!(host.calls(), [IS_ACTIVE, ZONES]);
        // d. Two zones that list it. Defensive: firewalld refuses one
        // interface in two zones.
        let host = Fake::running().reply(
            ZONES,
            "public\n  interfaces: ens18\nhome\n  interfaces: ens18\n",
        );
        assert_eq!(zone(&host, &[ONE]), ["ZONE"; 2]);
        assert_eq!(host.calls(), [IS_ACTIVE, ZONES]);
        // e. No zone lists it: the default zone, read once for both sources.
        let in_none = || Fake::running().reply(ZONES, "internal\n  interfaces: ens19\n");
        let host = in_none().reply(DEFAULT, "public\n");
        assert_eq!(zone(&host, &[ONE, TWO]), ["public"; 4]);
        assert_eq!(host.calls(), [IS_ACTIVE, ZONES, DEFAULT]);
        // e. A default zone read that fails or gives a name not safe to
        // print.
        let failed = [
            in_none().exit(DEFAULT, 1),
            in_none().silent(DEFAULT),
            in_none().reply(DEFAULT, "pub lic\n"),
        ];
        for (case, host) in failed.iter().enumerate() {
            assert_eq!(zone(host, &[ONE, TWO]), ["ZONE"; 4], "{case}");
            assert_eq!(host.calls(), [IS_ACTIVE, ZONES, DEFAULT], "{case}");
        }
        // f. No route toward it and no binding: no default zone read.
        let host = in_none().reply(DEFAULT, "public\n").routes(&[]);
        assert_eq!(zone(&host, &[ONE]), ["ZONE"; 2]);
        assert_eq!(host.calls(), [IS_ACTIVE, ZONES]);
        // g. A zone name not safe to print, by its binding or its interface.
        for list in [
            "odd$zone\n  sources: 10.77.0.0/16\n",
            "odd$zone\n  interfaces: ens18\n",
        ] {
            let host = Fake::running().reply(ZONES, list);
            assert_eq!(zone(&host, &[ONE]), ["ZONE"; 2], "{list}");
        }
        // A route inside the source on another interface: its sources come
        // in on two.
        let host = Fake::public().routes(&[
            route_line("ens18", "0.0.0.0/0", "10.10.1.1", 100),
            route_line("ens19", "10.77.9.0/24", "0.0.0.0", 0),
        ]);
        assert_eq!(zone(&host, &["10.77.0.0/16"]), ["ZONE"; 2]);
        assert_eq!(host.calls(), [IS_ACTIVE, ZONES]);
    }

    #[test]
    fn a_route_of_its_own_wins_over_the_default_route() {
        let host = Fake::running()
            .routes(&[
                route_line("ens19", "10.77.4.0/24", "0.0.0.0", 0),
                route_line("ens18", "0.0.0.0/0", "10.10.1.1", 100),
                route_line("ens18", "10.10.1.0/24", "0.0.0.0", 100),
            ])
            .reply(
                ZONES,
                "internal\n  interfaces: ens19\npublic (default)\n  interfaces: ens18\n",
            );
        let out = enable_at(&host, "0.0.0.0:8053", &[ONE]);
        assert_eq!(zones(&out), ["internal"; 2], "{out:#?}");
    }

    #[test]
    fn no_source_that_needs_a_rule_prints_nothing_and_calls_nothing() {
        let cases: [(&str, &[&str]); 5] = [
            ("127.0.0.1:8053", &["10.77.4.0/24"]),
            ("[::1]:8053", &["fd00::/64"]),
            ("10.10.1.5:8053", &[]),
            (
                "10.10.1.5:8053",
                &["127.0.0.1/32", "127.8.0.0/16", "fd00::/64"],
            ),
            ("[fd00::1]:8053", &["10.77.4.0/24", "::1/128"]),
        ];
        for (listen, allow_from) in cases {
            let host = Fake::public();
            assert!(
                enable_at(&host, listen, allow_from).is_empty(),
                "{listen} {allow_from:?}"
            );
            assert!(
                disable_at(&host, listen, allow_from).is_empty(),
                "{listen} {allow_from:?}"
            );
            assert!(host.calls().is_empty(), "{listen} {allow_from:?}");
        }
    }

    #[test]
    fn the_listen_family_picks_the_sources_each_once() {
        let sources = |listen: &str, list: &[&str]| rule_sources(at(listen), &allow(list));
        assert_eq!(
            sources(
                "0.0.0.0:8053",
                &["fd00::/64", "10.77.4.0/24", "10.77.4.9/24"]
            ),
            [cidr("10.77.4.0/24")]
        );
        assert_eq!(
            sources("[fd00::1]:8053", &["10.77.4.0/24", "fd00::/64"]),
            [cidr("fd00::/64")]
        );
        assert_eq!(
            sources("[::]:8053", &["10.77.4.0/24", "::1/128", "fd00::/64"]),
            [cidr("10.77.4.0/24"), cidr("fd00::/64")]
        );
    }

    #[test]
    fn root_commands_drop_sudo_on_a_host_without_it_and_warden_never_has_it() {
        for mut host in [Fake::public(), Fake::public().exit(IS_ACTIVE, 1)] {
            host.paths.retain(|path| path != "/usr/bin/sudo");
            let mut out = enable_at(&host, LISTEN, &[ONE]);
            out.extend(disable_at(&host, LISTEN, &[ONE]));
            let lines = commands(&out);
            assert!(lines.len() >= 8, "{out:#?}");
            assert!(
                lines.iter().all(|line| line.starts_with("  firewall-cmd ")),
                "{out:#?}"
            );
        }
        for pin in [
            C4B,
            C4,
            C4C,
            C5_STOPPED,
            C5_ABSENT,
            C7,
            C9,
            C10B,
            C10C,
            C10D,
            C12B_STOPPED,
            C12B_ABSENT,
        ] {
            assert!(!pin.contains("sudo warden"), "{pin}");
        }
    }

    #[test]
    fn only_firewall_cmd_lines_are_root_commands() {
        let out = sample(true);
        let lines = commands(&out);
        assert!(lines.iter().all(|line| is_root_command(line)), "{lines:#?}");
        assert!(is_root_command("  firewall-cmd --state"));
        for line in [
            "  warden agent enable --listen 10.77.4.5:8053 --name agent",
            "  warden agent disable",
            "firewall-cmd --state",
            "  sudo warden agent disable",
        ] {
            assert!(!is_root_command(line), "{line}");
        }
    }

    #[test]
    fn each_check_line_is_its_command_line_with_query() {
        let mut rich = 0;
        for host in every_host() {
            for out in blocks_of(&host, "[::]:8053", &[ONE, TWO, "fd00:77::/64"]) {
                let lines = commands(&out)
                    .into_iter()
                    .filter(|line| line.contains("-rich-rule='"));
                let (changes, checks): (Vec<&str>, Vec<&str>) =
                    lines.partition(|line| !line.contains(" --query-rich-rule='"));
                let want: Vec<String> = changes
                    .iter()
                    .map(|line| {
                        line.replacen(" --add-rich-rule='", " --query-rich-rule='", 1)
                            .replacen(" --remove-rich-rule='", " --query-rich-rule='", 1)
                    })
                    .collect();
                assert_eq!(checks, want, "{out:#?}");
                if !changes.is_empty() {
                    assert_eq!(changes.len(), 6, "{out:#?}");
                    rich += 1;
                }
            }
        }
        // C4b, C4, C4c, each with and without C7, and C10b, C10c, C10d on
        // both branches.
        assert_eq!(rich, 16);
    }

    #[test]
    fn every_prose_line_fits_the_result_window() {
        // A full-length IPv6 source: its Source line has 51 chars.
        let v6 = "fd12:3456:789a:bcde:f012:3456:789a:bcde/128";
        let lists: [&[&str]; 4] = [
            &[v6],
            &[ONE, v6],
            &[ONE, "192.168.200.0/24", v6],
            &[ONE, TWO, "192.168.200.0/24"],
        ];
        let mut prose = 0;
        for host in every_host() {
            for list in lists {
                for out in blocks_of(&host, "[::]:65535", list) {
                    for line in out.iter().filter(|line| !line.starts_with(INDENT)) {
                        let chars = line.chars().count();
                        assert!(chars <= 69, "{chars} chars: {line}");
                        prose += 1;
                    }
                }
            }
        }
        assert!(prose > 1000, "{prose}");
        for line in WRAP_NOTE {
            assert!(line.chars().count() <= 69, "{line}");
        }
    }

    #[test]
    fn every_call_is_a_read_within_its_cap_and_no_text_runs_a_reload() {
        let default = Fake::running()
            .reply(ZONES, "internal\n  interfaces: ens19\n")
            .reply(DEFAULT, "public\n");
        let hosts = every_host().into_iter().chain([default]);
        for host in hosts {
            let blocks = blocks_of(&host, "10.10.1.5:8053", &[ONE, TWO]);
            for (argv, timeout) in host.calls.borrow().iter() {
                assert!(*timeout <= CALL_CAP, "{argv}");
                assert!(
                    [IS_ACTIVE, ZONES, DEFAULT].contains(&argv.as_str()),
                    "{argv}"
                );
            }
            for line in blocks.iter().flat_map(|out| commands(out)) {
                for word in ["--reload", "--add-port", "--add-service"] {
                    assert!(!line.contains(word), "{line}");
                }
            }
        }
    }

    #[test]
    fn no_call_starts_after_the_deadline() {
        let host = Fake::public();
        let probe = Probe {
            host: &host,
            deadline: Instant::now(),
            firewall_cmd: PathBuf::from("/usr/bin/firewall-cmd"),
        };
        assert_eq!(probe.firewall_cmd(&["--get-active-zones"]), None);
        assert!(host.calls().is_empty());
        let probe = Probe {
            deadline: Instant::now() + Duration::from_secs(60),
            ..probe
        };
        assert!(probe.firewall_cmd(&["--get-active-zones"]).is_some());
        assert_eq!(host.calls.borrow()[0].1, CALL_CAP);
        // A read that exits other than 0 gives nothing to parse.
        let refused = Fake::running();
        let probe = Probe {
            host: &refused,
            ..probe
        };
        assert_eq!(probe.firewall_cmd(&["--get-active-zones"]), None);
    }

    #[test]
    fn the_zone_list_reads_names_interfaces_and_address_sources_only() {
        let zones = active_zones(
            "public (default)\n  interfaces: ens18 ens19\n  sources: 10.0.0.0/8\nodd$zone\n  \
             sources: fd00::/64\n",
        )
        .unwrap();
        assert_eq!(zones[0].name.as_deref(), Some("public"));
        assert_eq!(zones[0].interfaces, ["ens18", "ens19"]);
        assert_eq!(zones[0].sources, [cidr("10.0.0.0/8")]);
        // A name not safe to print gives an unknown zone.
        assert_eq!(zones[1].name, None);
        assert_eq!(zone_of(cidr("fd00::/64"), &zones, None, || None), None);
        assert_eq!(
            zone_of(cidr("10.77.4.0/24"), &zones, None, || None).as_deref(),
            Some("public")
        );
        for unread in [
            "public\n  sources: ipset:agents\n",
            "public\n  sources: 02:00:00:00:00:01\n",
            "  interfaces: ens18\n",
        ] {
            assert!(active_zones(unread).is_none(), "{unread}");
        }
        // Two bindings that hold it, or none and no interface: unknown.
        let two = active_zones("a\n  sources: 10.0.0.0/8\nb\n  sources: 10.77.0.0/16\n").unwrap();
        assert_eq!(
            zone_of(cidr("10.77.4.0/24"), &two, Some("ens18"), || None),
            None
        );
        assert_eq!(
            zone_of(cidr("192.168.1.0/24"), &two, None, || Some("public".into())),
            None
        );
        assert_eq!(
            zone_of(cidr("192.168.1.0/24"), &two, Some("ens18"), || Some(
                "public".into()
            ))
            .as_deref(),
            Some("public")
        );
    }

    #[test]
    fn the_interface_is_the_longest_route_that_holds_the_whole_source() {
        let route = |text: &str, iface: &str, metric: u32| (cidr(text), iface.to_owned(), metric);
        let routes = [
            route("0.0.0.0/0", "ens18", 100),
            route("10.10.1.0/24", "ens18", 100),
            route("10.77.4.0/24", "ens19", 0),
            route("10.77.0.0/16", "wg0", 50),
        ];
        let any: IpAddr = "0.0.0.0".parse().unwrap();
        assert_eq!(
            iface_of(cidr("10.77.4.0/24"), &routes, any).as_deref(),
            Some("ens19")
        );
        assert_eq!(
            iface_of(cidr("192.168.9.0/24"), &routes, any).as_deref(),
            Some("ens18")
        );
        // A route inside it leaves by ens19: its sources come in on two
        // interfaces.
        assert_eq!(iface_of(cidr("10.77.0.0/16"), &routes, any), None);
        // No route holds it: the interface of the listen address.
        let lan = [route("10.10.1.0/24", "ens18", 100)];
        let own: IpAddr = "10.10.1.5".parse().unwrap();
        assert_eq!(
            iface_of(cidr("192.168.9.0/24"), &lan, own).as_deref(),
            Some("ens18")
        );
        assert_eq!(iface_of(cidr("192.168.9.0/24"), &lan, any), None);
        let odd = [route("10.10.1.0/24", "en$(id)", 0)];
        assert_eq!(iface_of(cidr("10.10.1.0/24"), &odd, any), None);
        let table = "fd000077000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001    ens19
00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200200       lo
fd000077000000000000000000000001 80 00000000000000000000000000000000 00 00000000000000000000000000000000 00000000 00000002 00000000 80200001    ens19
";
        let routes: Vec<_> = table.lines().filter_map(route6).collect();
        assert_eq!(routes, [route("fd00:77::/64", "ens19", 0x100)]);
    }

    #[test]
    fn the_system_host_gives_the_exit_code_and_kills_a_child_at_its_timeout() {
        let sh = Path::new("/bin/sh");
        let long = Duration::from_secs(5);
        assert_eq!(
            System.run(sh, &["-c", "printf 'public\\n'"], long),
            Some((0, "public\n".to_owned()))
        );
        // is-active of a stopped unit.
        assert_eq!(
            System.run(sh, &["-c", "echo inactive; exit 3"], long),
            Some((3, "inactive\n".to_owned()))
        );
        // A signal gives no exit code.
        assert_eq!(System.run(sh, &["-c", "kill -9 $$"], long), None);
        assert_eq!(
            System.run(Path::new("/nonexistent/firewall-cmd"), &[], long),
            None
        );
        let start = Instant::now();
        assert_eq!(
            System.run(
                sh,
                &["-c", "while :; do :; done"],
                Duration::from_millis(200)
            ),
            None
        );
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "{:?}",
            start.elapsed()
        );
    }
}
