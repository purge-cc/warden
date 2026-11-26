//! Agent credentials: the `wmc1_` token grammar, secret generation and the
//! `[[api.credentials]]` entries.
//!
//! A token is `wmc1_` + a 12-character public id from `[a-z0-9]` + `_` +
//! 64 lowercase hex characters of secret. The id finds the entry without
//! hashing every credential; only the secret part is hashed and stored,
//! with the helpers the admin token uses.
//!
//! The config keeps the entries as raw TOML tables and this module types
//! them, so a bad entry disables that credential with a warning and never
//! fails a load or a reload.

use std::collections::{BTreeMap, HashMap};
use std::fmt;

use rand_core::RngCore;
use time::{Date, Month, OffsetDateTime, UtcOffset};

use crate::auth::token::hash_token;
use crate::config::loader::LoadedConfigV5;
use crate::operator_rules::{ErrorCode, OperatorRulesError};

/// Prefix of every agent token: secret scanners can spot a leak, and an
/// admin token (`ps_`) fails the grammar before any lookup.
pub const TOKEN_PREFIX: &str = "wmc1_";

/// Length of the public credential id.
pub const ID_LEN: usize = 12;

/// Hex length of the secret part: 256 bits from the OS RNG.
const SECRET_LEN: usize = 64;

/// Size of the id alphabet `[0-9a-z]`, which is also the radix
/// `char::from_digit` maps it with.
const ID_RADIX: u8 = 36;

/// Bytes at or above this value are drawn again, so every id character is
/// equally likely: 252 is the largest multiple of 36 that fits in a byte.
const ID_BYTE_LIMIT: u8 = u8::MAX - u8::MAX % ID_RADIX;

const NAME_MAX: usize = 32;
const HASH_LEN: usize = 64;
const APPLIES_PER_HOUR: std::ops::RangeInclusive<u32> = 1..=600;

/// Lifetime given at creation to a credential that writes or has
/// `logs:read`, unless the operator names a date or `never`.
const DEFAULT_LIFETIME: time::Duration = time::Duration::days(90);

/// `warden status` and `warden credential list` warn this many days ahead.
const EXPIRY_WARN_DAYS: i64 = 14;

/// Keys an entry may carry. Any other key disables the entry, so a typo
/// such as `expire` cannot leave a writing credential without its expiry.
const ENTRY_KEYS: [&str; 7] = [
    "name",
    "id",
    "hash",
    "level",
    "logs",
    "expires",
    "applies_per_hour",
];

/// The keys `level` replaced. An entry with one is disabled rather than
/// mapped, so no grant is decided for the operator.
pub(crate) const OLD_KEYS: [&str; 2] = ["preset", "mode"];

/// What a credential may do, from least to most: the order is the one a
/// raise follows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    /// Reads only.
    ReadOnly,
    /// Every plan waits for the operator's approval.
    AskForApproval,
    /// Plans apply through the confirmed apply.
    Automatic,
}

impl Level {
    pub const ALL: [Self; 3] = [Self::ReadOnly, Self::AskForApproval, Self::Automatic];

    /// The spelling the config and the CLI use.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnly => "read-only",
            Self::AskForApproval => "ask-for-approval",
            Self::Automatic => "automatic",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|level| level.as_str() == value)
    }

    /// Whether the credential may change anything.
    pub fn writes(self) -> bool {
        self != Self::ReadOnly
    }
}

/// One valid `[[api.credentials]]` entry.
#[derive(Clone, PartialEq, Eq)]
pub struct Credential {
    pub id: String,
    pub name: String,
    /// SHA-256 hex of the secret part of the token.
    pub hash: String,
    pub level: Level,
    /// The `logs:read` scope: query-log rows.
    pub logs: bool,
    /// First UTC day on which the credential no longer authenticates.
    pub expires: Option<Date>,
    pub applies_per_hour: Option<u32>,
}

// Written by hand so a `{:?}` in a log line never prints the hash.
impl fmt::Debug for Credential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credential")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("hash", &"<redacted>")
            .field("level", &self.level)
            .field("logs", &self.logs)
            .field("expires", &self.expires)
            .field("applies_per_hour", &self.applies_per_hour)
            .finish()
    }
}

/// The hash of the secret a caller authenticated with, so a new secret
/// written under the same id refuses the old one before any reload.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct SecretHash(pub String);

// Written by hand so a `{:?}` in a log line never prints the hash.
impl fmt::Debug for SecretHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretHash(<redacted>)")
    }
}

/// The valid credentials of one config load, by id.
#[derive(Debug, Default)]
pub struct CredentialSet {
    by_id: BTreeMap<String, Credential>,
}

impl CredentialSet {
    /// Ids are unique after [`parse_entries`]; a repeated id keeps the last.
    pub fn new(credentials: Vec<Credential>) -> Self {
        Self {
            by_id: credentials.into_iter().map(|c| (c.id.clone(), c)).collect(),
        }
    }

    pub fn get(&self, id: &str) -> Option<&Credential> {
        self.by_id.get(id)
    }

    /// The credentials in id order.
    pub fn iter(&self) -> impl Iterator<Item = &Credential> {
        self.by_id.values()
    }
}

/// Why an entry was skipped, or what is wrong with one that still loads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntryProblem {
    Missing(&'static str),
    WrongType(&'static str),
    /// An unexpected key, shown with terminal-unsafe characters replaced.
    UnknownKey(String),
    BadName,
    BadId,
    BadHash,
    /// `preset` or `mode`, which `level` replaced.
    OldKeys,
    UnknownLevel,
    BadExpires,
    BadAppliesPerHour,
    DuplicateName,
    DuplicateId,
    /// The entry loads and refuses its secret as expired.
    Expired,
}

/// A problem with the entry at `index` of `[[api.credentials]]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryIssue {
    pub index: usize,
    /// The entry's name, only when it is a valid name.
    pub name: Option<String>,
    pub problem: EntryProblem,
}

impl EntryIssue {
    /// Whether the entry was left out of the credential set.
    pub fn skipped(&self) -> bool {
        self.problem != EntryProblem::Expired
    }
}

impl fmt::Display for EntryIssue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "api.credentials[{}]", self.index)?;
        if let Some(name) = &self.name {
            write!(f, " ({name})")?;
        }
        let what = match &self.problem {
            EntryProblem::Missing(key) => format!("`{key}` is missing"),
            EntryProblem::WrongType(key) => format!("`{key}` has the wrong type"),
            EntryProblem::UnknownKey(key) => format!("unknown key `{key}`"),
            EntryProblem::BadName => "`name` must be 1-32 characters of a-z, 0-9 and -".into(),
            EntryProblem::BadId => "`id` must be 12 characters of a-z and 0-9".into(),
            EntryProblem::BadHash => "`hash` must be 64 lowercase hex characters".into(),
            EntryProblem::OldKeys => "`preset` and `mode` are replaced by `level` (read-only, \
                                      ask-for-approval or automatic)"
                .into(),
            EntryProblem::UnknownLevel => {
                "`level` must be read-only, ask-for-approval or automatic".into()
            }
            EntryProblem::BadExpires => "`expires` must be a date (YYYY-MM-DD)".into(),
            EntryProblem::BadAppliesPerHour => "`applies_per_hour` must be 1-600".into(),
            EntryProblem::DuplicateName => "another entry has the same name".into(),
            EntryProblem::DuplicateId => "another entry has the same id".into(),
            EntryProblem::Expired => {
                let replace = self.name.as_deref().unwrap_or("NAME");
                return write!(
                    f,
                    ": the credential has expired and its secret is refused; \
                     run `warden credential replace {replace}`"
                );
            }
        };
        write!(f, ": {what}; the credential is disabled")
    }
}

/// Type the raw `[[api.credentials]]` entries. Valid entries come back in
/// config order; every skipped entry, and every expired one (which still
/// loads), comes back as an issue. Entries that share a name or an id are
/// all skipped, since neither can be told apart from the other.
pub fn parse_entries(
    raw: &[toml::Table],
    now: OffsetDateTime,
) -> (Vec<Credential>, Vec<EntryIssue>) {
    let today = utc_date(now);
    let mut issues = Vec::new();
    let mut parsed = Vec::new();
    for (index, entry) in raw.iter().enumerate() {
        match parse_entry(entry) {
            Ok(credential) => parsed.push((index, credential)),
            Err(problem) => issues.push(EntryIssue {
                index,
                name: entry
                    .get("name")
                    .and_then(toml::Value::as_str)
                    .filter(|name| is_name(name))
                    .map(str::to_owned),
                problem,
            }),
        }
    }

    let mut names: HashMap<String, usize> = HashMap::new();
    let mut ids: HashMap<String, usize> = HashMap::new();
    for (_, credential) in &parsed {
        *names.entry(credential.name.clone()).or_default() += 1;
        *ids.entry(credential.id.clone()).or_default() += 1;
    }
    let repeated =
        |counts: &HashMap<String, usize>, key: &str| counts.get(key).is_some_and(|&n| n > 1);

    let mut credentials = Vec::with_capacity(parsed.len());
    for (index, credential) in parsed {
        let problem = if repeated(&names, &credential.name) {
            Some(EntryProblem::DuplicateName)
        } else if repeated(&ids, &credential.id) {
            Some(EntryProblem::DuplicateId)
        } else if expiry_state(credential.expires, today) == ExpiryState::Expired {
            Some(EntryProblem::Expired)
        } else {
            None
        };
        if let Some(problem) = problem {
            let issue = EntryIssue {
                index,
                name: Some(credential.name.clone()),
                problem,
            };
            let skipped = issue.skipped();
            issues.push(issue);
            if skipped {
                continue;
            }
        }
        credentials.push(credential);
    }
    issues.sort_by_key(|issue| issue.index);
    (credentials, issues)
}

fn parse_entry(entry: &toml::Table) -> Result<Credential, EntryProblem> {
    if OLD_KEYS.iter().any(|key| entry.contains_key(*key)) {
        return Err(EntryProblem::OldKeys);
    }
    if let Some(key) = entry.keys().find(|key| !ENTRY_KEYS.contains(&key.as_str())) {
        return Err(EntryProblem::UnknownKey(
            crate::tui::text::terminal_safe(key).into_owned(),
        ));
    }
    let name = required_str(entry, "name")?;
    if !is_name(name) {
        return Err(EntryProblem::BadName);
    }
    let id = required_str(entry, "id")?;
    if !is_id(id) {
        return Err(EntryProblem::BadId);
    }
    let hash = required_str(entry, "hash")?;
    if !(hash.len() == HASH_LEN && is_lower_hex(hash)) {
        return Err(EntryProblem::BadHash);
    }
    let level = Level::parse(required_str(entry, "level")?).ok_or(EntryProblem::UnknownLevel)?;
    let logs = match entry.get("logs") {
        None => false,
        Some(toml::Value::Boolean(logs)) => *logs,
        Some(_) => return Err(EntryProblem::WrongType("logs")),
    };
    let expires = entry
        .get("expires")
        .map(|value| parse_date(value).ok_or(EntryProblem::BadExpires))
        .transpose()?;
    let applies_per_hour = entry
        .get("applies_per_hour")
        .map(|value| {
            value
                .as_integer()
                .and_then(|n| u32::try_from(n).ok())
                .filter(|n| APPLIES_PER_HOUR.contains(n))
                .ok_or(EntryProblem::BadAppliesPerHour)
        })
        .transpose()?;
    Ok(Credential {
        id: id.to_owned(),
        name: name.to_owned(),
        hash: hash.to_owned(),
        level,
        logs,
        expires,
        applies_per_hour,
    })
}

fn required_str<'a>(entry: &'a toml::Table, key: &'static str) -> Result<&'a str, EntryProblem> {
    optional_str(entry, key)?.ok_or(EntryProblem::Missing(key))
}

fn optional_str<'a>(
    entry: &'a toml::Table,
    key: &'static str,
) -> Result<Option<&'a str>, EntryProblem> {
    entry
        .get(key)
        .map(|value| value.as_str().ok_or(EntryProblem::WrongType(key)))
        .transpose()
}

/// A TOML local date (`2027-01-26`) or the same text as a string. A date
/// with a time or an offset is refused rather than cut to its day.
pub(crate) fn parse_date(value: &toml::Value) -> Option<Date> {
    match value {
        toml::Value::Datetime(dt) if dt.time.is_none() && dt.offset.is_none() => {
            let date = dt.date?;
            Date::from_calendar_date(
                i32::from(date.year),
                Month::try_from(date.month).ok()?,
                date.day,
            )
            .ok()
        }
        toml::Value::String(text) => Date::parse(
            text,
            time::macros::format_description!("[year]-[month]-[day]"),
        )
        .ok(),
        _ => None,
    }
}

fn is_name(value: &str) -> bool {
    (1..=NAME_MAX).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || b.is_ascii_lowercase() || b == b'-')
}

/// The expiry `warden credential add` and `replace` set when the operator
/// names none: 90 days for a credential that writes or has `logs:read`.
pub fn default_expiry(level: Level, logs: bool, created: Date) -> Option<Date> {
    if level.writes() || logs {
        created.checked_add(DEFAULT_LIFETIME)
    } else {
        None
    }
}

/// Where a credential stands against its expiry date.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExpiryState {
    None,
    /// Expires in `days` days (1-14).
    Soon {
        days: u32,
    },
    Expired,
}

/// `expires` is the first day the credential no longer works, so it is
/// expired on that day and after.
pub fn expiry_state(expires: Option<Date>, today: Date) -> ExpiryState {
    let Some(expires) = expires else {
        return ExpiryState::None;
    };
    let days = (expires - today).whole_days();
    if days <= 0 {
        ExpiryState::Expired
    } else if days <= EXPIRY_WARN_DAYS {
        u32::try_from(days).map_or(ExpiryState::None, |days| ExpiryState::Soon { days })
    } else {
        ExpiryState::None
    }
}

/// Expiry dates are UTC days.
pub(crate) fn utc_date(now: OffsetDateTime) -> Date {
    now.to_offset(UtcOffset::UTC).date()
}

/// Why the credential `id`, which had `level` and the secret of `hash`, no
/// longer holds in `set` on `today`, as the code an audit record carries;
/// `None` while it holds. A change of its hourly limit, its `logs` scope or
/// its expiry date keeps it, until the date is reached.
pub(crate) fn change(
    set: &CredentialSet,
    id: &str,
    hash: &SecretHash,
    level: Level,
    today: Date,
) -> Option<&'static str> {
    let Some(live) = set.get(id) else {
        return Some("credential_revoked");
    };
    if expiry_state(live.expires, today) == ExpiryState::Expired {
        Some("credential_expired")
    } else if live.level != level {
        Some("level_changed")
    } else if live.hash != hash.0 {
        Some("credential_replaced")
    } else {
        None
    }
}

/// The guard an agent change runs on the tree it loaded under the config
/// write lock: it refuses with `refusal` unless the credential `id` holds
/// in that tree with `hash` and `level` (see [`change`]), also when no
/// reload applied the edit.
pub(crate) fn guard(
    id: String,
    hash: SecretHash,
    level: Level,
    refusal: &'static str,
) -> impl Fn(&LoadedConfigV5) -> Result<(), OperatorRulesError> + Send + Sync + 'static {
    move |loaded| {
        let now = OffsetDateTime::now_utc();
        let set = CredentialSet::new(parse_entries(&loaded.config.api.credentials, now).0);
        match change(&set, &id, &hash, level, utc_date(now)) {
            None => Ok(()),
            Some(_) => Err(OperatorRulesError::new(ErrorCode::PlanConflict, refusal)),
        }
    }
}

/// A freshly generated credential. `token` is shown to the operator once and
/// never stored; `hash` is what the config keeps. No `Debug`, so the token
/// cannot reach a log line through a stray `{:?}`.
pub struct NewSecret {
    pub id: String,
    pub token: String,
    pub hash: String,
}

/// Generate a new id and secret.
pub fn generate() -> NewSecret {
    secret_for(generate_id())
}

/// Generate a new secret for the credential `id`, for a raise that keeps
/// the id.
pub fn secret_for(id: String) -> NewSecret {
    let mut buf = [0u8; SECRET_LEN / 2];
    rand_core::OsRng.fill_bytes(&mut buf);
    let secret = hex::encode(buf);
    NewSecret {
        hash: hash_token(&secret),
        token: format!("{TOKEN_PREFIX}{id}_{secret}"),
        id,
    }
}

fn generate_id() -> String {
    let mut id = String::with_capacity(ID_LEN);
    let mut buf = [0u8; 16];
    while id.len() < ID_LEN {
        rand_core::OsRng.fill_bytes(&mut buf);
        let missing = ID_LEN - id.len();
        id.extend(
            buf.iter()
                .filter(|&&byte| byte < ID_BYTE_LIMIT)
                .filter_map(|&byte| {
                    char::from_digit(u32::from(byte % ID_RADIX), u32::from(ID_RADIX))
                })
                .take(missing),
        );
    }
    id
}

/// Split a bearer into `(id, secret)` at the fixed widths of the grammar.
/// Anything that is not exactly `wmc1_` + id + `_` + secret gives `None`.
pub fn split_token(bearer: &str) -> Option<(&str, &str)> {
    let rest = bearer.strip_prefix(TOKEN_PREFIX)?;
    let id = rest.get(..ID_LEN)?;
    let secret = rest.get(ID_LEN..)?.strip_prefix('_')?;
    (is_id(id) && secret.len() == SECRET_LEN && is_lower_hex(secret)).then_some((id, secret))
}

/// Whether `value` is a well-formed public credential id.
pub fn is_id(value: &str) -> bool {
    value.len() == ID_LEN
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || b.is_ascii_lowercase())
}

fn is_lower_hex(value: &str) -> bool {
    value
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
mod tests {
    use super::*;
    use crate::auth::token::verify_token;
    use sha2::{Digest, Sha256};
    use time::macros::{date, datetime};

    const ID: &str = "a1b2c3d4e5f6";
    const SECRET: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn token(id: &str, secret: &str) -> String {
        format!("wmc1_{id}_{secret}")
    }

    #[test]
    fn generated_token_follows_the_grammar() {
        let new = generate();
        assert_eq!(new.token.len(), 5 + 12 + 1 + 64);
        let (id, secret) = split_token(&new.token).expect("generated token splits");
        assert_eq!(id, new.id);
        assert!(is_id(id));
        assert!(is_lower_hex(secret));
    }

    #[test]
    fn stored_hash_is_sha256_of_the_secret_part_only() {
        let new = generate();
        let (_, secret) = split_token(&new.token).unwrap();
        assert_eq!(new.hash, hex::encode(Sha256::digest(secret.as_bytes())));
        assert_ne!(new.hash, hash_token(&new.token));
        assert!(verify_token(secret, &new.hash));
        assert!(!verify_token(&new.token, &new.hash));
        assert!(!verify_token(SECRET, &new.hash));
    }

    #[test]
    fn ids_are_fresh_and_use_only_the_alphabet() {
        let ids: std::collections::HashSet<String> = (0..200).map(|_| generate().id).collect();
        assert_eq!(ids.len(), 200);
        assert!(ids.iter().all(|id| is_id(id)));
        // Over 2,400 characters every one of the 36 shows up, so the
        // mapping is not stuck on digits or on a short range.
        let seen: std::collections::HashSet<char> = ids.iter().flat_map(|id| id.chars()).collect();
        assert_eq!(seen.len(), 36);
    }

    #[test]
    fn well_formed_token_splits_at_fixed_widths() {
        assert_eq!(split_token(&token(ID, SECRET)), Some((ID, SECRET)));
    }

    #[test]
    fn grammar_refuses_everything_else() {
        let long_secret = format!("{SECRET}0");
        let refused = [
            String::new(),
            "wmc1_".to_string(),
            format!("wmc2_{ID}_{SECRET}"),
            format!("WMC1_{ID}_{SECRET}"),
            format!("ps_{SECRET}"),
            // Wrong widths.
            token("a1b2c3d4e5f", SECRET),
            token("a1b2c3d4e5f6a", SECRET),
            token(ID, &SECRET[..63]),
            token(ID, &long_secret),
            // Upper case in either part.
            token("A1B2C3D4E5F6", SECRET),
            token(ID, &SECRET.to_uppercase()),
            // Extra or missing underscores.
            format!("wmc1_{ID}__{SECRET}"),
            format!("wmc1_{ID}{SECRET}"),
            format!("wmc1_a1b2c_d4e5f6_{SECRET}"),
            // An operator NAME in place of the id.
            token("my-laptop-01", SECRET),
            token("laptop", SECRET),
            // Non-hex secret, whitespace, and a multi-byte character on
            // the id boundary.
            token(ID, &SECRET.replace('a', "g")),
            format!("{} ", token(ID, SECRET)),
            format!("{}\n", token(ID, SECRET)),
            format!("wmc1_a1b2c3d4e5fé_{SECRET}"),
        ];
        for bearer in &refused {
            assert_eq!(split_token(bearer), None, "accepted {bearer:?}");
        }
    }

    const HASH: &str = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
    const NOW: OffsetDateTime = datetime!(2026-11-02 12:00 UTC);

    fn entries(doc: &str) -> Vec<toml::Table> {
        let table: toml::Table = toml::from_str(doc).unwrap();
        table["c"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry.as_table().unwrap().clone())
            .collect()
    }

    fn entry(name: &str, id: &str, rest: &str) -> String {
        format!("[[c]]\nname = \"{name}\"\nid = \"{id}\"\nhash = \"{HASH}\"\n{rest}\n")
    }

    #[test]
    fn valid_entries_parse_with_their_defaults() {
        let doc = [
            entry("ro", "aaaaaaaaaaaa", "level = \"read-only\""),
            entry(
                "mg",
                "bbbbbbbbbbbb",
                "level = \"ask-for-approval\"\nexpires = 2027-01-31",
            ),
            entry(
                "auto",
                "cccccccccccc",
                "level = \"automatic\"\nlogs = true\n\
                 expires = \"2026-11-20\"\napplies_per_hour = 600",
            ),
        ]
        .concat();
        let (credentials, issues) = parse_entries(&entries(&doc), NOW);
        assert_eq!(issues, vec![]);
        assert_eq!(credentials.len(), 3);
        let ro = &credentials[0];
        assert_eq!((ro.level, ro.logs), (Level::ReadOnly, false));
        assert_eq!((ro.expires, ro.applies_per_hour), (None, None));
        assert_eq!(ro.hash, HASH);
        let mg = &credentials[1];
        assert_eq!(mg.level, Level::AskForApproval);
        assert_eq!(mg.expires, Some(date!(2027 - 01 - 31)));
        let auto = &credentials[2];
        assert_eq!((auto.level, auto.logs), (Level::Automatic, true));
        assert_eq!(auto.expires, Some(date!(2026 - 11 - 20)));
        assert_eq!(auto.applies_per_hour, Some(600));
    }

    #[test]
    fn a_level_entry_parses_and_the_old_keys_are_refused() {
        for (word, level) in [
            ("read-only", Level::ReadOnly),
            ("ask-for-approval", Level::AskForApproval),
            ("automatic", Level::Automatic),
        ] {
            let doc = entry("x", "aaaaaaaaaaaa", &format!("level = \"{word}\""));
            let (credentials, issues) = parse_entries(&entries(&doc), NOW);
            assert_eq!(issues, vec![], "{word}");
            assert_eq!(credentials[0].level, level);
            assert_eq!(level.as_str(), word);
            assert_eq!(Level::parse(word), Some(level));
        }
        let refused = |rest: &str| {
            let (credentials, issues) =
                parse_entries(&entries(&entry("x", "aaaaaaaaaaaa", rest)), NOW);
            assert!(credentials.is_empty(), "{rest}");
            assert_eq!(issues.len(), 1, "{rest}");
            issues[0].to_string()
        };
        let old =
            "api.credentials[0] (x): `preset` and `mode` are replaced by `level` (read-only, \
                   ask-for-approval or automatic); the credential is disabled";
        // Either old key disables the entry, also next to a valid level.
        for rest in [
            "preset = \"read-only\"",
            "preset = \"manage\"\nmode = \"autonomous\"",
            "mode = \"confirm\"",
            "level = \"automatic\"\nmode = \"confirm\"",
            "level = \"read-only\"\npreset = \"read-only\"\nexpire = 2027-01-01",
        ] {
            assert_eq!(refused(rest), old, "{rest}");
        }
        assert_eq!(
            refused("level = \"manage\""),
            "api.credentials[0] (x): `level` must be read-only, ask-for-approval or automatic; \
             the credential is disabled"
        );
        assert_eq!(
            refused(""),
            "api.credentials[0] (x): `level` is missing; the credential is disabled"
        );
    }

    #[test]
    fn each_rule_skips_only_its_entry() {
        let id = "dddddddddddd";
        let cases: Vec<(String, EntryProblem)> = vec![
            (
                format!("[[c]]\nid = \"{id}\"\nhash = \"{HASH}\"\nlevel = \"ask-for-approval\""),
                EntryProblem::Missing("name"),
            ),
            (
                format!("[[c]]\nname = \"x\"\nhash = \"{HASH}\"\nlevel = \"ask-for-approval\""),
                EntryProblem::Missing("id"),
            ),
            (
                format!("[[c]]\nname = \"x\"\nid = \"{id}\"\nlevel = \"ask-for-approval\""),
                EntryProblem::Missing("hash"),
            ),
            (entry("x", id, ""), EntryProblem::Missing("level")),
            (
                format!("[[c]]\nname = 7\nid = \"{id}\"\nhash = \"{HASH}\"\nlevel = \"ask-for-approval\""),
                EntryProblem::WrongType("name"),
            ),
            (
                entry("Laptop", id, "level = \"ask-for-approval\""),
                EntryProblem::BadName,
            ),
            (entry("", id, "level = \"ask-for-approval\""), EntryProblem::BadName),
            (
                entry("a_b", id, "level = \"ask-for-approval\""),
                EntryProblem::BadName,
            ),
            (
                entry(&"a".repeat(33), id, "level = \"ask-for-approval\""),
                EntryProblem::BadName,
            ),
            (
                entry("x", "abc", "level = \"ask-for-approval\""),
                EntryProblem::BadId,
            ),
            (
                entry("x", "DDDDDDDDDDDD", "level = \"ask-for-approval\""),
                EntryProblem::BadId,
            ),
            (
                format!(
                    "[[c]]\nname = \"x\"\nid = \"{id}\"\nhash = \"{}\"\nlevel = \"ask-for-approval\"",
                    HASH.to_uppercase()
                ),
                EntryProblem::BadHash,
            ),
            (
                format!(
                    "[[c]]\nname = \"x\"\nid = \"{id}\"\nhash = \"{}\"\nlevel = \"ask-for-approval\"",
                    &HASH[1..]
                ),
                EntryProblem::BadHash,
            ),
            (
                entry("x", id, "level = \"admin\""),
                EntryProblem::UnknownLevel,
            ),
            (entry("x", id, "level = 1"), EntryProblem::WrongType("level")),
            (
                entry("x", id, "preset = \"manage\"\nmode = \"autonomous\""),
                EntryProblem::OldKeys,
            ),
            (
                entry("x", id, "level = \"read-only\"\nmode = \"confirm\""),
                EntryProblem::OldKeys,
            ),
            (
                entry("x", id, "level = \"ask-for-approval\"\nlogs = \"yes\""),
                EntryProblem::WrongType("logs"),
            ),
            (
                entry("x", id, "level = \"ask-for-approval\"\nexpires = \"next week\""),
                EntryProblem::BadExpires,
            ),
            (
                entry("x", id, "level = \"ask-for-approval\"\nexpires = \"2027-02-30\""),
                EntryProblem::BadExpires,
            ),
            (
                entry(
                    "x",
                    id,
                    "level = \"ask-for-approval\"\nexpires = 2027-01-26T10:00:00",
                ),
                EntryProblem::BadExpires,
            ),
            (
                entry("x", id, "level = \"ask-for-approval\"\napplies_per_hour = 0"),
                EntryProblem::BadAppliesPerHour,
            ),
            (
                entry("x", id, "level = \"ask-for-approval\"\napplies_per_hour = 601"),
                EntryProblem::BadAppliesPerHour,
            ),
            (
                entry("x", id, "level = \"ask-for-approval\"\napplies_per_hour = -1"),
                EntryProblem::BadAppliesPerHour,
            ),
            (
                entry("x", id, "level = \"ask-for-approval\"\napplies_per_hour = \"30\""),
                EntryProblem::BadAppliesPerHour,
            ),
            (
                entry("x", id, "level = \"ask-for-approval\"\nexpire = 2027-01-26"),
                EntryProblem::UnknownKey("expire".into()),
            ),
            (
                entry("x", id, "level = \"ask-for-approval\"\n\"a\\u001bb\" = 1"),
                EntryProblem::UnknownKey("a\u{FFFD}b".into()),
            ),
        ];
        let good = entry("good", "eeeeeeeeeeee", "level = \"read-only\"");
        for (bad, problem) in cases {
            let doc = format!("{good}\n{bad}\n");
            let (credentials, issues) = parse_entries(&entries(&doc), NOW);
            assert_eq!(credentials.len(), 1, "{bad}");
            assert_eq!(credentials[0].name, "good");
            assert_eq!(issues.len(), 1, "{bad}");
            assert_eq!(issues[0].index, 1);
            assert_eq!(issues[0].problem, problem, "{bad}");
            assert!(issues[0].skipped());
        }
    }

    #[test]
    fn repeated_names_and_ids_disable_every_copy() {
        let doc = [
            entry("same", "aaaaaaaaaaaa", "level = \"read-only\""),
            entry("same", "bbbbbbbbbbbb", "level = \"read-only\""),
            entry("one", "cccccccccccc", "level = \"read-only\""),
            entry("two", "cccccccccccc", "level = \"read-only\""),
            entry("kept", "dddddddddddd", "level = \"read-only\""),
        ]
        .concat();
        let (credentials, issues) = parse_entries(&entries(&doc), NOW);
        let names: Vec<&str> = credentials.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, ["kept"]);
        let problems: Vec<(usize, &EntryProblem)> =
            issues.iter().map(|i| (i.index, &i.problem)).collect();
        assert_eq!(
            problems,
            [
                (0, &EntryProblem::DuplicateName),
                (1, &EntryProblem::DuplicateName),
                (2, &EntryProblem::DuplicateId),
                (3, &EntryProblem::DuplicateId),
            ]
        );
    }

    #[test]
    fn a_past_expiry_loads_and_warns() {
        for (expires, expired) in [
            ("2026-11-01", true),
            ("2026-11-02", true),
            ("2026-11-03", false),
        ] {
            let doc = entry(
                "mg",
                "aaaaaaaaaaaa",
                &format!("level = \"ask-for-approval\"\nexpires = {expires}"),
            );
            let (credentials, issues) = parse_entries(&entries(&doc), NOW);
            assert_eq!(credentials.len(), 1, "{expires}");
            if expired {
                assert_eq!(issues.len(), 1);
                assert_eq!(issues[0].problem, EntryProblem::Expired);
                assert!(!issues[0].skipped());
                assert!(issues[0]
                    .to_string()
                    .contains("warden credential replace mg"));
            } else {
                assert_eq!(issues, vec![]);
            }
        }
    }

    #[test]
    fn issue_text_and_debug_never_show_the_hash() {
        let doc = [
            entry("x", "abc", "level = \"ask-for-approval\""),
            entry(
                "mg",
                "aaaaaaaaaaaa",
                "level = \"ask-for-approval\"\nexpires = 2020-01-01",
            ),
        ]
        .concat();
        let (credentials, issues) = parse_entries(&entries(&doc), NOW);
        for issue in &issues {
            assert!(!issue.to_string().contains(HASH), "{issue}");
        }
        assert!(!format!("{:?}", credentials[0]).contains(HASH));
    }

    #[test]
    fn default_expiry_gives_90_days_to_writing_levels_and_logs() {
        let created = date!(2026 - 11 - 02);
        let later = Some(date!(2027 - 01 - 31));
        assert_eq!(default_expiry(Level::AskForApproval, false, created), later);
        assert_eq!(default_expiry(Level::Automatic, false, created), later);
        assert_eq!(default_expiry(Level::ReadOnly, true, created), later);
        assert_eq!(default_expiry(Level::ReadOnly, false, created), None);
    }

    #[test]
    fn expiry_state_warns_from_fourteen_days() {
        let today = date!(2026 - 11 - 02);
        let at = |days: i64| Some(today + time::Duration::days(days));
        assert_eq!(expiry_state(None, today), ExpiryState::None);
        assert_eq!(expiry_state(at(15), today), ExpiryState::None);
        assert_eq!(expiry_state(at(14), today), ExpiryState::Soon { days: 14 });
        assert_eq!(expiry_state(at(1), today), ExpiryState::Soon { days: 1 });
        assert_eq!(expiry_state(at(0), today), ExpiryState::Expired);
        assert_eq!(expiry_state(at(-3), today), ExpiryState::Expired);
    }

    #[test]
    fn a_credential_holds_until_it_is_revoked_expires_or_changes_level_or_secret() {
        let rest = "level = \"automatic\"\nexpires = 2026-11-20";
        let (credentials, _) = parse_entries(&entries(&entry("auto", "cccccccccccc", rest)), NOW);
        let set = CredentialSet::new(credentials);
        let today = date!(2026 - 11 - 02);
        let hash = SecretHash(HASH.into());
        let check = |id, level, today| change(&set, id, &hash, level, today);
        assert_eq!(check("cccccccccccc", Level::Automatic, today), None);
        let revoked = check("aaaaaaaaaaaa", Level::Automatic, today);
        assert_eq!(revoked, Some("credential_revoked"));
        let expired = check("cccccccccccc", Level::Automatic, date!(2026 - 11 - 20));
        assert_eq!(expired, Some("credential_expired"));
        for other in [Level::ReadOnly, Level::AskForApproval] {
            assert_eq!(check("cccccccccccc", other, today), Some("level_changed"));
        }
        // A new secret under the same id: the old one no longer holds, and
        // a level changed with it reads as the level change.
        let old = SecretHash("d".repeat(64));
        let replaced = change(&set, "cccccccccccc", &old, Level::Automatic, today);
        assert_eq!(replaced, Some("credential_replaced"));
        let both = change(&set, "cccccccccccc", &old, Level::AskForApproval, today);
        assert_eq!(both, Some("level_changed"));
    }

    /// Two entries with one id are both skipped, so the guard reads the
    /// credential as revoked.
    #[test]
    fn the_guard_reads_a_duplicated_id_as_revoked() {
        let tree = |doc: String| LoadedConfigV5 {
            config: toml::from_str(&format!("schema_version = 5\n{doc}")).unwrap(),
            master_path: std::path::PathBuf::new(),
            files_loaded: Vec::new(),
            total_bytes: 0,
            provenance: Default::default(),
            pack_bodies: Default::default(),
        };
        let rest = "level = \"automatic\"";
        let one = entry("auto", "cccccccccccc", rest).replace("[[c]]", "[[api.credentials]]");
        let copy = entry("copy", "cccccccccccc", rest).replace("[[c]]", "[[api.credentials]]");
        let guard = guard(
            "cccccccccccc".into(),
            SecretHash(HASH.into()),
            Level::Automatic,
            "refused",
        );
        assert!(guard(&tree(one.clone())).is_ok());
        // The guard holds only for the level and the secret it was built
        // with.
        let lower = one.replace("automatic", "ask-for-approval");
        let refused = guard(&tree(lower)).unwrap_err();
        assert_eq!(refused.code, ErrorCode::PlanConflict);
        let rehashed = one.replace(HASH, &"d".repeat(64));
        assert_eq!(
            guard(&tree(rehashed)).unwrap_err().code,
            ErrorCode::PlanConflict
        );
        let error = guard(&tree(format!("{one}{copy}"))).unwrap_err();
        assert_eq!(error.code, ErrorCode::PlanConflict);
        assert_eq!(error.message, "refused");
    }
}
