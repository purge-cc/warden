//! The forms and confirms of Configuration › Agents: field state, keys, and
//! the request each one builds for the CLI functions. Every rule and every
//! refusal stays in those functions; a form only collects values.

use std::net::SocketAddr;
use std::path::PathBuf;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use time::OffsetDateTime;

use crate::cli::commands::agent::setup;
use crate::cli::commands::credential::check_new;
use crate::ipc::protocol::AgentAccessStatus;
use crate::mcp::credential::Level;

/// The address a form starts with when the daemon reports none.
const DEFAULT_LISTEN: &str = "127.0.0.1:8053";
/// The longest text a field takes.
const TEXT_MAX: usize = 256;

const NO_YES: &[&str] = &["No", "Yes"];
const LEVELS: &[&str] = &super::levels::LABELS;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    /// Turn agent access on, with its first credential.
    Setup,
    /// The same request, opened on the address of an access that is set up.
    Address,
    /// Replace the generated certificate.
    Regenerate,
    /// Add a credential, with a secret of its own.
    Credential,
    /// Change the level of a credential.
    Level,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Id {
    Listen,
    Names,
    AllowFrom,
    Loopback,
    Name,
    Level,
    Logs,
    EnvFile,
}

#[derive(Debug, Clone)]
pub(crate) enum Value {
    Text(String),
    Choice {
        options: &'static [&'static str],
        at: usize,
    },
}

#[derive(Debug, Clone)]
pub(crate) struct Field {
    pub(crate) id: Id,
    pub(crate) label: &'static str,
    /// One line of help while the field has focus.
    pub(crate) hint: &'static str,
    pub(crate) value: Value,
}

/// What `enable` is asked for, as typed. Holds no secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SetupInput {
    pub(crate) listen: SocketAddr,
    pub(crate) sans: Vec<String>,
    pub(crate) allow_from: Option<Vec<String>>,
    pub(crate) loopback: bool,
    pub(crate) name: String,
    pub(crate) level: Level,
    pub(crate) logs: bool,
    pub(crate) env_file: Option<PathBuf>,
}

/// What `add` is asked for, as typed. Holds no secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NewInput {
    pub(crate) name: String,
    pub(crate) level: Level,
    pub(crate) logs: bool,
}

/// What a key did to a form.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Step {
    Stay,
    Cancel,
    Submit,
}

#[derive(Debug, Clone)]
pub(crate) struct Form {
    pub(crate) kind: Kind,
    pub(crate) fields: Vec<Field>,
    /// An index into the shown fields, then Cancel, then the submit button.
    pub(crate) focus: usize,
    /// The agent a level form changes and the level it had when the form
    /// opened: a later status cannot move the form onto another agent.
    pub(crate) target: Option<(String, Level)>,
}

fn text(id: Id, label: &'static str, hint: &'static str, value: &str) -> Field {
    Field {
        id,
        label,
        hint,
        value: Value::Text(value.to_owned()),
    }
}

fn choice(
    id: Id,
    label: &'static str,
    hint: &'static str,
    options: &'static [&'static str],
    at: usize,
) -> Field {
    Field {
        id,
        label,
        hint,
        value: Value::Choice { options, at },
    }
}

/// What a new credential may do: Read only and no query log to start with.
fn access_fields() -> [Field; 2] {
    [
        choice(
            Id::Level,
            "Level",
            "Read only reads; Ask for approval waits for you; Automatic applies changes itself",
            LEVELS,
            0,
        ),
        choice(
            Id::Logs,
            "Query log",
            "Yes lets the credential read query-log rows",
            NO_YES,
            0,
        ),
    ]
}

impl Form {
    /// The setup form, started from what the daemon reports: its `[api]
    /// listen` on or off. An access that is on keeps its sources and its
    /// first credential. Loopback starts at No: it answers the CLI's
    /// `--loopback` question, which is the operator's to answer.
    pub(crate) fn setup(kind: Kind, status: Option<&AgentAccessStatus>) -> Self {
        let listen = status.map_or(DEFAULT_LISTEN, |access| access.listen.as_str());
        let known = status.filter(|access| access.enabled);
        let allow_from = known.map_or_else(String::new, |access| access.allow_from.join(", "));
        let name = known
            .and_then(|access| access.credentials.first())
            .map_or("agent", |credential| credential.name.as_str());
        let [level, logs] = access_fields();
        Self {
            kind,
            focus: 0,
            target: None,
            fields: vec![
                text(
                    Id::Listen,
                    "Address",
                    "Address and port agents connect to, such as 192.168.1.10:8053",
                    listen,
                ),
                text(
                    Id::Names,
                    "Extra names",
                    "Names or IP addresses agents dial, for a new certificate; blank for none",
                    "",
                ),
                text(
                    Id::AllowFrom,
                    "Allow from",
                    "Sources /mcp admits, comma-separated; blank keeps the list or detects one",
                    &allow_from,
                ),
                choice(
                    Id::Loopback,
                    "Loopback",
                    "Yes confirms a loopback address, which only agents on this host reach",
                    NO_YES,
                    0,
                ),
                text(
                    Id::Name,
                    "Credential",
                    "A name that exists is kept and gets no new secret",
                    name,
                ),
                level,
                logs,
                text(
                    Id::EnvFile,
                    "Env file",
                    "A new file (mode 0600) for the .env block instead of showing it",
                    "",
                ),
            ],
        }
    }

    /// The questions `warden credential add` asks: a name, then the level.
    pub(crate) fn credential() -> Self {
        let mut fields = vec![text(
            Id::Name,
            "Name",
            "1-32 characters: a-z, 0-9 and -",
            "",
        )];
        fields.extend(access_fields());
        Self {
            kind: Kind::Credential,
            focus: 0,
            fields,
            target: None,
        }
    }

    /// The level of the credential `name`, which has `level` now.
    pub(crate) fn level(name: String, level: Level) -> Self {
        Self {
            kind: Kind::Level,
            focus: 0,
            fields: vec![choice(
                Id::Level,
                "Level",
                "",
                LEVELS,
                super::levels::index_of(level),
            )],
            target: Some((name, level)),
        }
    }

    /// The level the Level choice names.
    pub(crate) fn chosen(&self) -> Level {
        super::levels::at(self.choice_of(Id::Level))
    }

    pub(crate) fn regenerate() -> Self {
        Self {
            kind: Kind::Regenerate,
            target: None,
            focus: 0,
            fields: vec![text(
                Id::Names,
                "Names",
                "Names or IP addresses agents dial; blank keeps the listen address only",
                "",
            )],
        }
    }

    fn field(&self, id: Id) -> Option<&Field> {
        self.fields.iter().find(|field| field.id == id)
    }

    fn text_of(&self, id: Id) -> &str {
        match self.field(id).map(|field| &field.value) {
            Some(Value::Text(text)) => text.trim(),
            _ => "",
        }
    }

    fn choice_of(&self, id: Id) -> usize {
        match self.field(id).map(|field| &field.value) {
            Some(Value::Choice { at, .. }) => *at,
            _ => 0,
        }
    }

    /// The indexes of the fields on screen.
    pub(crate) fn shown(&self) -> Vec<usize> {
        (0..self.fields.len()).collect()
    }

    /// The focus index of the Cancel button; the submit button follows.
    pub(crate) fn cancel_index(&self) -> usize {
        self.shown().len()
    }

    pub(crate) fn submit_index(&self) -> usize {
        self.shown().len() + 1
    }

    /// The names a certificate is asked for, split at commas and blanks.
    pub(crate) fn names(&self) -> Vec<String> {
        self.text_of(Id::Names)
            .split(|c: char| c == ',' || c.is_whitespace())
            .filter(|name| !name.is_empty())
            .map(str::to_owned)
            .collect()
    }

    /// The request `enable` takes. A text the CLI would refuse at parse time
    /// comes back as the reason; the rest is left to `enable`.
    pub(crate) fn setup_input(&self, now: OffsetDateTime) -> Result<SetupInput, String> {
        let listen = self.text_of(Id::Listen);
        let listen: SocketAddr = listen.parse().map_err(|_| {
            format!("{listen:?} is not an address and port, such as 192.168.1.10:8053")
        })?;
        let allow_from = match self.text_of(Id::AllowFrom) {
            "" => None,
            value => Some(setup::split_allow_from(value).map_err(|error| format!("{error:#}"))?),
        };
        let NewInput { name, level, logs } = self.credential_input(now)?;
        Ok(SetupInput {
            listen,
            sans: self.names(),
            allow_from,
            loopback: self.choice_of(Id::Loopback) == 1,
            name,
            level,
            logs,
            env_file: match self.text_of(Id::EnvFile) {
                "" => None,
                path => Some(PathBuf::from(path)),
            },
        })
    }

    /// The credential `add` (or `enable`) is asked for, refused with the
    /// CLI's text before anything is written.
    pub(crate) fn credential_input(&self, now: OffsetDateTime) -> Result<NewInput, String> {
        let level = self.chosen();
        let name = self.text_of(Id::Name).to_owned();
        check_new(&name, level, now).map_err(|error| format!("{error:#}"))?;
        Ok(NewInput {
            name,
            level,
            logs: self.choice_of(Id::Logs) == 1,
        })
    }

    pub(crate) fn handle_key(&mut self, key: KeyEvent) -> Step {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        let buttons = self.shown().len() + 1;
        match key.code {
            KeyCode::Esc => return Step::Cancel,
            KeyCode::Char('s') if ctrl => return Step::Submit,
            KeyCode::Tab | KeyCode::Down => self.focus = (self.focus + 1) % (buttons + 1),
            KeyCode::BackTab | KeyCode::Up => self.focus = (self.focus + buttons) % (buttons + 1),
            KeyCode::Enter => {
                if self.focus == self.cancel_index() {
                    return Step::Cancel;
                }
                if self.focus == self.submit_index() {
                    return Step::Submit;
                }
                self.focus += 1;
            }
            code => self.edit(code, ctrl),
        }
        Step::Stay
    }

    /// A key for the focused field: text typed, or a choice turned.
    fn edit(&mut self, code: KeyCode, ctrl: bool) {
        let shown = self.shown();
        let Some(&index) = shown.get(self.focus) else {
            return;
        };
        match (&mut self.fields[index].value, code) {
            (Value::Text(text), KeyCode::Char(c)) if !ctrl && !c.is_control() => {
                if text.chars().count() < TEXT_MAX {
                    text.push(c);
                }
            }
            (Value::Text(text), KeyCode::Backspace) => {
                text.pop();
            }
            (Value::Choice { options, at }, KeyCode::Left) => {
                *at = (*at + options.len() - 1) % options.len();
            }
            (Value::Choice { options, at }, KeyCode::Right | KeyCode::Char(' ')) => {
                *at = (*at + 1) % options.len();
            }
            _ => {}
        }
    }
}

/// What a confirm goes on to do.
#[derive(Debug, Clone)]
pub(crate) enum Act {
    /// `unknown`: the daemon sent no agent access state.
    Disable {
        unknown: bool,
    },
    Regenerate {
        sans: Vec<String>,
    },
    /// A new address for an access that is on at `from`, or `None` when the
    /// daemon sent no status, so a listener may be on anywhere.
    Address {
        from: Option<String>,
        input: SetupInput,
    },
    /// Delete the credential `name`.
    Revoke {
        name: String,
    },
    /// Give the credential `name` a new token.
    Replace {
        name: String,
    },
    /// Give the credential `name` `level`; `raise`: a higher level than it
    /// has, which gives it a new token.
    Level {
        name: String,
        level: Level,
        raise: bool,
    },
    /// Ask once more before a new credential is written at Automatic.
    NewAutomatic {
        next: New,
    },
}

/// What a submitted form goes on to once Automatic is confirmed.
#[derive(Debug, Clone)]
pub(crate) enum New {
    /// `add`, as the new agent form asks.
    Add(NewInput),
    /// `enable`, after the address question when one is needed.
    Setup(SetupInput),
}

impl New {
    pub(crate) fn name(&self) -> &str {
        match self {
            Self::Add(input) => &input.name,
            Self::Setup(input) => &input.name,
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Confirm {
    pub(crate) act: Act,
    /// True when the confirming button has focus. A confirm opens on Cancel.
    pub(crate) primary: bool,
}

impl Confirm {
    pub(crate) fn new(act: Act) -> Self {
        Self {
            act,
            primary: false,
        }
    }

    /// `Some(true)` to go on, `Some(false)` to cancel, `None` to stay.
    pub(crate) fn handle_key(&mut self, code: KeyCode) -> Option<bool> {
        match crate::tui::confirmation_key(&mut self.primary, code) {
            KeyCode::Char('y' | 'Y') => Some(true),
            KeyCode::Char('n' | 'N') | KeyCode::Esc => Some(false),
            _ => None,
        }
    }
}
