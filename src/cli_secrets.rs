//! Local secret management. Neither passwords nor values are command arguments.
mod terminal;
use acpflow::{
    Error, Result,
    vault::{Resolver, SecretReference, UnlockedVault, Vault, VaultError, VaultResult},
};
use std::{path::Path, sync::Mutex};
use terminal::{Finish, Terminal};
use zeroize::Zeroizing;

const PASSWORD_BYTES: usize = 64 * 1024;
const VALUE_BYTES: usize = 16 * 1024;

fn error(error: VaultError) -> Error {
    match error {
        VaultError::Control(error) => error,
        VaultError::Unavailable => Error::SecretUnlock,
        VaultError::Invalid => Error::Definition("invalid secret declaration or value".into()),
    }
}
fn password(terminal: &mut Terminal, prompt: &str) -> Result<Zeroizing<Vec<u8>>> {
    terminal.read(prompt, PASSWORD_BYTES, Finish::Line)
}
fn confirmation(terminal: &mut Terminal, first: &[u8]) -> Result<()> {
    let second = password(terminal, "Confirm new password (hidden): ")?;
    if first != second.as_slice() {
        return Err(Error::SecretInput);
    }
    Ok(())
}

pub(super) fn manage(args: &super::Args) -> Result<bool> {
    args.allow(
        &["--db", "--key-file", "--name", "--epoch", "--revision"],
        1,
    )?;
    let action = args.positional[0].to_str().ok_or_else(super::usage)?;
    match action {
        "set" => {
            args.allow(&["--db", "--key-file", "--name"], 1)?;
            args.required("--name")?;
        }
        "retire-key" => {
            args.allow(&["--db", "--key-file", "--epoch"], 1)?;
            args.required("--epoch")?;
        }
        "collect" => {
            args.allow(&["--db", "--key-file", "--revision"], 1)?;
            args.required("--revision")?;
            if !acpflow::vault::registry::valid_revision(args.text("--revision")?) {
                return Err(super::usage());
            }
        }
        "init" | "list" | "rotate-key" | "change-password" => {
            args.allow(&["--db", "--key-file"], 1)?
        }
        _ => return Err(super::usage()),
    }
    let database = args.path("--db")?;
    let key = args.path("--key-file")?;
    let epoch = if action == "retire-key" {
        Some(
            args.text("--epoch")?
                .parse::<u64>()
                .ok()
                .filter(|e| *e > 0)
                .ok_or_else(super::usage)?,
        )
    } else {
        None
    };
    if action == "init" {
        drop(acpflow::store::Store::open(database)?);
    }
    let vault = Vault::new(database, key).map_err(error)?;
    if action == "list" {
        super::print(&vault.metadata().map_err(error)?)?;
        return Ok(true);
    }
    let mut terminal = Terminal::open()?;
    let pass = password(
        &mut terminal,
        if action == "init" {
            "New vault password (hidden): "
        } else {
            "Vault password (hidden): "
        },
    )?;
    let mut value = None;
    let mut replacement = None;
    match action {
        "init" => confirmation(&mut terminal, &pass)?,
        "set" => {
            value = Some(terminal.read(
                "Secret value (hidden; Enter inserts newline, Ctrl-D finishes): ",
                VALUE_BYTES,
                Finish::Value,
            )?)
        }
        "change-password" => {
            let new = password(&mut terminal, "New vault password (hidden): ")?;
            confirmation(&mut terminal, &new)?;
            replacement = Some(new);
        }
        _ => {}
    }
    terminal.close()?;
    match action {
        "init" => super::print(&vault.initialize(&pass).map_err(error)?)?,
        "set" => {
            let value = value.as_deref().ok_or(Error::SecretInput)?;
            let value = std::str::from_utf8(value).map_err(|_| Error::SecretInput)?;
            super::print(
                &vault
                    .register(args.text("--name")?, value, &pass)
                    .map_err(error)?,
            )?;
        }
        "rotate-key" => super::print(&vault.rotate_key(&pass).map_err(error)?)?,
        "collect" => {
            vault
                .collect_revision(args.text("--revision")?, &pass)
                .map_err(error)?;
            super::print(&serde_json::json!({"collected":args.text("--revision")?}))?;
        }
        "retire-key" => super::print(
            &vault
                .retire_key(epoch.ok_or_else(super::usage)?, &pass)
                .map_err(error)?,
        )?,
        "change-password" => super::print(
            &vault
                .change_password(&pass, replacement.as_deref().ok_or(Error::SecretInput)?)
                .map_err(error)?,
        )?,
        _ => return Err(super::usage()),
    }
    Ok(true)
}

/// Created without opening a terminal/keyring; first actual resolution unlocks.
pub(super) struct LazyVault {
    vault: Vault,
    session: Mutex<Option<UnlockedVault>>,
}
impl LazyVault {
    pub(super) fn new(database: &Path, key: &Path) -> Result<Self> {
        Ok(Self {
            vault: Vault::new(database, key).map_err(error)?,
            session: Mutex::new(None),
        })
    }
}
impl Resolver for LazyVault {
    fn matches_database(&self, database: &Path) -> Result<()> {
        self.vault.matches_database(database)
    }
    fn resolve(&self, reference: &SecretReference) -> VaultResult<Zeroizing<Vec<u8>>> {
        let mut session = self.session.lock().map_err(|_| Error::Storage)?;
        if session.is_none() {
            let mut terminal = Terminal::open()?;
            let pass = password(&mut terminal, "Vault password (hidden): ")?;
            terminal.close()?;
            // Failure to acquire the capability leaves the node recoverable.
            *session = Some(
                self.vault
                    .unlock(&pass)
                    .map_err(|e| VaultError::Control(error(e)))?,
            );
        }
        session.as_ref().ok_or(Error::Storage)?.resolve(reference)
    }
}
