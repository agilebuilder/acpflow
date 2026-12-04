//! Canonical schema facts rebuilt from the frozen migrations, never the source DB.
use crate::{Error, Result, store::sql};
use rusqlite::Connection;
use std::{collections::BTreeMap, sync::OnceLock};

type Facts = BTreeMap<(String, String, String), Option<String>>;

// Frozen migrations have been compiled from both Git LF and Windows CRLF
// checkouts. Recognize only those two line-ending spellings of the trusted DDL,
// preserving quoted values/identifiers byte-for-byte. This never rewrites SQL.
fn ddl_line_endings(sql: &str, newline: &str) -> String {
    let mut input = sql.chars().peekable();
    let mut output = String::with_capacity(sql.len());
    let mut quote = None;
    let mut line_comment = false;
    let mut block_comment = false;
    while let Some(ch) = input.next() {
        if let Some(end) = quote {
            output.push(ch);
            if ch == end {
                if input.peek() == Some(&end) {
                    output.push(input.next().unwrap());
                } else {
                    quote = None;
                }
            }
            continue;
        }
        if ch == '\r' && input.peek() == Some(&'\n') {
            input.next();
            output.push_str(newline);
            line_comment = false;
            continue;
        }
        if ch == '\n' {
            output.push_str(newline);
            line_comment = false;
            continue;
        }
        if block_comment {
            output.push(ch);
            if ch == '*' && input.peek() == Some(&'/') {
                output.push(input.next().unwrap());
                block_comment = false;
            }
            continue;
        }
        if !line_comment {
            if ch == '-' && input.peek() == Some(&'-') {
                output.push(ch);
                output.push(input.next().unwrap());
                line_comment = true;
                continue;
            }
            if ch == '/' && input.peek() == Some(&'*') {
                output.push(ch);
                output.push(input.next().unwrap());
                block_comment = true;
                continue;
            }
            quote = match ch {
                '\'' | '"' | '`' => Some(ch),
                '[' => Some(']'),
                _ => None,
            };
        }
        output.push(ch);
    }
    output
}
fn same_frozen_ddl(actual: &Option<String>, expected: &Option<String>) -> bool {
    match (actual, expected) {
        (None, None) => true,
        (Some(actual), Some(expected)) => {
            actual == expected
                || actual == &ddl_line_endings(expected, "\n")
                || actual == &ddl_line_endings(expected, "\r\n")
        }
        _ => false,
    }
}
pub(super) fn facts(connection: &Connection) -> Result<Facts> {
    let mut statement=sql(connection.prepare("SELECT type,name,tbl_name,sql FROM sqlite_master WHERE name NOT GLOB 'sqlite_*' ORDER BY type,name,tbl_name"))?;
    sql(statement.query_map([], |row| {
        Ok(((row.get(0)?, row.get(1)?, row.get(2)?), row.get(3)?))
    }))?
    .collect::<rusqlite::Result<Facts>>()
    .map_err(|_| Error::Corrupt)
}
fn build(schema: i32, format: i64) -> Result<Facts> {
    let connection = sql(Connection::open_in_memory())?;
    for migration in [
        include_str!("../../migrations/001_initial.sql"),
        include_str!("../../migrations/002_progress.sql"),
        include_str!("../../migrations/003_m2_core.sql"),
        include_str!("../../migrations/004_code.sql"),
        include_str!("../../migrations/005_code_episodes.sql"),
        include_str!("../../migrations/006_fan_out.sql"),
        include_str!("../../migrations/007_loop_region.sql"),
        include_str!("../../migrations/008_failure_outputs_vault.sql"),
        include_str!("../../migrations/009_failure_facts_session_history.sql"),
        include_str!("../../migrations/010_integration.sql"),
    ] {
        sql(connection.execute_batch(migration))?;
    }
    super::guard::install(&connection)?;
    if schema == 11 {
        sql(connection.execute_batch(super::question_storage::MIGRATION))?;
        super::question_storage::install(&connection)?;
    }
    if format == 2 {
        super::guard2::install(&connection)?;
        if schema == 11 {
            super::question_storage::upgrade_guard2(&connection)?;
        }
    }
    facts(&connection)
}
pub(super) fn verify(connection: &Connection, format: i64) -> Result<()> {
    static TEN_ONE: OnceLock<Option<Facts>> = OnceLock::new();
    static ELEVEN_ONE: OnceLock<Option<Facts>> = OnceLock::new();
    static TEN_TWO: OnceLock<Option<Facts>> = OnceLock::new();
    static ELEVEN_TWO: OnceLock<Option<Facts>> = OnceLock::new();
    let schema: i32 = sql(connection.query_row("PRAGMA user_version", [], |row| row.get(0)))?;
    let cache = match (schema, format) {
        (10, 1) => &TEN_ONE,
        (11, 1) => &ELEVEN_ONE,
        (10, 2) => &TEN_TWO,
        (11, 2) => &ELEVEN_TWO,
        _ => return Err(Error::Corrupt),
    };
    let expected = cache
        .get_or_init(|| build(schema, format).ok())
        .as_ref()
        .ok_or(Error::Corrupt)?;
    let actual = facts(connection)?;
    if actual.len() != expected.len()
        || expected.iter().any(|(key, sql)| {
            actual
                .get(key)
                .is_none_or(|value| !same_frozen_ddl(value, sql))
        })
    {
        return Err(Error::Corrupt);
    }
    Ok(())
}
