//! Typed reads over a parsed Cargo manifest table.
//!
//! The project model reads manifests without `serde`, which stays behind the
//! judgment surface, so every lookup goes through here. Each read tells an
//! absent key from a key that holds a value of another type, and refuses the
//! second with [`RustProjectError::InvalidManifestValue`], naming the key and
//! the value as the manifest wrote it. Folding a wrong type into absence would
//! load what Cargo rejects: `edition = 2021` as Rust 2015, or `path = 5` as a
//! registry dependency.

use super::error::RustProjectError;

/// One manifest table, the manifest it was read from, and the dotted key path
/// that reached it, so a refusal names the key as the manifest spelled it.
///
/// Two lifetimes: what a read returns borrows the manifest (`'a`), never the
/// key path (`'p`), which a caller may build for one nested table alone.
#[derive(Clone, Copy)]
pub(super) struct Scope<'a, 'p> {
    manifest: &'a str,
    table: &'a toml::Table,
    path: &'p [&'a str],
}

/// What one package key holds, where Cargo's schema gives it a string that a
/// workspace may supply instead.
pub(super) enum Field<'a> {
    /// The key is absent.
    Absent,
    /// The manifest states the value.
    Stated(&'a str),
    /// The manifest asks the workspace for it: `key.workspace = true`.
    Inherited,
}

/// What Cargo's schema gives a string-or-inherited key.
const STRING_OR_INHERITED: &str = "a string or `{ workspace = true }`";

impl<'a, 'p> Scope<'a, 'p> {
    /// The table at `path` inside the manifest at `manifest`.
    pub(super) fn new(manifest: &'a str, table: &'a toml::Table, path: &'p [&'a str]) -> Self {
        Self {
            manifest,
            table,
            path,
        }
    }

    /// The repository-relative manifest this table was read from.
    pub(super) fn manifest(&self) -> &'a str {
        self.manifest
    }

    /// The key path of the table `key` names beneath this one, for the scope
    /// a caller builds over that table.
    pub(super) fn child_path(&self, key: &'a str) -> Vec<&'a str> {
        self.path.iter().copied().chain([key]).collect()
    }

    /// Every key of this table, in sorted order, with the value it holds.
    pub(super) fn entries(&self) -> impl Iterator<Item = (&'a str, &'a toml::Value)> {
        self.table.iter().map(|(key, value)| (key.as_str(), value))
    }

    /// The raw value at `key`, for a key whose schema is a union of types the
    /// caller decides between and refuses through [`Self::mismatch`].
    pub(super) fn entry(&self, key: &str) -> Option<&'a toml::Value> {
        self.table.get(key)
    }

    /// A string value; `None` when the key is absent.
    pub(super) fn string(&self, key: &str) -> Result<Option<&'a str>, RustProjectError> {
        match self.table.get(key) {
            None => Ok(None),
            Some(toml::Value::String(text)) => Ok(Some(text)),
            Some(value) => Err(self.mismatch(key, value, "a string")),
        }
    }

    /// A boolean value; `None` when the key is absent, so the caller states its
    /// own default.
    pub(super) fn flag(&self, key: &str) -> Result<Option<bool>, RustProjectError> {
        match self.table.get(key) {
            None => Ok(None),
            Some(toml::Value::Boolean(set)) => Ok(Some(*set)),
            Some(value) => Err(self.mismatch(key, value, "a boolean")),
        }
    }

    /// Every string of an array value; empty when the key is absent.
    pub(super) fn strings(&self, key: &str) -> Result<Box<[&'a str]>, RustProjectError> {
        let values: &[toml::Value] = match self.table.get(key) {
            None => &[],
            Some(toml::Value::Array(values)) => values,
            Some(value) => return Err(self.mismatch(key, value, "an array of strings")),
        };
        values
            .iter()
            .map(|entry| match entry {
                toml::Value::String(text) => Ok(text.as_str()),
                other => Err(self.mismatch(key, other, "an array of strings")),
            })
            .collect()
    }

    /// A nested table; `None` when the key is absent.
    pub(super) fn table(&self, key: &str) -> Result<Option<&'a toml::Table>, RustProjectError> {
        match self.table.get(key) {
            None => Ok(None),
            Some(toml::Value::Table(table)) => Ok(Some(table)),
            Some(value) => Err(self.mismatch(key, value, "a table")),
        }
    }

    /// Every table of an array-of-tables value; empty when the key is absent.
    pub(super) fn tables(&self, key: &str) -> Result<Box<[&'a toml::Table]>, RustProjectError> {
        let values: &[toml::Value] = match self.table.get(key) {
            None => &[],
            Some(toml::Value::Array(values)) => values,
            Some(value) => return Err(self.mismatch(key, value, "an array of tables")),
        };
        values
            .iter()
            .map(|entry| match entry {
                toml::Value::Table(table) => Ok(table),
                other => Err(self.mismatch(key, other, "an array of tables")),
            })
            .collect()
    }

    /// The first table present among alias spellings of one Cargo key, with
    /// the spelling that held it.
    pub(super) fn aliased_table(
        &self,
        keys: &[&'static str],
    ) -> Result<Option<(&'static str, &'a toml::Table)>, RustProjectError> {
        for key in keys {
            if let Some(table) = self.table(key)? {
                return Ok(Some((*key, table)));
            }
        }
        Ok(None)
    }

    /// One string-or-inherited key.
    pub(super) fn field(&self, key: &str) -> Result<Field<'a>, RustProjectError> {
        match self.table.get(key) {
            None => Ok(Field::Absent),
            Some(toml::Value::String(text)) => Ok(Field::Stated(text)),
            Some(toml::Value::Table(table)) if requests_workspace(table) => Ok(Field::Inherited),
            Some(value) => Err(self.mismatch(key, value, STRING_OR_INHERITED)),
        }
    }

    /// The refusal for `key` holding `value`, where Cargo requires `expected`.
    ///
    /// The one owner of the refusal, so every reader, and every caller whose
    /// key takes a union of types, names the key and the value the same way.
    pub(super) fn mismatch(
        &self,
        key: &str,
        value: &toml::Value,
        expected: &'static str,
    ) -> RustProjectError {
        RustProjectError::InvalidManifestValue {
            path: Box::from(self.manifest),
            key: dotted(self.path, key),
            value: value.to_string().into_boxed_str(),
            expected,
        }
    }
}

/// Whether a table is exactly an inheritance request: `workspace = true`.
fn requests_workspace(table: &toml::Table) -> bool {
    matches!(table.get("workspace"), Some(toml::Value::Boolean(true)))
}

/// The key path as TOML spells it, quoting a segment that is not a bare key.
fn dotted(path: &[&str], key: &str) -> Box<str> {
    path.iter()
        .copied()
        .chain(std::iter::once(key))
        .map(quoted)
        .collect::<Vec<_>>()
        .join(".")
        .into_boxed_str()
}

fn quoted(segment: &str) -> String {
    let bare = !segment.is_empty()
        && segment
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || matches!(character, '-' | '_'));
    match bare {
        true => segment.to_owned(),
        false => format!("'{segment}'"),
    }
}
