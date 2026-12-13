use anyhow::{Context, Result};
use toml::{Table, Value};

pub(crate) fn optional_string<'a>(table: &'a Table, key: &str) -> Result<Option<&'a str>> {
    table
        .get(key)
        .map(|v| {
            v.as_str()
                .with_context(|| format!("{key} must be a string"))
        })
        .transpose()
}

pub(crate) fn optional_table<'a>(
    value: Option<&'a Value>,
    name: &str,
) -> Result<Option<&'a Table>> {
    value
        .map(|v| {
            v.as_table()
                .with_context(|| format!("{name} must be a table"))
        })
        .transpose()
}
