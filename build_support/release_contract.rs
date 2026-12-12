//! Shared parsing for the immutable release source contract.
use std::io;

pub fn field<'a>(source: &'a str, name: &str) -> io::Result<&'a str> {
    let mut values = source.lines().filter_map(|line| {
        let (key, value) = line.split_once('=')?;
        (key == name).then_some(value)
    });
    values
        .next()
        .filter(|value| !value.is_empty() && values.next().is_none())
        .ok_or_else(|| io::Error::other(format!("invalid release field {name}")))
}

pub fn epoch(source: &str, name: &str) -> io::Result<u64> {
    field(source, name)?
        .parse::<u64>()
        .ok()
        .filter(|epoch| *epoch != 0)
        .ok_or_else(|| io::Error::other(format!("invalid epoch {name}")))
}
