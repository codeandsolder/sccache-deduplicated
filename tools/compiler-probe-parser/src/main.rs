use compiler_probe_parser::{Language, Mode, Profile, analyze};
use serde::Deserialize;
use std::io::{self, BufRead, Write};

#[derive(Deserialize)]
struct Input {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    source_id: Option<String>,
    #[serde(default)]
    name: Option<String>,
    source: String,
    #[serde(default)]
    language: Language,
    #[serde(default)]
    mode: Mode,
    #[serde(default)]
    profile: Option<Profile>,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let profile = match args.as_slice() {
        [] => Profile::default(),
        [flag] if flag == "--lp64" => Profile::lp64(),
        [flag] if flag == "--print-lp64" => {
            println!("{}", serde_json::to_string_pretty(&Profile::lp64())?);
            return Ok(());
        }
        [flag, path] if flag == "--profile" => serde_json::from_slice(&std::fs::read(path)?)?,
        _ => return Err("usage: compiler-probe-parser [--profile FILE | --lp64 | --print-lp64]; reads JSONL from stdin".into()),
    };
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());
    for line in io::stdin().lock().lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let input: Input = serde_json::from_str(&line)?;
        let result = analyze(
            &input.source,
            input.language,
            input.mode,
            input.profile.as_ref().unwrap_or(&profile),
        );
        serde_json::to_writer(
            &mut out,
            &serde_json::json!({
                "id": input.id.or(input.source_id).or(input.name),
                "analysis": result,
            }),
        )?;
        writeln!(out)?;
    }
    out.flush()?;
    Ok(())
}
