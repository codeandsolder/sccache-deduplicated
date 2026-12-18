use compiler_probe_parser::options::OptionCatalog;
use compiler_probe_parser::{Language, Mode, Profile, analyze_invocation};
use serde::Deserialize;
use std::collections::BTreeMap;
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
    #[serde(default)]
    argv: Vec<String>,
    #[serde(default)]
    catalog: Option<String>,
    #[serde(default)]
    object: Option<compiler_probe_parser::artifact::ObjectConfig>,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args: Vec<_> = std::env::args().skip(1).collect();
    if let [flag, driver, evidence, output_dir] = args.as_slice()
        && matches!(
            flag.as_str(),
            "--emit-driver-profile" | "--capture-driver-profile"
        )
    {
        let bytes = std::fs::read(driver)?;
        let digest = blake3::hash(&bytes);
        let evidence = if flag == "--capture-driver-profile" {
            compiler_probe_parser::profile_evidence::capture(
                std::path::Path::new(driver),
                serde_json::from_slice(&std::fs::read(evidence)?)?,
            )?
        } else {
            serde_json::from_slice(&std::fs::read(evidence)?)?
        };
        let profile =
            compiler_probe_parser::profile_evidence::produce(*digest.as_bytes(), evidence)?;
        let output = std::path::Path::new(output_dir).join(format!("{digest}.json"));
        std::fs::write(&output, serde_json::to_vec_pretty(&profile)?)?;
        println!("{}", output.display());
        return Ok(());
    }
    let catalogs: BTreeMap<String, OptionCatalog> =
        if let Some(i) = args.iter().position(|a| a == "--catalogs") {
            if i + 1 >= args.len() {
                return Err("--catalogs needs a JSON file".into());
            }
            let path = args.remove(i + 1);
            args.remove(i);
            serde_json::from_slice(&std::fs::read(path)?)?
        } else {
            BTreeMap::new()
        };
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
        let result = analyze_invocation(
            &input.source,
            input.language,
            input.mode,
            input.profile.as_ref().unwrap_or(&profile),
            &input.argv,
            input.catalog.as_ref().and_then(|name| catalogs.get(name)),
        );
        let object = input.object.and_then(|config| {
            compiler_probe_parser::artifact::synthesize(&input.source, input.language, input.profile.as_ref().unwrap_or(&profile), config)
        }).map(|artifact| {
            use std::fmt::Write as _;
            let mut hex = String::with_capacity(artifact.bytes.len()*2);
            for b in artifact.bytes { write!(&mut hex, "{b:02x}")?; }
            Ok::<_, std::fmt::Error>(serde_json::json!({"elf_hex":hex,"defined":artifact.defined,"undefined":artifact.undefined}))
        }).transpose()?;
        serde_json::to_writer(
            &mut out,
            &serde_json::json!({
                "id": input.id.or(input.source_id).or(input.name),
                "analysis": result,
                "object": object,
            }),
        )?;
        writeln!(out)?;
    }
    out.flush()?;
    Ok(())
}
