//! Paired real distributed builds: identical source graph, fresh result indexes
//! and the same seeded toolchain, with/without early metadata scheduling.
use super::*;
use std::fmt::Write as _;

const LIBRARIES: usize = 6;
const FUNCTIONS: usize = 1200;

fn write_workspace(root: &Path) -> Result<()> {
    for index in 0..LIBRARIES {
        let directory = root.join(format!("lib{index}"));
        fs::create_dir_all(directory.join("src"))?;
        let mut manifest =
            format!("[package]\nname='pipeline-lib{index}'\nversion='0.1.0'\nedition='2024'\n");
        let dependency = if index == 0 {
            "value".to_owned()
        } else {
            let previous = index - 1;
            writeln!(
                manifest,
                "[dependencies]\npipeline-lib{previous}={{path='../lib{previous}'}}"
            )?;
            format!("pipeline_lib{previous}::value(value)")
        };
        fs::write(directory.join("Cargo.toml"), manifest)?;
        let mut source =
            format!("pub fn value(value: u64) -> u64 {{ {dependency}.wrapping_add(1) }}\n");
        // Distinct non-generic public functions make LLVM codegen significant
        // without forcing downstream type checking to repeat it.
        for function in 0..FUNCTIONS {
            writeln!(
                source,
                "#[inline(never)] pub fn work_{function}(mut x: u64) -> u64 {{ for _ in 0..16 {{ x = x.rotate_left({}).wrapping_mul({}).wrapping_add({}); }} x }}",
                (function % 61) + 1,
                (function * 2) + 3,
                function + index
            )?;
        }
        fs::write(directory.join("src/lib.rs"), source)?;
    }
    fs::create_dir_all(root.join("src"))?;
    let last = LIBRARIES - 1;
    fs::write(
        root.join("Cargo.toml"),
        format!(
            "[package]\nname='pipeline-bench'\nversion='0.1.0'\nedition='2024'\n[dependencies]\npipeline-lib{last}={{path='lib{last}'}}\n[profile.dev]\nopt-level=3\ncodegen-units=1\ndebug=0\nincremental=false\n"
        ),
    )?;
    fs::write(
        root.join("src/main.rs"),
        format!("fn main() {{ println!(\"{{}}\", pipeline_lib{last}::value(0)); }}"),
    )?;
    let mut lock = String::from("version = 4\n");
    for index in 0..LIBRARIES {
        writeln!(
            lock,
            "\n[[package]]\nname = \"pipeline-lib{index}\"\nversion = \"0.1.0\""
        )?;
        if index > 0 {
            writeln!(lock, "dependencies = [\"pipeline-lib{}\"]", index - 1)?;
        }
    }
    writeln!(
        lock,
        "\n[[package]]\nname = \"pipeline-bench\"\nversion = \"0.1.0\"\ndependencies = [\"pipeline-lib{last}\"]"
    )?;
    fs::write(root.join("Cargo.lock"), lock)?;
    Ok(())
}

fn run_variant(root: &Path, workspace: &Path, pipelined: bool) -> Result<()> {
    fs::create_dir(root)?;
    let fleet = Fleet::start_warm(root, 120)?;
    let mut service = cargo_fixture_service(root, &fleet, None, None, ConnectionLimits::default())?;
    fs::write(root.join("direct.toml"), "client_side_mode = false\n")?;
    let target = root.join("target");
    let mut command = native_fixture_command(&service, workspace, root)?;
    command
        .args([
            "--native-rust",
            "--",
            "build",
            "--offline",
            "--locked",
            "--target-dir",
        ])
        .arg(&target);
    if !pipelined {
        command.arg("--no-metadata-pipelining");
    }
    let started = Instant::now();
    let output = command.output()?;
    let elapsed = started.elapsed();
    let diagnostics = String::from_utf8_lossy(&output.stderr);
    ensure!(
        output.status.success(),
        "pipeline build failed: {diagnostics}"
    );
    let result = Command::new(target.join("debug/pipeline-bench")).output()?;
    assert!(result.status.success());
    assert_eq!(
        String::from_utf8(result.stdout)?.trim(),
        LIBRARIES.to_string()
    );
    let name = if pipelined {
        "pipelined"
    } else {
        "complete-only"
    };
    println!(
        "Metadata pipeline benchmark ({name}): wall_ms={}",
        elapsed.as_millis()
    );
    for line in diagnostics.lines().filter(|line| {
        line.contains("native build dispatch node=")
            || line.contains("native build artifact node=")
            || line.contains("native build complete node=")
    }) {
        println!("{name}: {line}");
    }
    let traffic = cargo_traffic::Traffic::read(root)?;
    traffic.report(name, &cargo_traffic::Traffic::default());
    let stats = service.stats()?;
    assert_eq!(stats.dist_errors, 0);
    assert_eq!(
        stats.cache_hits.all(),
        0,
        "fresh action catalog unexpectedly reused a result"
    );
    assert!(stats.dist_compiles.values().sum::<usize>() > LIBRARIES);
    service.stop()?;
    fleet.finish()?;
    Ok(())
}

#[test]
#[ignore = "comparative benchmark using real FUSE and isolated distributed fleets"]
fn native_metadata_pipeline_benchmark() -> Result<()> {
    let temp = tempfile::Builder::new()
        .prefix("native-metadata-benchmark-")
        .tempdir_in("/tmp")?;
    let root = temp.path().canonicalize()?;
    let workspace = root.join("workspace");
    write_workspace(&workspace)?;
    run_variant(&root.join("complete-only"), &workspace, false)?;
    run_variant(&root.join("pipelined"), &workspace, true)?;
    Ok(())
}
