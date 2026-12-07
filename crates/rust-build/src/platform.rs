use anyhow::{Context, Result, ensure};
use cargo_platform::{Cfg, Platform as CargoPlatform};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

/// A validated Cargo target selector, retaining its manifest spelling for
/// metadata and lock/source diagnostics.
#[derive(Debug, Clone, serde::Serialize)]
pub struct TargetSelector {
    spelling: String,
    #[serde(skip)]
    parsed: CargoPlatform,
}

impl TargetSelector {
    /// Parse the same grammar Cargo uses for platform-specific dependencies.
    ///
    /// # Errors
    /// Malformed selector or excessive cfg nesting.
    pub fn parse(selector: &str) -> Result<Self> {
        // cargo-platform parses and evaluates its AST recursively. Limit
        // nesting before entering that parser, including on malformed input.
        // Its string tokens end at the next literal double quote.
        const MAX_CFG_NESTING: usize = 128;
        let mut depth = 0usize;
        let mut quoted = false;
        for byte in selector.bytes() {
            match byte {
                b'"' => quoted = !quoted,
                b'(' if !quoted => {
                    depth += 1;
                    ensure!(
                        depth <= MAX_CFG_NESTING,
                        "target cfg nesting exceeds {MAX_CFG_NESTING}"
                    );
                }
                b')' if !quoted => depth = depth.saturating_sub(1),
                _ => {}
            }
        }
        let parsed = selector
            .parse()
            .with_context(|| format!("invalid target selector {selector:?}"))?;
        Ok(Self {
            spelling: selector.to_owned(),
            parsed,
        })
    }

    /// The original selector as written in the manifest or index.
    #[must_use = "use the selector spelling for metadata"]
    pub fn as_str(&self) -> &str {
        &self.spelling
    }

    /// Evaluate this previously validated selector against rustc's cfg set.
    #[must_use = "the result determines whether this dependency is active"]
    pub fn matches(&self, platform: &Platform) -> bool {
        self.parsed.matches(&platform.triple, &platform.cfg.values)
    }
}

/// Rustc's actual cfg set, not a guessed mapping from target triples.
#[derive(Debug, Clone)]
pub struct Platform {
    pub triple: String,
    cfg: Arc<PlatformCfg>,
}

#[derive(Debug)]
struct PlatformCfg {
    values: Vec<Cfg>,
    environment: BTreeMap<String, String>,
}

impl Platform {
    /// Parse the compiler-reported target configuration.
    ///
    /// # Errors
    /// Malformed cfg records.
    pub fn parse(triple: String, cfg: &str) -> Result<Self> {
        let cfg = cfg
            .lines()
            .filter(|line| !line.is_empty())
            .map(|line| {
                line.parse()
                    .with_context(|| format!("invalid rustc cfg {line:?}"))
            })
            .collect::<Result<Vec<_>>>()?;
        let environment = Self::cfg_environment(&cfg);
        Ok(Self {
            triple,
            cfg: Arc::new(PlatformCfg {
                values: cfg,
                environment,
            }),
        })
    }

    pub(crate) fn cfg_identity(&self) -> BTreeSet<String> {
        self.cfg.values.iter().map(ToString::to_string).collect()
    }

    /// Evaluate a target triple or cfg expression.
    ///
    /// # Errors
    /// Malformed target cfg syntax or excessive cfg nesting.
    pub fn matches(&self, selector: &str) -> Result<bool> {
        Ok(TargetSelector::parse(selector)?.matches(self))
    }

    /// Project the target probe into the build-script environment. Debug
    /// assertions are exceptional: Cargo derives them from the unit profile.
    pub(crate) fn script_environment(
        &self,
        debug_assertions: bool,
    ) -> impl Iterator<Item = (&str, &str)> {
        self.cfg
            .environment
            .iter()
            .map(|(key, value)| (key.as_str(), value.as_str()))
            .chain(debug_assertions.then_some(("CARGO_CFG_DEBUG_ASSERTIONS", "")))
    }

    fn cfg_environment(cfgs: &[Cfg]) -> BTreeMap<String, String> {
        let mut values = BTreeMap::<_, BTreeSet<&str>>::new();
        for cfg in cfgs {
            match cfg {
                Cfg::Name(name) if name.as_str() != "debug_assertions" => {
                    values.entry(name.as_str()).or_default();
                }
                Cfg::KeyPair(name, value) if name.as_str() != "debug_assertions" => {
                    values.entry(name.as_str()).or_default().insert(value);
                }
                _ => {}
            }
        }
        values
            .into_iter()
            .map(|(key, values)| {
                (
                    format!("CARGO_CFG_{}", key.to_uppercase()),
                    values.into_iter().collect::<Vec<_>>().join(","),
                )
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn nested_and_multivalued_cfg() -> Result<()> {
        let p = Platform::parse(
            "x86_64-unknown-linux-gnu".into(),
            "unix\ntarget_os=\"linux\"\ntarget_feature=\"sse\"\ntarget_feature=\"sse2\"\n",
        )?;
        assert!(p.matches(
            "cfg(all(unix, any(target_os = \"linux\", windows), not(target_feature=\"avx\")))"
        )?);
        assert!(p.matches("cfg(target_feature = \"sse2\")")?);
        assert!(!p.matches("cfg(any())")?);
        assert!(p.matches("cfg(all())")?);
        assert!(p.matches("cfg(all(unix,))")?);
        assert!(p.matches("cfg(not(unix,windows))").is_err());
        assert_eq!(
            p.script_environment(false).collect::<BTreeMap<_, _>>()["CARGO_CFG_TARGET_FEATURE"],
            "sse,sse2"
        );
        Ok(())
    }

    #[test]
    fn selector_grammar_and_nesting_are_validated_before_matching() -> Result<()> {
        let p = Platform::parse("host".into(), "unix\ncustom=\"(()\"\n")?;
        for invalid in [
            "cfg(unix",
            "cfg (unix)",
            "cfg(1)",
            "cfg(unknown(unix))",
            "cfg(not(unix,windows))",
            "cfg(not(unix,))",
            "cfg(any(unix,1))",
            "cfg(all(windows, unknown(unix)))",
            "cfg(unix) trailing",
            "cfg(unix = 1)",
            "cfg(unix \"extra\")",
            "cfg(unix,,)",
        ] {
            assert!(TargetSelector::parse(invalid).is_err(), "{invalid}");
        }
        for (selector, expected) in [
            ("host", true),
            ("other", false),
            ("cfg(all(unix,))", true),
            ("cfg(any())", false),
            ("cfg(all())", true),
            ("cfg(not(windows))", true),
            ("cfg(true)", true),
            ("cfg(false)", false),
            ("cfg(r#unix)", true),
            ("cfg(custom=\"(()\")", true),
        ] {
            let parsed = TargetSelector::parse(selector)?;
            assert_eq!(parsed.as_str(), selector);
            assert_eq!(parsed.matches(&p), expected, "{selector}");
        }
        let nested = |n| format!("cfg({}unix{})", "all(".repeat(n), ")".repeat(n));
        assert!(p.matches(&nested(100))?);
        assert!(p.matches(&nested(10_000)).is_err());
        assert!(Platform::parse("host".into(), "1").is_err());
        assert!(Platform::parse("host".into(), "foo=1").is_err());
        Ok(())
    }
}
