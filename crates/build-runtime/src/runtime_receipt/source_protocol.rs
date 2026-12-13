//! Compiler-owned source access markers. These are provenance evidence,
//! not authorization to skip validation or reuse an incremental session.

/// Unallocated Linux prctl option. A stock kernel returns EINVAL; the
/// worker observes it without changing ordinary compiler I/O semantics.
pub const SOURCE_PRCTL: u32 = 0x5352_4350;
pub const CAPABILITY: &str = "sccache-rustc-source-access-v3";
/// Installation filename for this exact companion ABI.
pub const COMPANION_NAME: &str = "sccache-rustc-provenance-v3";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u64)]
pub enum SourceAccess {
    Exists = 1,
    Text = 2,
    Binary = 3,
    /// A named metadata/readlink operation on the driver startup thread.
    /// Only a completed virtual-source startup can project the exact probe sequence.
    Startup = 7,
}

pub const END_SOURCE_ACCESS: u64 = 0;
/// A successfully loaded local source registered in rustc's `SourceMap`
/// after analysis, with incremental dependency tracking active.
pub const ANALYZED_SOURCE: u64 = 4;
/// The analysis inventory is complete.
pub const ANALYSIS_COMPLETE: u64 = 5;
/// The driver returned success, including codegen/link completion.
pub const COMPILATION_COMPLETE: u64 = 6;
pub const STARTUP_BEGIN: u64 = 8;
pub const STARTUP_END: u64 = 9;

impl SourceAccess {
    #[must_use = "unrecognized compiler source operations must not be attributed"]
    pub const fn decode(value: u64) -> Option<Self> {
        match value {
            1 => Some(Self::Exists),
            2 => Some(Self::Text),
            3 => Some(Self::Binary),
            7 => Some(Self::Startup),
            _ => None,
        }
    }
}
