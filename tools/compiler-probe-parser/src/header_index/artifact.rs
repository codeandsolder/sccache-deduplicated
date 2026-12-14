//! Small, typed, relocatable ELF backend for capability probes. The caller
//! explicitly selects this output contract; it is not a substitute for an
//! arbitrary compiler invocation.
use crate::{Language, Profile, TypeLayout};
use object::{
    Architecture, BinaryFormat, Endianness, RelocationFlags, SectionKind, SymbolFlags, SymbolKind,
    SymbolScope, elf,
    write::{Object, Relocation, SectionId, StandardSection, Symbol, SymbolId, SymbolSection},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

mod lower;
mod unwind;
pub(super) use lower::ordinary_call;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Target {
    X86_64,
    Aarch64,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ObjectConfig {
    pub target: Target,
    /// GCC -fcommon, as opposed to a regular BSS definition.
    pub common: bool,
    /// Use GOT-indirect external calls instead of a PLT relocation.
    pub no_plt: bool,
    /// Emit asynchronous, instruction-accurate DWARF frame information.
    #[serde(default)]
    pub unwind: bool,
}

/// Effective stack/instrumentation constraints of an installed compiler
/// context, separate from the explicit research object generator.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FunctionPolicy {
    All,
    ScalarFrames,
    None,
}

impl FunctionPolicy {
    fn permits(self, unit: &Unit) -> bool {
        match self {
            Self::All => true,
            Self::ScalarFrames => unit.functions.iter().all(|f| !f.opaque_locals),
            Self::None => unit.functions.is_empty(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Artifact {
    pub bytes: Vec<u8>,
    pub defined: Vec<String>,
    pub undefined: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Integer {
    size: u32,
    signed: bool,
}
impl Integer {
    fn layout(l: TypeLayout) -> Option<Self> {
        (matches!(l.size, 1 | 2 | 4 | 8) && l.rank > 0).then_some(Self {
            size: l.size,
            signed: l.signed?,
        })
    }
}
#[derive(Clone, Debug)]
enum Argument {
    Integer(u64),
    Bytes(Vec<u8>),
    Runtime(Box<ScalarExpr>),
}
#[derive(Clone, Debug)]
struct Call {
    name: String,
    args: Vec<Argument>,
    variadic: bool,
}
#[derive(Clone, Copy, Debug)]
enum Binary {
    Add,
    Sub,
    Mul,
    And,
    Or,
    Xor,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}
impl Binary {
    const fn comparison(self) -> bool {
        matches!(
            self,
            Self::Eq | Self::Ne | Self::Lt | Self::Le | Self::Gt | Self::Ge
        )
    }
}
#[derive(Clone, Debug)]
struct ScalarExpr {
    repr: Integer,
    kind: ScalarKind,
}
#[derive(Clone, Debug)]
enum ScalarKind {
    Constant(u64),
    Address {
        name: String,
        function: bool,
        local: bool,
    },
    Read(Box<ScalarExpr>),
    Local(usize),
    Convert(Box<ScalarExpr>),
    Binary {
        op: Binary,
        left: Box<ScalarExpr>,
        right: Box<ScalarExpr>,
    },
    Select {
        condition: Box<ScalarExpr>,
        yes: Box<ScalarExpr>,
        no: Box<ScalarExpr>,
    },
    Call(Box<Call>),
}
#[derive(Clone, Debug)]
enum Statement {
    Call(Call),
    Store(usize, ScalarExpr),
    Return(Option<ScalarExpr>),
    If {
        condition: ScalarExpr,
        yes: Vec<Self>,
        no: Vec<Self>,
    },
}
impl ScalarExpr {
    fn has_call(&self) -> bool {
        match &self.kind {
            ScalarKind::Call(_) => true,
            ScalarKind::Read(a) | ScalarKind::Convert(a) => a.has_call(),
            ScalarKind::Binary { left, right, .. } => left.has_call() || right.has_call(),
            ScalarKind::Select { condition, yes, no } => {
                condition.has_call() || yes.has_call() || no.has_call()
            }
            _ => false,
        }
    }
}
impl Statement {
    fn has_call(&self) -> bool {
        match self {
            Self::Call(_) => true,
            Self::Store(_, v) | Self::Return(Some(v)) => v.has_call(),
            Self::If { condition, yes, no } => {
                condition.has_call() || yes.iter().chain(no).any(Self::has_call)
            }
            Self::Return(None) => false,
        }
    }
}
#[derive(Clone, Debug)]
struct Function {
    name: String,
    local: bool,
    slots: usize,
    opaque_locals: bool,
    body: Vec<Statement>,
}
#[derive(Clone, Debug)]
struct Data {
    name: String,
    local: bool,
    layout: TypeLayout,
    initializer: Option<Vec<u8>>,
}
#[derive(Default)]
struct Unit {
    functions: Vec<Function>,
    data: Vec<Data>,
}

/// Produce a real ELF relocatable object, without invoking a compiler or
/// assembler.
///
/// Unknown or unsupported source/ABI semantics return `None`.
/// Link resolution is deliberately performed by the ordinary linker, not
/// inferred from symbol name availability alone.
#[must_use = "the artifact is absent when the source or ABI is unsupported"]
pub fn synthesize(
    source: &str,
    language: Language,
    profile: &Profile,
    config: ObjectConfig,
) -> Option<Artifact> {
    if language != Language::C || !abi_supported(profile, config.target) {
        return None;
    }
    let unit = lower::unit(source, profile, config.target)?;
    Backend::new(config).finish(unit)
}

pub(crate) fn synthesize_observed(
    source: &str,
    profile: &Profile,
    config: ObjectConfig,
    functions: FunctionPolicy,
    namespace: &dyn crate::namespace::Namespace,
    source_path: Option<&std::path::Path>,
) -> Option<(Artifact, crate::namespace::Witness)> {
    if !abi_supported(profile, config.target) {
        return None;
    }
    let (unit, witness) =
        lower::observed_unit(source, profile, config.target, namespace, source_path)?;
    if !functions.permits(&unit) {
        return None;
    }
    Some((Backend::new(config).finish(unit)?, witness))
}

fn abi_supported(profile: &Profile, target: Target) -> bool {
    let Some(pointer) = profile.pointer else {
        return false;
    };
    if pointer.size != 8 || pointer.align != 8 {
        return false;
    }
    for (name, size, signed) in [
        ("char", 1, None),
        ("int", 4, Some(true)),
        ("long", 8, Some(true)),
        ("long long", 8, Some(true)),
        ("short", 2, Some(true)),
        ("unsigned int", 4, Some(false)),
    ] {
        let Some(ty) = profile.types.get(name) else {
            return false;
        };
        if ty.size != size
            || ty.align != size
            || ty.signed.is_none()
            || signed.is_some_and(|s| ty.signed != Some(s))
        {
            return false;
        }
    }
    // Both supported ELF targets are little-endian LP64. The caller selects
    // the ABI explicitly rather than relying on the build host.
    !matches!(
        profile.macros.get("__BYTE_ORDER__").map(String::as_str),
        Some("__ORDER_BIG_ENDIAN__" | "4321")
    ) && matches!(target, Target::X86_64 | Target::Aarch64)
}

struct Backend {
    config: ObjectConfig,
    obj: Object<'static>,
    text: SectionId,
    rodata: SectionId,
    symbols: BTreeMap<String, SymbolId>,
    defined: Vec<String>,
    undefined: Vec<String>,
    strings: BTreeMap<Vec<u8>, SymbolId>,
    unwind: Option<unwind::Table>,
}

fn symbol(
    name: &str,
    kind: SymbolKind,
    scope: SymbolScope,
    section: SymbolSection,
    value: u64,
    size: u64,
) -> Symbol {
    Symbol {
        name: name.as_bytes().to_vec(),
        value,
        size,
        kind,
        scope,
        weak: false,
        section,
        flags: SymbolFlags::None,
    }
}

impl Backend {
    fn new(config: ObjectConfig) -> Self {
        let arch = match config.target {
            Target::X86_64 => Architecture::X86_64,
            Target::Aarch64 => Architecture::Aarch64,
        };
        let mut obj = Object::new(BinaryFormat::Elf, arch, Endianness::Little);
        let text = obj.section_id(StandardSection::Text);
        let rodata = obj.section_id(StandardSection::ReadOnlyData);
        obj.add_section(Vec::new(), b".note.GNU-stack".to_vec(), SectionKind::Other);
        Self {
            config,
            obj,
            text,
            rodata,
            symbols: BTreeMap::new(),
            defined: Vec::new(),
            undefined: Vec::new(),
            strings: BTreeMap::new(),
            unwind: None,
        }
    }

    fn finish(mut self, unit: Unit) -> Option<Artifact> {
        for data in unit.data {
            let align = u64::from(data.layout.align);
            let size = u64::from(data.layout.size);
            let scope = if data.local {
                SymbolScope::Compilation
            } else {
                SymbolScope::Dynamic
            };
            let (section, value) = if let Some(bytes) = data.initializer {
                let section = self.obj.section_id(StandardSection::Data);
                let value = self.obj.append_section_data(section, &bytes, align);
                (SymbolSection::Section(section), value)
            } else if self.config.common && !data.local {
                (SymbolSection::Common, align)
            } else {
                let section = self.obj.section_id(StandardSection::UninitializedData);
                let value = self.obj.append_section_bss(section, size, align);
                (SymbolSection::Section(section), value)
            };
            let id = self.obj.add_symbol(symbol(
                &data.name,
                SymbolKind::Data,
                scope,
                section,
                value,
                size,
            ));
            self.symbols.insert(data.name.clone(), id);
            self.defined.push(data.name);
        }
        // Reserve all defined function symbols before lowering references.
        for f in &unit.functions {
            let scope = if f.local {
                SymbolScope::Compilation
            } else {
                SymbolScope::Dynamic
            };
            let id = self.obj.add_symbol(symbol(
                &f.name,
                SymbolKind::Text,
                scope,
                SymbolSection::Section(self.text),
                0,
                0,
            ));
            self.symbols.insert(f.name.clone(), id);
            self.defined.push(f.name.clone());
        }
        for f in &unit.functions {
            self.function(f)?;
        }
        self.defined.sort();
        self.undefined.sort();
        Some(Artifact {
            bytes: self.obj.write().ok()?,
            defined: self.defined,
            undefined: self.undefined,
        })
    }

    fn reference(&mut self, name: &str, function: bool) -> SymbolId {
        if let Some(id) = self.symbols.get(name) {
            return *id;
        }
        let id = self.obj.add_symbol(symbol(
            name,
            if function {
                SymbolKind::Text
            } else {
                SymbolKind::Data
            },
            SymbolScope::Unknown,
            SymbolSection::Undefined,
            0,
            0,
        ));
        self.symbols.insert(name.into(), id);
        self.undefined.push(name.into());
        id
    }

    fn string(&mut self, bytes: &[u8]) -> SymbolId {
        if let Some(id) = self.strings.get(bytes) {
            return *id;
        }
        let offset = self.obj.append_section_data(self.rodata, bytes, 1);
        let id = self.obj.add_symbol(symbol(
            "",
            SymbolKind::Data,
            SymbolScope::Compilation,
            SymbolSection::Section(self.rodata),
            offset,
            bytes.len() as u64,
        ));
        self.strings.insert(bytes.to_vec(), id);
        id
    }

    fn function(&mut self, f: &Function) -> Option<()> {
        let mut code = Code::new(self.config);
        // Keep the CFA stable across expression temporaries and nested calls
        // whenever an unwind contract is present. One shared epilogue keeps
        // its frame state valid even across branches with early returns.
        let frame = self.config.unwind || f.slots != 0 || f.body.iter().any(Statement::has_call);
        let prologue = if frame {
            Some(code.enter(f.slots)?)
        } else {
            None
        };
        self.statements(&mut code, &f.body)?;
        for jump in std::mem::take(&mut code.returns) {
            code.patch(jump)?;
        }
        let restored = code.leave(frame);
        let align = if self.config.target == Target::Aarch64 {
            4
        } else {
            16
        };
        let size = code.bytes.len() as u64;
        let offset = self.obj.append_section_data(self.text, &code.bytes, align);
        let id = self.symbols[&f.name];
        let sym = self.obj.symbol_mut(id);
        sym.value = offset;
        sym.size = size;
        for mut r in code.relocations {
            r.offset += offset;
            self.obj.add_relocation(self.text, r).ok()?;
        }
        if self.config.unwind {
            let frame = unwind::Frame {
                saved: prologue?[0],
                established: prologue?[1],
                restored,
            };
            if self.unwind.is_none() {
                self.unwind = Some(unwind::Table::new(&mut self.obj, self.config.target)?);
            }
            self.unwind
                .as_mut()?
                .function(&mut self.obj, self.text, offset, size, frame)?;
        }
        Some(())
    }

    fn statements(&mut self, code: &mut Code, body: &[Statement]) -> Option<()> {
        for stmt in body {
            match stmt {
                Statement::Call(call) => self.call(code, call)?,
                Statement::Store(slot, value) => {
                    self.scalar(code, value)?;
                    code.store_local(*slot)?;
                }
                Statement::Return(value) => {
                    if let Some(value) = value {
                        self.scalar(code, value)?;
                    }
                    let jump = code.jump();
                    code.returns.push(jump);
                }
                Statement::If { condition, yes, no } => {
                    self.scalar(code, condition)?;
                    let branch = code.jump_zero();
                    self.statements(code, yes)?;
                    let end = if no.is_empty() {
                        None
                    } else {
                        Some(code.jump())
                    };
                    code.patch(branch)?;
                    self.statements(code, no)?;
                    if let Some(end) = end {
                        code.patch(end)?;
                    }
                }
            }
        }
        Some(())
    }

    fn scalar(&mut self, code: &mut Code, value: &ScalarExpr) -> Option<()> {
        match &value.kind {
            ScalarKind::Constant(n) => code.immediate(0, *n),
            ScalarKind::Address {
                name,
                function,
                local,
            } => {
                let id = self.reference(name, *function);
                if *local {
                    code.address(0, id);
                } else {
                    code.got_address(id);
                }
            }
            ScalarKind::Read(address) => {
                self.scalar(code, address)?;
                code.load(value.repr.size);
            }
            ScalarKind::Local(slot) => code.load_local(*slot)?,
            ScalarKind::Convert(from) => {
                self.scalar(code, from)?;
                code.convert_return(from.repr, value.repr);
                code.truncate(value.repr.size);
            }
            ScalarKind::Binary { op, left, right } => {
                self.scalar(code, left)?;
                code.push_value();
                self.scalar(code, right)?;
                code.pop_to(1);
                code.binary(*op, left.repr);
                if !op.comparison() {
                    code.truncate(value.repr.size);
                }
            }
            ScalarKind::Select { condition, yes, no } => {
                self.scalar(code, condition)?;
                let branch = code.jump_zero();
                self.scalar(code, yes)?;
                let end = code.jump();
                code.patch(branch)?;
                self.scalar(code, no)?;
                code.patch(end)?;
            }
            ScalarKind::Call(call) => {
                self.call(code, call)?;
                code.truncate(value.repr.size);
            }
        }
        Some(())
    }

    fn call(&mut self, code: &mut Code, call: &Call) -> Option<()> {
        let dynamic = call.args.iter().any(|a| matches!(a, Argument::Runtime(_)));
        for (i, arg) in call.args.iter().enumerate() {
            let register = if dynamic {
                0
            } else {
                code.argument_register(i)?
            };
            match arg {
                Argument::Integer(value) => code.immediate(register, *value),
                Argument::Bytes(bytes) => {
                    let id = self.string(bytes);
                    code.address(register, id);
                }
                Argument::Runtime(value) => self.scalar(code, value)?,
            }
            if dynamic {
                code.push_value();
            }
        }
        if dynamic {
            for i in (0..call.args.len()).rev() {
                let reg = code.argument_register(i)?;
                code.pop_to(reg);
            }
        }
        let id = self.reference(&call.name, true);
        code.call(id, call.variadic);
        Some(())
    }
}

struct Code {
    config: ObjectConfig,
    bytes: Vec<u8>,
    relocations: Vec<Relocation>,
    frame_bytes: u32,
    temporary_bytes: u32,
    returns: Vec<usize>,
}
impl Code {
    const fn new(config: ObjectConfig) -> Self {
        Self {
            config,
            bytes: Vec::new(),
            relocations: Vec::new(),
            frame_bytes: 0,
            temporary_bytes: 0,
            returns: Vec::new(),
        }
    }
    fn a64(&mut self, instruction: u32) {
        self.bytes.extend_from_slice(&instruction.to_le_bytes());
    }
    fn relocation(
        &mut self,
        offset: usize,
        symbol: SymbolId,
        addend: i64,
        r_type: elf::RelocationType,
    ) {
        self.relocations.push(Relocation {
            offset: offset as u64,
            symbol,
            addend,
            flags: RelocationFlags::Elf { r_type },
        });
    }
    fn argument_register(&self, n: usize) -> Option<u8> {
        match self.config.target {
            Target::X86_64 => [7, 6, 2, 1, 8, 9].get(n).copied(),
            Target::Aarch64 => [0, 1, 2, 3, 4, 5, 6, 7].get(n).copied(),
        }
    }
    fn adjust_stack(&mut self, bytes: u32, subtract: bool) {
        if bytes == 0 {
            return;
        }
        match self.config.target {
            Target::X86_64 => {
                self.bytes
                    .extend_from_slice(&[0x48, 0x81, if subtract { 0xec } else { 0xc4 }]);
                self.bytes.extend_from_slice(&bytes.to_le_bytes());
            }
            Target::Aarch64 => {
                // All frames are bounded by lowering to < 4 KiB.
                self.a64((if subtract { 0xd100_03ff } else { 0x9100_03ff }) | (bytes << 10));
            }
        }
    }
    fn enter(&mut self, slots: usize) -> Option<[usize; 2]> {
        match self.config.target {
            Target::X86_64 => self.bytes.push(0x55),  // push rbp
            Target::Aarch64 => self.a64(0xa9bf_7bfd), // stp x29, x30, [sp, #-16]!
        }
        let saved = self.bytes.len();
        match self.config.target {
            Target::X86_64 => self.bytes.extend_from_slice(&[0x48, 0x89, 0xe5]), // mov rbp,rsp
            Target::Aarch64 => self.a64(0x9100_03fd),                            // mov x29,sp
        }
        let established = self.bytes.len();
        self.frame_bytes = u32::try_from(slots).ok()?.checked_mul(8)?.checked_add(15)? & !15;
        self.adjust_stack(self.frame_bytes, true);
        Some([saved, established])
    }
    fn leave(&mut self, frame: bool) -> usize {
        self.adjust_stack(self.frame_bytes, false);
        if frame {
            match self.config.target {
                Target::X86_64 => self.bytes.push(0x5d),  // pop rbp
                Target::Aarch64 => self.a64(0xa8c1_7bfd), // ldp x29,x30,[sp],#16
            }
        }
        let restored = self.bytes.len();
        match self.config.target {
            Target::X86_64 => self.bytes.push(0xc3),
            Target::Aarch64 => self.a64(0xd65f_03c0),
        }
        restored
    }
    fn stack_access(&mut self, reg: u8, offset: u32, store: bool) {
        match self.config.target {
            Target::X86_64 => {
                self.bytes.extend_from_slice(&[
                    0x48 | if reg >= 8 { 4 } else { 0 },
                    if store { 0x89 } else { 0x8b },
                    0x84 | ((reg & 7) << 3),
                    0x24,
                ]);
                self.bytes.extend_from_slice(&offset.to_le_bytes());
            }
            Target::Aarch64 => self.a64(
                (if store { 0xf900_03e0 } else { 0xf940_03e0 })
                    | ((offset / 8) << 10)
                    | u32::from(reg),
            ),
        }
    }
    fn push_value(&mut self) {
        self.adjust_stack(16, true);
        self.temporary_bytes += 16;
        self.stack_access(0, 0, true);
    }
    fn pop_to(&mut self, reg: u8) {
        self.stack_access(reg, 0, false);
        self.adjust_stack(16, false);
        self.temporary_bytes -= 16;
    }
    fn store_local(&mut self, slot: usize) -> Option<()> {
        let offset = self
            .temporary_bytes
            .checked_add(u32::try_from(slot).ok()?.checked_mul(8)?)?;
        self.stack_access(0, offset, true);
        Some(())
    }
    fn load_local(&mut self, slot: usize) -> Option<()> {
        let offset = self
            .temporary_bytes
            .checked_add(u32::try_from(slot).ok()?.checked_mul(8)?)?;
        self.stack_access(0, offset, false);
        Some(())
    }
    fn got_address(&mut self, symbol: SymbolId) {
        match self.config.target {
            Target::X86_64 => {
                self.bytes.extend_from_slice(&[0x48, 0x8b, 0x05]);
                let offset = self.bytes.len();
                self.bytes.extend_from_slice(&[0; 4]);
                self.relocation(offset, symbol, -4, elf::R_X86_64_GOTPCREL);
            }
            Target::Aarch64 => {
                let offset = self.bytes.len();
                self.a64(0x9000_0000);
                self.relocation(offset, symbol, 0, elf::R_AARCH64_ADR_GOT_PAGE);
                let offset = self.bytes.len();
                self.a64(0xf940_0000);
                self.relocation(offset, symbol, 0, elf::R_AARCH64_LD64_GOT_LO12_NC);
            }
        }
    }
    fn load(&mut self, size: u32) {
        match self.config.target {
            Target::X86_64 => self.bytes.extend_from_slice(match size {
                1 => &[0x0f, 0xb6, 0x00][..],
                2 => &[0x0f, 0xb7, 0x00],
                4 => &[0x8b, 0x00],
                8 => &[0x48, 0x8b, 0x00],
                _ => unreachable!(),
            }),
            Target::Aarch64 => self.a64(match size {
                1 => 0x3940_0000,
                2 => 0x7940_0000,
                4 => 0xb940_0000,
                8 => 0xf940_0000,
                _ => unreachable!(),
            }),
        }
    }
    fn truncate(&mut self, size: u32) {
        match self.config.target {
            Target::X86_64 => self.bytes.extend_from_slice(match size {
                1 => &[0x0f, 0xb6, 0xc0][..],
                2 => &[0x0f, 0xb7, 0xc0],
                4 => &[0x89, 0xc0],
                _ => &[],
            }),
            Target::Aarch64 => match size {
                1 => self.a64(0x5300_1c00),
                2 => self.a64(0x5300_3c00),
                4 => self.a64(0x2a00_03e0),
                _ => {}
            },
        }
    }
    fn binary(&mut self, op: Binary, repr: Integer) {
        // Left operand in rcx/x1, right operand in rax/x0.
        match self.config.target {
            Target::X86_64 => {
                if op.comparison() {
                    if repr.size == 8 {
                        self.bytes.push(0x48);
                    }
                    self.bytes.extend_from_slice(&[0x39, 0xc1]);
                    let cc = match (op, repr.signed) {
                        (Binary::Eq, _) => 0x94,
                        (Binary::Ne, _) => 0x95,
                        (Binary::Lt, true) => 0x9c,
                        (Binary::Le, true) => 0x9e,
                        (Binary::Gt, true) => 0x9f,
                        (Binary::Ge, true) => 0x9d,
                        (Binary::Lt, false) => 0x92,
                        (Binary::Le, false) => 0x96,
                        (Binary::Gt, false) => 0x97,
                        (Binary::Ge, false) => 0x93,
                        _ => unreachable!(),
                    };
                    self.bytes
                        .extend_from_slice(&[0x0f, cc, 0xc0, 0x0f, 0xb6, 0xc0]);
                } else {
                    self.bytes.extend_from_slice(match op {
                        Binary::Add => &[0x48, 0x01, 0xc8][..],
                        Binary::Sub => &[0x48, 0x29, 0xc1, 0x48, 0x89, 0xc8],
                        Binary::Mul => &[0x48, 0x0f, 0xaf, 0xc1],
                        Binary::And => &[0x48, 0x21, 0xc8],
                        Binary::Or => &[0x48, 0x09, 0xc8],
                        Binary::Xor => &[0x48, 0x31, 0xc8],
                        _ => unreachable!(),
                    });
                }
            }
            Target::Aarch64 => {
                if op.comparison() {
                    self.a64(if repr.size == 8 {
                        0xeb00_003f
                    } else {
                        0x6b00_003f
                    });
                    let cc = match (op, repr.signed) {
                        (Binary::Eq, _) => 0,
                        (Binary::Ne, _) => 1,
                        (Binary::Lt, true) => 11,
                        (Binary::Le, true) => 13,
                        (Binary::Gt, true) => 12,
                        (Binary::Ge, true) => 10,
                        (Binary::Lt, false) => 3,
                        (Binary::Le, false) => 9,
                        (Binary::Gt, false) => 8,
                        (Binary::Ge, false) => 2,
                        _ => unreachable!(),
                    };
                    self.a64(0x1a9f_07e0 | ((cc ^ 1) << 12));
                } else {
                    self.a64(match op {
                        Binary::Add => 0x8b00_0020,
                        Binary::Sub => 0xcb00_0020,
                        Binary::Mul => 0x9b00_7c20,
                        Binary::And => 0x8a00_0020,
                        Binary::Or => 0xaa00_0020,
                        Binary::Xor => 0xca00_0020,
                        _ => unreachable!(),
                    });
                }
            }
        }
    }
    fn jump(&mut self) -> usize {
        match self.config.target {
            Target::X86_64 => {
                self.bytes.push(0xe9);
                let at = self.bytes.len();
                self.bytes.extend_from_slice(&[0; 4]);
                at
            }
            Target::Aarch64 => {
                let at = self.bytes.len();
                self.a64(0x1400_0000);
                at
            }
        }
    }
    fn jump_zero(&mut self) -> usize {
        match self.config.target {
            Target::X86_64 => {
                self.bytes
                    .extend_from_slice(&[0x48, 0x85, 0xc0, 0x0f, 0x84]);
                let at = self.bytes.len();
                self.bytes.extend_from_slice(&[0; 4]);
                at
            }
            Target::Aarch64 => {
                // CBNZ skips the unconditional far branch.
                self.a64(0xb500_0040);
                self.jump()
            }
        }
    }
    fn patch(&mut self, at: usize) -> Option<()> {
        let delta = i64::try_from(self.bytes.len())
            .ok()?
            .checked_sub(i64::try_from(at).ok()?)?;
        let value = match self.config.target {
            Target::X86_64 => u32::from_ne_bytes(i32::try_from(delta - 4).ok()?.to_ne_bytes()),
            Target::Aarch64 => {
                if delta % 4 != 0 || !(-(1 << 27)..(1 << 27)).contains(&delta) {
                    return None;
                }
                0x1400_0000
                    | (u32::from_ne_bytes(i32::try_from(delta / 4).ok()?.to_ne_bytes())
                        & 0x03ff_ffff)
            }
        };
        self.bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
        Some(())
    }
    fn immediate(&mut self, reg: u8, value: u64) {
        match self.config.target {
            Target::X86_64 => {
                if let Ok(value) = u32::try_from(value) {
                    if reg >= 8 {
                        self.bytes.push(0x41);
                    }
                    self.bytes.push(0xb8 | (reg & 7));
                    self.bytes.extend_from_slice(&value.to_le_bytes());
                } else {
                    self.bytes
                        .extend_from_slice(&[0x48 | u8::from(reg >= 8), 0xb8 | (reg & 7)]);
                    self.bytes.extend_from_slice(&value.to_le_bytes());
                }
            }
            Target::Aarch64 => {
                let reg = u32::from(reg);
                for (shift, word) in (0_u32..4).zip(value.to_le_bytes().as_chunks::<2>().0) {
                    let word = u32::from(u16::from_le_bytes(*word));
                    if shift == 0 {
                        self.a64(0xd280_0000 | (word << 5) | reg);
                    } else if word != 0 {
                        // Four halfwords, each encoded in two bits.
                        self.a64(0xf280_0000 | (shift << 21) | (word << 5) | reg);
                    }
                }
            }
        }
    }
    fn address(&mut self, reg: u8, symbol: SymbolId) {
        match self.config.target {
            Target::X86_64 => {
                self.bytes.extend_from_slice(&[
                    0x48 | if reg >= 8 { 4 } else { 0 },
                    0x8d,
                    0x05 | ((reg & 7) << 3),
                ]);
                let offset = self.bytes.len();
                self.bytes.extend_from_slice(&[0; 4]);
                self.relocation(offset, symbol, -4, elf::R_X86_64_PC32);
            }
            Target::Aarch64 => {
                let offset = self.bytes.len();
                self.a64(0x9000_0000 | u32::from(reg));
                self.relocation(offset, symbol, 0, elf::R_AARCH64_ADR_PREL_PG_HI21);
                let offset = self.bytes.len();
                self.a64(0x9100_0000 | (u32::from(reg) << 5) | u32::from(reg));
                self.relocation(offset, symbol, 0, elf::R_AARCH64_ADD_ABS_LO12_NC);
            }
        }
    }
    fn call(&mut self, symbol: SymbolId, variadic: bool) {
        match self.config.target {
            Target::X86_64 => {
                if variadic {
                    self.bytes.extend_from_slice(&[0x31, 0xc0]);
                }
                if self.config.no_plt {
                    self.bytes.extend_from_slice(&[0xff, 0x15]);
                } else {
                    self.bytes.push(0xe8);
                }
                let offset = self.bytes.len();
                self.bytes.extend_from_slice(&[0; 4]);
                self.relocation(
                    offset,
                    symbol,
                    -4,
                    if self.config.no_plt {
                        elf::R_X86_64_GOTPCREL
                    } else {
                        elf::R_X86_64_PLT32
                    },
                );
            }
            Target::Aarch64 => {
                let offset = self.bytes.len();
                if self.config.no_plt {
                    self.a64(0x9000_0010);
                    self.relocation(offset, symbol, 0, elf::R_AARCH64_ADR_GOT_PAGE);
                    let offset = self.bytes.len();
                    self.a64(0xf940_0210);
                    self.relocation(offset, symbol, 0, elf::R_AARCH64_LD64_GOT_LO12_NC);
                    self.a64(0xd63f_0200);
                } else {
                    self.a64(0x9400_0000);
                    self.relocation(offset, symbol, 0, elf::R_AARCH64_CALL26);
                }
            }
        }
    }
    fn convert_return(&mut self, from: Integer, to: Integer) {
        if to.size <= from.size {
            return;
        }
        match self.config.target {
            Target::X86_64 => match (from.size, from.signed, to.size) {
                (1 | 2, signed, size) => {
                    if size == 8 && signed {
                        self.bytes.push(0x48);
                    }
                    self.bytes.extend_from_slice(&[
                        0x0f,
                        match (from.size, signed) {
                            (1, true) => 0xbe,
                            (1, false) => 0xb6,
                            (2, true) => 0xbf,
                            _ => 0xb7,
                        },
                        0xc0,
                    ]);
                }
                (4, true, 8) => self.bytes.extend_from_slice(&[0x48, 0x63, 0xc0]),
                (4, false, 8) => self.bytes.extend_from_slice(&[0x89, 0xc0]),
                _ => {}
            },
            Target::Aarch64 => {
                let instruction = match (from.size, from.signed, to.size) {
                    (1, true, 8) => 0x9340_1c00,
                    (2, true, 8) => 0x9340_3c00,
                    (4, true, 8) => 0x9340_7c00,
                    (1, true, _) => 0x1300_1c00,
                    (2, true, _) => 0x1300_3c00,
                    (1, false, _) => 0x5300_1c00,
                    (2, false, _) => 0x5300_3c00,
                    (4, false, 8) => 0x2a00_03e0,
                    _ => return,
                };
                self.a64(instruction);
            }
        }
    }
}
