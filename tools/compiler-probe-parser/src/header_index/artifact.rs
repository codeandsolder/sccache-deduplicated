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
#[derive(Clone, Debug, PartialEq, Eq)]
enum Argument {
    Integer(u64),
    Bytes(Vec<u8>),
}
#[derive(Clone, Debug)]
struct Call {
    name: String,
    args: Vec<Argument>,
    variadic: bool,
    result: Option<Integer>,
}
#[derive(Clone, Debug)]
enum Return {
    Void,
    Integer(u64),
    Call(Call),
}
#[derive(Clone, Debug)]
struct Function {
    name: String,
    local: bool,
    result: Option<Integer>,
    calls: Vec<Call>,
    returns: Return,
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
/// assembler. Unknown or unsupported source/ABI semantics return None.
/// Link resolution is deliberately performed by the ordinary linker, not
/// inferred from symbol name availability alone.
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
    Backend::new(config).finish(unit).ok()
}

pub(crate) fn synthesize_observed(
    source: &str,
    profile: &Profile,
    config: ObjectConfig,
    namespace: &dyn crate::namespace::Namespace,
    source_path: Option<std::path::PathBuf>,
) -> Option<(Artifact, crate::namespace::Witness)> {
    if !abi_supported(profile, config.target) {
        return None;
    }
    let (unit, witness) =
        lower::observed_unit(source, profile, config.target, namespace, source_path)?;
    Some((Backend::new(config).finish(unit).ok()?, witness))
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
        }
    }

    fn finish(mut self, unit: Unit) -> Result<Artifact, object::write::Error> {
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
        Ok(Artifact {
            bytes: self.obj.write()?,
            defined: self.defined,
            undefined: self.undefined,
        })
    }

    fn call_symbol(&mut self, name: &str) -> SymbolId {
        if let Some(id) = self.symbols.get(name) {
            return *id;
        }
        let id = self.obj.add_symbol(symbol(
            name,
            SymbolKind::Text,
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

    fn function(&mut self, f: &Function) -> Result<(), object::write::Error> {
        let mut code = Code::new(self.config);
        let has_calls = !f.calls.is_empty() || matches!(f.returns, Return::Call(_));
        if has_calls {
            code.enter();
        }
        for call in &f.calls {
            self.call(&mut code, call);
        }
        match &f.returns {
            Return::Void => {}
            Return::Integer(value) => code.immediate(0, *value),
            Return::Call(call) => {
                self.call(&mut code, call);
                if let (Some(from), Some(to)) = (call.result, f.result) {
                    code.convert_return(from, to);
                }
            }
        }
        code.leave(has_calls);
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
            self.obj.add_relocation(self.text, r)?;
        }
        Ok(())
    }

    fn call(&mut self, code: &mut Code, call: &Call) {
        for (i, arg) in call.args.iter().enumerate() {
            let register = code.argument_register(i);
            match arg {
                Argument::Integer(value) => code.immediate(register, *value),
                Argument::Bytes(bytes) => {
                    let id = self.string(bytes);
                    code.address(register, id);
                }
            }
        }
        let id = self.call_symbol(&call.name);
        code.call(id, call.variadic);
    }
}

struct Code {
    config: ObjectConfig,
    bytes: Vec<u8>,
    relocations: Vec<Relocation>,
}
impl Code {
    fn new(config: ObjectConfig) -> Self {
        Self {
            config,
            bytes: Vec::new(),
            relocations: Vec::new(),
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
    fn argument_register(&self, n: usize) -> u8 {
        match self.config.target {
            Target::X86_64 => [7, 6, 2, 1, 8, 9][n],
            Target::Aarch64 => n as u8,
        }
    }
    fn enter(&mut self) {
        match self.config.target {
            Target::X86_64 => self.bytes.extend_from_slice(&[0x48, 0x83, 0xec, 8]),
            Target::Aarch64 => {
                self.a64(0xa9bf7bfd);
                self.a64(0x910003fd);
            }
        }
    }
    fn leave(&mut self, has_calls: bool) {
        match self.config.target {
            Target::X86_64 => {
                if has_calls {
                    self.bytes.extend_from_slice(&[0x48, 0x83, 0xc4, 8]);
                }
                self.bytes.push(0xc3);
            }
            Target::Aarch64 => {
                if has_calls {
                    self.a64(0xa8c17bfd);
                }
                self.a64(0xd65f03c0);
            }
        }
    }
    fn immediate(&mut self, reg: u8, value: u64) {
        match self.config.target {
            Target::X86_64 => {
                if u32::try_from(value).is_ok() {
                    if reg >= 8 {
                        self.bytes.push(0x41);
                    }
                    self.bytes.push(0xb8 | (reg & 7));
                    self.bytes.extend_from_slice(&(value as u32).to_le_bytes());
                } else {
                    self.bytes
                        .extend_from_slice(&[0x48 | u8::from(reg >= 8), 0xb8 | (reg & 7)]);
                    self.bytes.extend_from_slice(&value.to_le_bytes());
                }
            }
            Target::Aarch64 => {
                let reg = u32::from(reg);
                self.a64(0xd2800000 | ((value as u32 & 0xffff) << 5) | reg);
                for i in 1..4 {
                    let word = ((value >> (i * 16)) & 0xffff) as u32;
                    if word != 0 {
                        self.a64(0xf2800000 | ((i as u32) << 21) | (word << 5) | reg);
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
                self.a64(0x90000000 | u32::from(reg));
                self.relocation(offset, symbol, 0, elf::R_AARCH64_ADR_PREL_PG_HI21);
                let offset = self.bytes.len();
                self.a64(0x91000000 | (u32::from(reg) << 5) | u32::from(reg));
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
                    self.a64(0x90000010);
                    self.relocation(offset, symbol, 0, elf::R_AARCH64_ADR_GOT_PAGE);
                    let offset = self.bytes.len();
                    self.a64(0xf9400210);
                    self.relocation(offset, symbol, 0, elf::R_AARCH64_LD64_GOT_LO12_NC);
                    self.a64(0xd63f0200);
                } else {
                    self.a64(0x94000000);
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
                    (1, true, 8) => 0x93401c00,
                    (2, true, 8) => 0x93403c00,
                    (4, true, 8) => 0x93407c00,
                    (1, true, _) => 0x13001c00,
                    (2, true, _) => 0x13003c00,
                    (1, false, _) => 0x53001c00,
                    (2, false, _) => 0x53003c00,
                    (4, false, 8) => 0x2a0003e0,
                    _ => return,
                };
                self.a64(instruction);
            }
        }
    }
}
