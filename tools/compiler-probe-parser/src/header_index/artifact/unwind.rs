//! DWARF CFI for the actual generated frame, not for the source program.
//! ELF64 GNU/Linux uses a PC-relative signed four-byte FDE address with
//! a relocation to the local .text section. No compiler/assembler runs.
use super::Target;
use object::{
    RelocationFlags, SectionKind, elf,
    write::{Object, Relocation, SectionId},
};

const DEF_CFA: u8 = 0x0c;
const DEF_CFA_REGISTER: u8 = 0x0d;
const OFFSET: u8 = 0x80;
const RESTORE: u8 = 0xc0;
const ADVANCE_LOC: u8 = 0x40;
const ADVANCE_LOC1: u8 = 0x02;
const ADVANCE_LOC2: u8 = 0x03;
const ADVANCE_LOC4: u8 = 0x04;

#[derive(Clone, Copy)]
pub(super) struct Frame {
    pub saved: usize,
    pub established: usize,
    pub restored: usize,
}

#[derive(Clone, Copy)]
struct Registers {
    sp: u8,
    fp: u8,
    ra: u8,
    entry_offset: u8,
    return_on_stack: bool,
}
impl Registers {
    const fn target(target: Target) -> Self {
        match target {
            Target::X86_64 => Self {
                sp: 7,
                fp: 6,
                ra: 16,
                entry_offset: 8,
                return_on_stack: true,
            },
            Target::Aarch64 => Self {
                sp: 31,
                fp: 29,
                ra: 30,
                entry_offset: 0,
                return_on_stack: false,
            },
        }
    }
}

/// A CIE or FDE with a DWARF32 length field and 8-byte record alignment.
fn record(mut bytes: Vec<u8>) -> Option<Vec<u8>> {
    let aligned = bytes.len().checked_add(7)? & !7;
    bytes.resize(aligned, 0); // DW_CFA_nop
    let size = u32::try_from(aligned.checked_sub(4)?).ok()?;
    bytes[..4].copy_from_slice(&size.to_le_bytes());
    Some(bytes)
}

/// The code alignment factor is one byte on both targets.
fn advance(bytes: &mut Vec<u8>, from: usize, to: usize) -> Option<()> {
    let delta = u32::try_from(to.checked_sub(from)?).ok()?;
    match delta {
        0 => {}
        1..=63 => bytes.push(ADVANCE_LOC | u8::try_from(delta).ok()?),
        64..=255 => bytes.extend_from_slice(&[ADVANCE_LOC1, u8::try_from(delta).ok()?]),
        256..=65535 => {
            bytes.push(ADVANCE_LOC2);
            bytes.extend_from_slice(&u16::try_from(delta).ok()?.to_le_bytes());
        }
        _ => {
            bytes.push(ADVANCE_LOC4);
            bytes.extend_from_slice(&delta.to_le_bytes());
        }
    }
    Some(())
}

pub(super) struct Table {
    section: SectionId,
    target: Target,
    next: u64,
}

impl Table {
    pub(super) fn new(obj: &mut Object<'_>, target: Target) -> Option<Self> {
        let regs = Registers::target(target);
        let section = obj.add_section(Vec::new(), b".eh_frame".to_vec(), SectionKind::ReadOnlyData);
        let mut cie = vec![0; 8]; // length, CIE id
        // Version 1, zR augmentation, code alignment 1, signed data alignment
        // -8, return address column, augmentation length 1, pcrel/sdata4.
        cie.extend_from_slice(&[1, b'z', b'R', 0, 1, 0x78, regs.ra, 1, 0x1b]);
        cie.extend_from_slice(&[DEF_CFA, regs.sp, regs.entry_offset]);
        if regs.return_on_stack {
            cie.extend_from_slice(&[OFFSET | regs.ra, 1]);
        } else {
            // DW_CFA_same_value: leaf entry still has its link register.
            cie.extend_from_slice(&[0x08, regs.ra]);
        }
        let cie = record(cie)?;
        obj.append_section_data(section, &cie, 8);
        Some(Self {
            section,
            target,
            next: cie.len() as u64,
        })
    }

    pub(super) fn function(
        &mut self,
        obj: &mut Object<'_>,
        text: SectionId,
        offset: u64,
        size: u64,
        frame: Frame,
    ) -> Option<()> {
        let regs = Registers::target(self.target);
        let mut fde = vec![0; 4];
        // .eh_frame FDE CIE pointer is the backward distance from this
        // field to the CIE at section offset zero.
        fde.extend_from_slice(&u32::try_from(self.next.checked_add(4)?).ok()?.to_le_bytes());
        fde.extend_from_slice(&[0; 4]); // relocated function address
        fde.extend_from_slice(&u32::try_from(size).ok()?.to_le_bytes());
        fde.push(0); // no per-FDE augmentation payload
        advance(&mut fde, 0, frame.saved)?;
        fde.extend_from_slice(&[DEF_CFA, regs.sp, 16, OFFSET | regs.fp, 2]);
        if !regs.return_on_stack {
            fde.extend_from_slice(&[OFFSET | regs.ra, 1]);
        }
        advance(&mut fde, frame.saved, frame.established)?;
        fde.extend_from_slice(&[DEF_CFA_REGISTER, regs.fp]);
        advance(&mut fde, frame.established, frame.restored)?;
        fde.extend_from_slice(&[DEF_CFA, regs.sp, regs.entry_offset, RESTORE | regs.fp]);
        if !regs.return_on_stack {
            fde.push(RESTORE | regs.ra);
        }
        let fde = record(fde)?;
        let start = obj.append_section_data(self.section, &fde, 8);
        if start != self.next {
            return None;
        }
        self.next = start.checked_add(fde.len() as u64)?;
        let symbol = obj.section_symbol(text);
        obj.add_relocation(
            self.section,
            Relocation {
                offset: start + 8,
                symbol,
                addend: i64::try_from(offset).ok()?,
                flags: RelocationFlags::Elf {
                    r_type: match self.target {
                        Target::X86_64 => elf::R_X86_64_PC32,
                        Target::Aarch64 => elf::R_AARCH64_PREL32,
                    },
                },
            },
        )
        .ok()?;
        Some(())
    }
}
