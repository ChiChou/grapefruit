use exarmo_aarch64::{BranchKind, decode_word};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub mod headers;
pub mod image;
pub mod scan;

pub fn hex(value: u64) -> String {
    format!("0x{value:x}")
}

#[derive(Debug, Serialize)]
pub struct Op {
    pub address: String,
    pub bytes: String,
    pub text: String,
    pub target: Option<String>,
    pub conditional: bool,
    pub flow: String,
    pub refs: Vec<Xref>,
    pub load: Option<Load>,
}

#[derive(Debug, Serialize)]
pub struct Load {
    pub address: String,
    pub size: u8,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct Xref {
    pub from: String,
    pub to: String,
    pub kind: &'static str,
}

#[derive(Debug, Serialize)]
pub struct Analysis {
    pub ops: Vec<Op>,
    pub xrefs: BTreeSet<Xref>,
    pub truncated: bool,
}

type State = [Option<u64>; 31];

fn signed(value: u32, bits: u32) -> i64 {
    ((value as i64) << (64 - bits)) >> (64 - bits)
}
fn reg(state: &State, index: usize) -> Option<u64> {
    if index == 31 { Some(0) } else { state[index] }
}

// Unknown instructions invalidate all constants. This deliberately sacrifices
// coverage instead of carrying stale values through unmodelled writes.
fn trace(word: u32, pc: u64, state: &mut State, memory: &BTreeMap<u64, u64>) -> Option<u64> {
    let rd = (word & 31) as usize;
    let rn = ((word >> 5) & 31) as usize;
    let mut address = None;
    let value = if word & 0x1f000000 == 0x10000000 {
        let imm = signed(((word >> 5) & 0x7ffff) << 2 | ((word >> 29) & 3), 21);
        let value = if word >> 31 != 0 {
            (pc & !4095).wrapping_add_signed(imm << 12)
        } else {
            pc.wrapping_add_signed(imm)
        };
        address = Some(value);
        Some(value)
    } else if word & 0x1f800000 == 0x11000000 && word & 0x20000000 == 0 {
        let imm = (((word >> 10) & 4095) as u64) << if word & (1 << 22) != 0 { 12 } else { 0 };
        let value = if rn == 31 {
            None
        } else {
            reg(state, rn).map(|v| {
                if word & (1 << 30) != 0 {
                    v.wrapping_sub(imm)
                } else {
                    v.wrapping_add(imm)
                }
            })
        };
        address = value;
        value
    } else if word & 0x1f800000 == 0x12800000 {
        let shift = ((word >> 21) & 3) * 16;
        let imm = (((word >> 5) & 0xffff) as u64) << shift;
        match (word >> 29) & 3 {
            0 => Some(!imm),
            2 => Some(imm),
            3 => reg(state, rd).map(|v| (v & !(0xffffu64 << shift)) | imm),
            _ => None,
        }
    } else if word & 0x7fe0ffe0 == 0x2a0003e0 {
        reg(state, ((word >> 16) & 31) as usize)
    } else if word & 0x3b000000 == 0x18000000 {
        // Literal load: the operand is PC-relative even when its value is unknown.
        address = Some(pc.wrapping_add_signed(signed((word >> 5) & 0x7ffff, 19) << 2));
        if word & (1 << 26) != 0 || word >> 30 == 3 {
            return address;
        }
        address
            .and_then(|at| memory.get(&at).copied())
            .map(|value| match word >> 30 {
                0 => value & 0xffffffff,
                2 => (value as u32 as i32 as i64) as u64,
                _ => value,
            })
    } else if word & 0x1f200000 == 0x0b000000 {
        let rm = ((word >> 16) & 31) as usize;
        let shift = (word >> 10) & 63;
        let width = if word >> 31 == 0 { 32 } else { 64 };
        let mask = if width == 32 { 0xffffffff } else { u64::MAX };
        let value = reg(state, rn).zip(reg(state, rm)).map(|(left, right)| {
            let right = right & mask;
            let right = match (word >> 22) & 3 {
                0 => right << shift,
                1 => right >> shift,
                _ => {
                    if width == 32 {
                        ((right as i32) >> shift) as u64
                    } else {
                        ((right as i64) >> shift) as u64
                    }
                }
            };
            if word & (1 << 30) != 0 {
                left.wrapping_sub(right) & mask
            } else {
                left.wrapping_add(right) & mask
            }
        });
        address = value;
        value
    } else if word & 0x3b000000 == 0x39000000 && word & (1 << 26) == 0 {
        let size = word >> 30;
        address = if rn == 31 {
            None
        } else {
            reg(state, rn).map(|v| v.wrapping_add((((word >> 10) & 4095) as u64) << size))
        };
        let opc = (word >> 22) & 3;
        if opc == 0 || (opc == 2 && size == 3) {
            return address;
        }
        if opc == 1 && size >= 2 {
            address
                .and_then(|at| memory.get(&at).copied())
                .map(|v| if size == 2 { v & 0xffffffff } else { v })
        } else {
            None
        }
    } else if word & 0x3a000000 == 0x28000000 && word & (1 << 26) == 0 {
        let scale = if word >> 31 != 0 { 3 } else { 2 };
        let offset = signed((word >> 15) & 127, 7) << scale;
        let mode = (word >> 23) & 3;
        let base = if rn == 31 { None } else { state[rn] };
        address = base.map(|v| {
            if mode == 1 {
                v
            } else {
                v.wrapping_add_signed(offset)
            }
        });
        if word & (1 << 22) != 0 {
            if rd < 31 {
                state[rd] = None;
            }
            let rt2 = ((word >> 10) & 31) as usize;
            if rt2 < 31 {
                state[rt2] = None;
            }
        }
        if (mode == 1 || mode == 3) && rn < 31 {
            state[rn] = base.map(|v| v.wrapping_add_signed(offset));
        }
        return address;
    } else if word & 0x3b200000 == 0x38000000 && word & (1 << 26) == 0 {
        let offset = signed((word >> 12) & 511, 9);
        let mode = (word >> 10) & 3;
        let base = if rn == 31 { None } else { state[rn] };
        address = base.map(|v| {
            if mode == 1 {
                v
            } else {
                v.wrapping_add_signed(offset)
            }
        });
        let opc = (word >> 22) & 3;
        if opc != 0 && rd < 31 {
            state[rd] = None;
        }
        if (mode == 1 || mode == 3) && rn < 31 {
            state[rn] = base.map(|v| v.wrapping_add_signed(offset));
        }
        return address;
    } else if word == 0xd503201f {
        return None;
    } else if matches!((word >> 25) & 15, 8 | 9 | 5 | 13) {
        // Integer data processing has one GPR destination. Preserve unrelated
        // constants so address construction can span intervening instructions.
        None
    } else {
        *state = [None; 31];
        return None;
    };
    if rd < 31 {
        state[rd] = value.map(|v| {
            if word >> 31 == 0 && word & 0x1f000000 != 0x10000000 && word & 0x3b000000 != 0x18000000
            {
                v & 0xffffffff
            } else {
                v
            }
        });
    }
    if word & 0x1f800000 == 0x11000000 && word >> 31 == 0 {
        address = address.map(|v| v & 0xffffffff);
    }
    address
}

/// Analyze reachable instructions within a bounded snapshot. Addresses are strings
/// on the wire so JavaScript never rounds a 64-bit pointer.
pub fn analyze(bytes: &[u8], base: u64) -> Result<Analysis, String> {
    if base % 4 != 0 {
        return Err("ARM64 address must be aligned to four bytes".into());
    }
    if bytes.len() < 4 {
        return Err("At least one complete ARM64 instruction is required".into());
    }
    if bytes.len() > 1024 * 1024 {
        return Err("Analysis is limited to 1 MiB per snapshot".into());
    }
    let end = base
        .checked_add(bytes.len() as u64)
        .ok_or("Address overflow")?;
    let mut states = BTreeMap::<u64, State>::new();
    let mut queue = VecDeque::from([base]);
    states.insert(base, [None; 31]);
    let mut ops = BTreeMap::new();
    let mut refs = BTreeMap::<u64, BTreeSet<Xref>>::new();
    let mut truncated = bytes.len() % 4 != 0;
    while let Some(pc) = queue.pop_front() {
        if pc < base || pc.checked_add(4).is_none_or(|v| v > end) || (pc - base) % 4 != 0 {
            truncated = true;
            continue;
        }
        let offset = (pc - base) as usize;
        let word = u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap());
        let mut state = states[&pc];
        let mut xrefs = BTreeSet::new();
        let mut successors = Vec::new();
        let (text, target, conditional, flow) = match decode_word(word) {
            Ok(inst) => {
                let branch = inst.at(pc).branch();
                let target = branch.target.or_else(|| {
                    if matches!(branch.kind, BranchKind::Indirect | BranchKind::IndirectCall) {
                        let rn = ((word >> 5) & 31) as usize;
                        if rn < 31 { state[rn] } else { None }
                    } else {
                        None
                    }
                });
                let call = matches!(
                    branch.kind,
                    BranchKind::DirectCall | BranchKind::IndirectCall
                );
                if let Some(to) = target {
                    xrefs.insert(Xref {
                        from: hex(pc),
                        to: hex(to),
                        kind: if call { "call" } else { "jump" },
                    });
                }
                match branch.kind {
                    BranchKind::None => {
                        if let Some(to) = trace(word, pc, &mut state, &BTreeMap::new()) {
                            xrefs.insert(Xref {
                                from: hex(pc),
                                to: hex(to),
                                kind: "data",
                            });
                        }
                        successors.push(pc + 4);
                    }
                    BranchKind::Direct | BranchKind::Indirect => {
                        if let Some(to) = target {
                            successors.push(to);
                        }
                        if branch.conditional {
                            successors.push(pc + 4);
                        }
                    }
                    BranchKind::DirectCall | BranchKind::IndirectCall | BranchKind::SystemCall => {
                        state = [None; 31];
                        successors.push(pc + 4);
                    }
                    _ => {}
                }
                (
                    inst.at(pc).to_string(),
                    target,
                    branch.conditional,
                    format!("{:?}", branch.kind),
                )
            }
            Err(_) => (format!(".word 0x{word:08x}"), None, false, "Invalid".into()),
        };
        ops.insert(
            pc,
            Op {
                address: hex(pc),
                bytes: bytes[offset..offset + 4]
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect(),
                text,
                target: target.map(hex),
                conditional,
                flow,
                load: load(word, xrefs.iter().find(|r| r.kind == "data")),
                refs: xrefs.iter().cloned().collect(),
            },
        );
        refs.insert(pc, xrefs);
        for next in successors {
            if next < base || next >= end {
                truncated = true;
                continue;
            }
            let changed = match states.get_mut(&next) {
                None => {
                    states.insert(next, state);
                    true
                }
                Some(old) => {
                    let mut changed = false;
                    for i in 0..31 {
                        if old[i] != state[i] && old[i].is_some() {
                            old[i] = None;
                            changed = true;
                        }
                    }
                    changed
                }
            };
            if changed {
                queue.push_back(next);
            }
        }
    }
    Ok(Analysis {
        ops: ops.into_values().collect(),
        xrefs: refs.into_values().flatten().collect(),
        truncated,
    })
}

/// Decode every word, including instructions after returns and unconditional
/// branches. Tracing is local to each straight-line block.
fn load(word: u32, reference: Option<&Xref>) -> Option<Load> {
    let size = match word & 0xffc00000 {
        0xf9400000 => 8,
        0xb9400000 => 4,
        _ => match word & 0xff000000 {
            0x58000000 => 8,
            0x18000000 | 0x98000000 => 4,
            _ => return None,
        },
    };
    reference.map(|r| Load {
        address: r.to.clone(),
        size,
    })
}

pub fn linear(bytes: &[u8], base: u64) -> Result<Vec<Op>, String> {
    linear_with(bytes, base, &BTreeMap::new())
}

pub fn linear_with(
    bytes: &[u8],
    base: u64,
    memory: &BTreeMap<u64, u64>,
) -> Result<Vec<Op>, String> {
    if base % 4 != 0
        || bytes.len() < 4
        || bytes.len() > 1024 * 1024
        || base.checked_add(bytes.len() as u64).is_none()
    {
        return Err("Invalid ARM64 linear range".into());
    }
    let mut state = [None; 31];
    let mut ops = Vec::new();
    for (i, chunk) in bytes.chunks_exact(4).enumerate() {
        let pc = base + (i as u64) * 4;
        let word = u32::from_le_bytes(chunk.try_into().unwrap());
        let mut refs = vec![];
        let (text, target, conditional, flow) = match decode_word(word) {
            Ok(inst) => {
                let branch = inst.at(pc).branch();
                let target = branch.target.or_else(|| {
                    if matches!(branch.kind, BranchKind::Indirect | BranchKind::IndirectCall) {
                        let rn = ((word >> 5) & 31) as usize;
                        if rn < 31 { state[rn] } else { None }
                    } else {
                        None
                    }
                });
                if let Some(to) = target {
                    refs.push(Xref {
                        from: hex(pc),
                        to: hex(to),
                        kind: if matches!(
                            branch.kind,
                            BranchKind::DirectCall | BranchKind::IndirectCall
                        ) {
                            "call"
                        } else {
                            "jump"
                        },
                    });
                }
                if branch.kind == BranchKind::None {
                    if let Some(to) = trace(word, pc, &mut state, memory) {
                        refs.push(Xref {
                            from: hex(pc),
                            to: hex(to),
                            kind: "data",
                        });
                    }
                } else {
                    state = [None; 31];
                }
                (
                    inst.at(pc).to_string(),
                    target.map(hex),
                    branch.conditional,
                    format!("{:?}", branch.kind),
                )
            }
            Err(_) => {
                state = [None; 31];
                (format!(".word 0x{word:08x}"), None, false, "Invalid".into())
            }
        };
        ops.push(Op {
            address: hex(pc),
            bytes: chunk.iter().map(|b| format!("{b:02x}")).collect(),
            text,
            target,
            conditional,
            flow,
            load: load(word, refs.iter().find(|r| r.kind == "data")),
            refs,
        });
    }
    Ok(ops)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn run(words: &[u32]) -> Analysis {
        analyze(
            &words
                .iter()
                .flat_map(|w| w.to_le_bytes())
                .collect::<Vec<_>>(),
            0x1000,
        )
        .unwrap()
    }
    #[test]
    fn traces_page_add_and_indirect_call() {
        let a = run(&[0x90000000, 0x91008000, 0xd63f0000, 0xd65f03c0]);
        assert!(a.xrefs.contains(&Xref {
            from: hex(0x1008),
            to: hex(0x1020),
            kind: "call"
        }));
        assert!(!a.truncated);
    }
    #[test]
    fn unknown_write_clears_constants() {
        let a = run(&[0x90000000, 0x8b010000, 0xd63f0000, 0xd65f03c0]);
        assert!(!a.xrefs.iter().any(|r| r.kind == "call"));
    }
    #[test]
    fn unreachable_bytes_are_not_code() {
        let a = run(&[0x14000002, 0x94000000, 0xd65f03c0]);
        assert_eq!(a.ops.len(), 2);
    }
    #[test]
    fn adr_preserves_high_address_bits() {
        let bytes = [0x10000000u32, 0xd61f0000]
            .iter()
            .flat_map(|w| w.to_le_bytes())
            .collect::<Vec<_>>();
        let a = analyze(&bytes, 0x100001000).unwrap();
        assert!(a.xrefs.contains(&Xref {
            from: hex(0x100001004),
            to: hex(0x100001000),
            kind: "jump"
        }));
    }
    #[test]
    fn conflicting_paths_do_not_produce_constant_calls() {
        // ADR x0, .; CBZ x1, +8; ADD x0, x0, #32; BLR x0; RET
        let a = run(&[0x10000000, 0xb4000041, 0x91008000, 0xd63f0000, 0xd65f03c0]);
        assert!(!a.xrefs.iter().any(|r| r.kind == "call"));
    }
    #[test]
    fn literal_load_records_data_reference() {
        let a = run(&[0x58000080, 0xd65f03c0]);
        assert!(a.xrefs.contains(&Xref {
            from: hex(0x1000),
            to: hex(0x1010),
            kind: "data"
        }));
    }
    #[test]
    fn signed_load_invalidates_previous_pointer() {
        let a = run(&[0x90000000, 0xb9800020, 0xd63f0000, 0xd65f03c0]);
        assert!(!a.xrefs.iter().any(|r| r.kind == "call"));
    }
    #[test]
    fn traces_shifted_register_add() {
        let a = run(&[0x90000000, 0xd2800401, 0x8b010000, 0xd63f0000, 0xd65f03c0]);
        assert!(a.xrefs.contains(&Xref {
            from: hex(0x100c),
            to: hex(0x1020),
            kind: "call"
        }));
    }
    #[test]
    fn linear_continues_after_return_and_traces_nonadjacent_address_pair() {
        let words = [
            0xd65f03c0u32,
            0x90000008,
            0x92401c21,
            0x91008108,
            0xf9400100,
        ];
        let bytes: Vec<_> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        let ops = linear(&bytes, 0x1000).unwrap();
        assert_eq!(ops.len(), 5);
        assert_eq!(ops[3].refs[0].to, "0x1020");
        assert_eq!(ops[4].refs[0].to, "0x1020");
    }
    #[test]
    fn traces_nonadjacent_ldr_add_with_readonly_pointer() {
        let words = [
            0x90000008u32,
            0xf9408108,
            0x92401c21,
            0x91008108,
            0xf9400100,
        ];
        let bytes: Vec<_> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        let ops = linear_with(&bytes, 0x1000, &BTreeMap::from([(0x1100, 0x5000)])).unwrap();
        assert_eq!(ops[1].load.as_ref().unwrap().address, "0x1100");
        assert_eq!(ops[3].refs[0].to, "0x5020");
        assert_eq!(ops[4].refs[0].to, "0x5020");
    }
    #[test]
    fn rejects_bad_ranges() {
        assert!(analyze(&[], 3).is_err());
        assert!(analyze(&[0; 8], u64::MAX - 3).is_err());
    }
}
