use super::{State, trace};
use exarmo_aarch64::{BranchKind, decode_word};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

// State is kept at block entries, not at every instruction. Joins retain only
// constants agreed on by every predecessor; reprocessing replaces stale refs.
pub fn scan(bytes: &[u8], base: u64, roots: &[u64]) -> Result<Vec<(u64, u64, u8)>, String> {
    if base % 4 != 0 || bytes.len() < 4 || bytes.len() > 256 * 1024 * 1024 {
        return Err("Invalid ARM64 scan range".into());
    }
    let end = base
        .checked_add((bytes.len() / 4 * 4) as u64)
        .ok_or("Address overflow")?;
    let inside = |pc: u64| pc >= base && pc < end && (pc - base) % 4 == 0;
    let mut leaders = BTreeSet::from([base]);
    let mut seeds = BTreeSet::from([base]);
    for &root in roots.iter().filter(|&&pc| inside(pc)) {
        leaders.insert(root);
        seeds.insert(root);
    }
    for (i, chunk) in bytes.chunks_exact(4).enumerate() {
        let pc = base + i as u64 * 4;
        let word = u32::from_le_bytes(chunk.try_into().unwrap());
        match decode_word(word) {
            Ok(inst) => {
                let branch = inst.at(pc).branch();
                if branch.kind != BranchKind::None {
                    if pc + 4 < end {
                        leaders.insert(pc + 4);
                    }
                    if let Some(to) = branch.target.filter(|&to| inside(to)) {
                        leaders.insert(to);
                        if branch.kind == BranchKind::DirectCall {
                            seeds.insert(to);
                        }
                    }
                }
            }
            Err(_) => {
                if pc + 4 < end {
                    leaders.insert(pc + 4);
                }
            }
        }
    }
    let mut states = BTreeMap::<u64, State>::new();
    let mut queue = VecDeque::new();
    for root in seeds {
        states.insert(root, [None; 31]);
        queue.push_back(root);
    }
    let mut refs = BTreeMap::new();
    let memory = BTreeMap::new();
    let mut unvisited = leaders.iter();
    loop {
        while let Some(start) = queue.pop_front() {
            let stop = leaders.range((start + 1)..).next().copied().unwrap_or(end);
            let mut state = states[&start];
            let mut found = BTreeSet::new();
            let mut successors = Vec::new();
            let mut pc = start;
            while pc < stop {
                let offset = (pc - base) as usize;
                let word = u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap());
                let Ok(inst) = decode_word(word) else {
                    break;
                };
                let branch = inst.at(pc).branch();
                let target = branch.target.or_else(|| {
                    if matches!(branch.kind, BranchKind::Indirect | BranchKind::IndirectCall) {
                        state.get(((word >> 5) & 31) as usize).copied().flatten()
                    } else {
                        None
                    }
                });
                if let Some(to) = target {
                    found.insert((
                        pc,
                        to,
                        if matches!(
                            branch.kind,
                            BranchKind::DirectCall | BranchKind::IndirectCall
                        ) {
                            1
                        } else {
                            2
                        },
                    ));
                }
                match branch.kind {
                    BranchKind::None => {
                        if let Some(to) = trace(word, pc, &mut state, &memory) {
                            found.insert((pc, to, 0));
                        }
                        if pc + 4 == stop {
                            successors.push(pc + 4);
                        }
                    }
                    BranchKind::Direct | BranchKind::Indirect => {
                        // Unknown indirect destinations are references only: they
                        // may land inside a block whose entry state is unrelated.
                        if let Some(to) = target.filter(|to| leaders.contains(to)) {
                            successors.push(to);
                        }
                        if branch.conditional {
                            successors.push(pc + 4);
                        }
                    }
                    BranchKind::DirectCall | BranchKind::IndirectCall => {
                        // AAPCS64: x19-x29 survive a call, x0-x18 and LR do not.
                        state[..19].fill(None);
                        state[30] = None;
                        successors.push(pc + 4);
                    }
                    BranchKind::SystemCall => {
                        state = [None; 31];
                        successors.push(pc + 4);
                    }
                    _ => {}
                }
                pc += 4;
            }
            refs.insert(start, found);
            for next in successors.into_iter().filter(|&pc| inside(pc)) {
                let changed = match states.get_mut(&next) {
                    None => {
                        states.insert(next, state);
                        true
                    }
                    Some(old) => {
                        let mut changed = false;
                        for i in 0..31 {
                            if old[i].is_some() && old[i] != state[i] {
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
        // Scan even stripped/unreachable code, with unknown incoming registers.
        let Some(&next) = unvisited.find(|pc| !states.contains_key(pc)) else {
            break;
        };
        states.insert(next, [None; 31]);
        queue.push_back(next);
    }
    Ok(refs.into_values().flatten().collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn refs(words: &[u32]) -> Vec<(u64, u64, u8)> {
        scan(
            &words
                .iter()
                .flat_map(|w| w.to_le_bytes())
                .collect::<Vec<_>>(),
            0x1000,
            &[],
        )
        .unwrap()
    }
    #[test]
    fn separated_page_load_and_call() {
        let result = refs(&[
            0x90000008, 0xd503201f, 0x91008108, 0xf9400100, 0x94000004, 0xd65f03c0,
        ]);
        assert!(result.contains(&(0x1008, 0x1020, 0)));
        assert!(result.contains(&(0x100c, 0x1020, 0)));
        assert!(result.contains(&(0x1010, 0x1020, 1)));
    }
    #[test]
    fn joins_discard_conflicting_pages_and_retract_early_refs() {
        // ADRP x8; CBZ w0, +12; ADRP x8, next page; B +8; NOP; LDR x0,[x8]
        let result = refs(&[
            0x90000008, 0x34000060, 0xb0000008, 0x14000002, 0xd503201f, 0xf9400100, 0xd65f03c0,
        ]);
        assert!(!result.iter().any(|r| r.0 == 0x1014 && r.2 == 0));
    }
    #[test]
    fn preserves_agreed_state_through_branches_and_loops() {
        let result = refs(&[
            0x90000008, 0x34000040, 0xd503201f, 0xf9400100, 0x35ffffa0, 0xd65f03c0,
        ]);
        assert!(result.contains(&(0x100c, 0x1000, 0)));
    }
    #[test]
    fn call_clobbers_volatile_but_preserves_saved_registers() {
        let result = refs(&[
            0x90000008, 0x90000013, 0x94000100, 0xf9400100, 0xf9400261, 0xd65f03c0,
        ]);
        assert!(!result.iter().any(|r| r.0 == 0x100c && r.2 == 0));
        assert!(result.contains(&(0x1010, 0x1000, 0)));
    }
    #[test]
    fn scans_after_returns_without_inheriting_registers() {
        let result = refs(&[0x90000008, 0xd65f03c0, 0xf9400100, 0x94000100]);
        assert!(!result.iter().any(|r| r.0 == 0x1008 && r.2 == 0));
        assert!(result.iter().any(|r| r.0 == 0x100c && r.2 == 1));
    }
    #[test]
    fn resolves_arm64e_authenticated_call_register() {
        let result = refs(&[0x90000000, 0x91008000, 0xd73f0801, 0xd65f0bff]);
        assert!(result.contains(&(0x1008, 0x1020, 1)));
    }
    #[test]
    fn known_function_boundary_does_not_inherit_registers() {
        let bytes: Vec<u8> = [0x90000008u32, 0xf9400100, 0xd65f03c0]
            .iter()
            .flat_map(|w| w.to_le_bytes())
            .collect();
        let result = scan(&bytes, 0x1000, &[0x1004]).unwrap();
        assert!(!result.iter().any(|r| r.0 == 0x1004 && r.2 == 0));
    }
}
