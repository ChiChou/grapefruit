use ddc_dex::{insn::{InsnKind, Payload}, DexFile};
use serde_json::{json, Value};

pub fn analyze(dex: &DexFile, decode: bool, selected: Option<u32>) -> Value {
    let strings: Vec<_> = (0..if selected.is_none() { dex.string_count() } else { 0 }).map(|id| {
        json!({ "id": id, "value": dex.string(id as u32) })
    }).collect();
    let methods: Vec<_> = (0..if selected.is_none() { dex.method_count() } else { 0 }).map(|id| {
        let method = dex.method(id as u32);
        json!({
            "id": id, "class": dex.class_name(method.class_idx).replace('/', "."),
            "name": dex.string(method.name_idx), "descriptor": &*dex.proto_desc(method.proto_idx),
        })
    }).collect();
    let classes: Vec<_> = dex.class_defs.iter().map(|class| {
        let data = dex.class_data(class);
        let fields: Vec<_> = data.static_fields.iter().chain(&data.instance_fields).filter(|_| selected.is_none()).map(|field| {
            let value = dex.field(field.field_idx);
            json!({ "id": field.field_idx, "name": dex.string(value.name_idx),
                "type": dex.type_name(value.type_idx), "flags": field.access_flags })
        }).collect();
        let bodies: Vec<_> = data.direct_methods.iter().chain(&data.virtual_methods).filter(|method| selected.is_none_or(|offset| method.code_off.checked_add(16) == Some(offset))).map(|method| {
            let wanted = selected.is_none_or(|offset| method.code_off.checked_add(16) == Some(offset));
            let code = if !decode || !wanted || method.code_off == 0 { None } else { dex.code_at(method.code_off) };
            let instructions: Vec<_> = code.as_ref().map(|code| code.insns.iter().map(|insn| {
                let targets: Vec<u32> = match &insn.kind {
                    InsnKind::Goto { target } | InsnKind::If { target, .. } => vec![*target],
                    InsnKind::PackedSwitch { payload_pc, .. } | InsnKind::SparseSwitch { payload_pc, .. } => {
                        let relative: Vec<i32> = match code.payloads.get(payload_pc) {
                            Some(Payload::Packed { targets, .. }) => targets.clone(),
                            Some(Payload::Sparse { pairs }) => pairs.iter().map(|(_, target)| *target).collect(),
                            _ => vec![],
                        };
                        relative.into_iter().filter_map(|target| insn.pc.checked_add_signed(target)).collect()
                    }
                    _ => vec![],
                };
                let reference = match &insn.kind {
                    InsnKind::Invoke { method_idx, .. } => Some(json!({ "kind": "method", "id": method_idx })),
                    InsnKind::ConstString { str_idx, .. } => Some(json!({ "kind": "string", "id": str_idx })),
                    InsnKind::ConstClass { type_idx, .. } | InsnKind::CheckCast { type_idx, .. }
                    | InsnKind::InstanceOf { type_idx, .. } | InsnKind::NewInstance { type_idx, .. }
                    | InsnKind::NewArray { type_idx, .. } | InsnKind::FilledNewArray { type_idx, .. } =>
                        Some(json!({ "kind": "type", "id": type_idx })),
                    InsnKind::IGet { field_idx, .. } | InsnKind::IPut { field_idx, .. }
                    | InsnKind::SGet { field_idx, .. } | InsnKind::SPut { field_idx, .. } =>
                        Some(json!({ "kind": "field", "id": field_idx })),
                    _ => None,
                };
                json!({ "pc": insn.pc, "size": insn.size, "opcode": insn.op,
                    "targets": targets, "branch": insn.is_branch(),
                    "fallsThrough": !insn.is_terminator() && !matches!(insn.kind, InsnKind::Goto { .. }),
                    "text": crate::disasm::format(dex, insn), "reference": reference })
            }).collect()).unwrap_or_default();
            json!({ "id": method.method_idx, "flags": method.access_flags,
                "address": if method.code_off == 0 { None } else { method.code_off.checked_add(16) },
                "size": dex.code_insns_bytes_at(method.code_off).map(|bytes| bytes.len()),
                "registers": code.as_ref().map(|code| code.registers_size),
                "instructions": instructions })
        }).collect();
        json!({ "id": class.class_idx, "name": dex.class_name(class.class_idx).replace('/', "."),
            "superclass": dex.class_name(class.superclass_idx).replace('/', "."),
            "flags": class.access_flags, "fields": fields, "methods": bodies })
    }).collect();
    json!({ "version": dex.version, "strings": strings, "methods": methods, "classes": classes })
}
