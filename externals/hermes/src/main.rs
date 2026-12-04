use hbc_decomp::OperandType;
use hbc_decomp::{DecompileOptionsV2, Decompiler, DisasmOptions, disassemble_function};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

fn run() -> Result<Value, String> {
    let data = std::fs::read("/work/input").map_err(|e| e.to_string())?;
    let engine = Decompiler::new(&data).map_err(|e| e.to_string())?;
    let args: Vec<_> = std::env::args().collect();
    let operation = args.get(1).map(String::as_str).unwrap_or("inspect");
    if operation == "modules" {
        if !engine.file.strings.iter().any(|s| s.value == "__d") {
            return Ok(json!([]));
        }
        let options = DecompileOptionsV2 {
            resolve_strings: true,
            ..Default::default()
        };
        let statements = hbc_decomp::generate_ir(
            &engine.file,
            &engine.format,
            engine.file.header.global_code_index,
            &options,
            None,
            false,
        )
        .map_err(|e| e.to_string())?;
        let counts = engine
            .file
            .function_headers
            .iter()
            .map(|f| (f.function_id(), f.param_count().saturating_sub(1)))
            .collect();
        let mut registry = hbc_decomp::MetroRegistry::new();
        registry.analyze_statements_with_params(&statements, &counts);
        let mut functions = BTreeMap::new();
        for module in registry.modules.values() {
            let mut statements = hbc_decomp::generate_ir(
                &engine.file,
                &engine.format,
                module.function_id,
                &options,
                None,
                false,
            )
            .map_err(|e| e.to_string())?;
            hbc_decomp::transforms::exports::rename_param_registers(
                &mut statements,
                &module.roles.param_names(),
            );
            functions.insert(module.function_id, statements);
        }
        for module in registry.modules.values_mut() {
            hbc_decomp::analysis::metro::exports::ExportAnalyzer::analyze(module, &functions);
        }
        return Ok(json!(registry.modules.values().collect::<Vec<_>>()));
    }
    if operation == "inspect" {
        let file = &engine.file;
        let h = &file.header;
        let functions:Vec<_>=file.function_headers.iter().map(|f|json!({"id":f.function_id(),"offset":f.offset(),"size":f.bytecode_size_in_bytes(),"paramCount":f.param_count(),"name":file.strings.get(f.function_name() as usize).map(|s|s.value.as_str()).unwrap_or("")})).collect();
        let strings:Vec<_>=file.strings.iter().enumerate().map(|(i,s)|json!({"index":i,"value":s.value,"kind":if s.is_identifier {"identifier"} else {"string"}})).collect();
        let mut string_refs: BTreeMap<u32, BTreeSet<u32>> = BTreeMap::new();
        let mut function_refs: BTreeMap<u32, BTreeSet<u32>> = BTreeMap::new();
        for f in &file.function_headers {
            for insn in file
                .decode_function_instructions(&engine.format, f.function_id())
                .map_err(|e| e.to_string())?
            {
                let def = &engine.format.definitions[insn.opcode as usize];
                for operand in &insn.operands {
                    if matches!(
                        operand.ty,
                        OperandType::UInt8S | OperandType::UInt16S | OperandType::UInt32S
                    ) {
                        if let Some(id) = operand.value.as_u32() {
                            string_refs.entry(id).or_default().insert(f.function_id());
                        }
                    }
                }
                if def.name.starts_with("CreateClosure")
                    || def.name.starts_with("CreateAsyncClosure")
                    || def.name.starts_with("CreateGeneratorClosure")
                    || def.name.starts_with("CallDirect")
                {
                    if let Some(id) = insn.operands.last().and_then(|op| op.value.as_u32()) {
                        if (id as usize) < file.function_headers.len() {
                            function_refs.entry(id).or_default().insert(f.function_id());
                        }
                    }
                }
            }
        }
        return Ok(
            json!({"xrefs":{"strings":string_refs,"functions":function_refs},"info":{"format":"Hermes","version":h.version,"globalCodeIndex":h.global_code_index,"functionCount":h.function_count,"stringCount":h.string_count,"fileLength":h.file_length},"functions":functions,"strings":strings}),
        );
    }
    let id = args
        .get(2)
        .ok_or("Missing function ID")?
        .parse::<u32>()
        .map_err(|_| "Invalid function ID")?;
    if id as usize >= engine.file.function_headers.len() {
        return Err("Function ID outside the bundle".into());
    }
    if operation == "instructions" {
        let base = engine.file.function_headers[id as usize].offset();
        let instructions = engine
            .file
            .decode_function_instructions(&engine.format, id)
            .map_err(|e| e.to_string())?;
        let rows:Vec<_>=instructions.iter().map(|insn| {
            let def=&engine.format.definitions[insn.opcode as usize];
            let operands:Vec<_>=insn.operands.iter().map(|op| {
                let value=match op.value { hbc_decomp::OperandValue::F64(v)=>json!(v), _=>op.value.as_i32().map(|v|json!(v)).unwrap_or_else(||json!(op.value.as_u32())) };
                json!({"kind":format!("{:?}",op.ty),"value":value})
            }).collect();
            json!({"address":base+insn.offset,"offset":insn.offset,"size":insn.length,"name":def.name,"jump":def.is_jump,"operands":operands})
        }).collect();
        return Ok(json!(rows));
    }
    let text = match operation {
        "disassemble" => {
            disassemble_function(&engine.file, &engine.format, id, &DisasmOptions::default())
        }
        "decompile" => engine.decompile_function(id, &DecompileOptionsV2::optimized()),
        _ => return Err("Unknown operation".into()),
    }
    .map_err(|e| e.to_string())?;
    Ok(json!(text))
}

fn main() {
    match run() {
        Ok(result) => println!("{result}"),
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(1);
        }
    }
}
