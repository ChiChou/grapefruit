use ddc_dex::{insn::{Insn, InsnKind, UnArith}, DexFile};

fn ty(value: char) -> &'static str {
    match value { 'J' => "long", 'F' => "float", 'D' => "double", 'B' => "byte", 'C' => "char", 'S' => "short", 'Z' => "boolean", _ => "int" }
}
fn regs(values: &[u16]) -> String {
    format!("{{{}}}", values.iter().map(|reg| format!("v{reg}")).collect::<Vec<_>>().join(", "))
}
fn field(dex: &DexFile, id: u32) -> String {
    let field = dex.field(id);
    format!("{}->{}:{}", dex.type_name(field.class_idx), dex.string(field.name_idx), dex.type_name(field.type_idx))
}
fn method(dex: &DexFile, id: u32) -> String {
    let method = dex.method(id);
    format!("{}->{}{}", dex.type_name(method.class_idx), dex.string(method.name_idx), dex.proto_desc(method.proto_idx))
}
fn suffix(op: u8, base: u8) -> &'static str {
    match op - base { 1 => "-wide", 2 => "-object", 3 => "-boolean", 4 => "-byte", 5 => "-char", 6 => "-short", _ => "" }
}

pub fn format(dex: &DexFile, insn: &Insn) -> String {
    use InsnKind::*;
    let op = insn.op;
    match &insn.kind {
        Nop => "nop".into(),
        Move { dst, src } => {
            let name = match op { 1..=3 => "move", 4..=6 => "move-wide", _ => "move-object" };
            let width = match (op - 1) % 3 { 1 => "/from16", 2 => "/16", _ => "" };
            format!("{name}{width} v{dst}, v{src}")
        }
        MoveResult { dst } => format!("{} v{dst}", match op { 0x0b => "move-result-wide", 0x0c => "move-result-object", _ => "move-result" }),
        MoveException { dst } => format!("move-exception v{dst}"),
        ReturnVoid => "return-void".into(),
        Return { src } => format!("{} v{src}", match op { 0x10 => "return-wide", 0x11 => "return-object", _ => "return" }),
        Const { dst, val, .. } => format!("{} v{dst}, {val}", match op { 0x12 => "const/4", 0x13 => "const/16", 0x14 => "const", 0x15 => "const/high16", 0x16 => "const-wide/16", 0x17 => "const-wide/32", 0x18 => "const-wide", _ => "const-wide/high16" }),
        ConstClass { dst, type_idx } => format!("const-class v{dst}, {}", dex.type_name(*type_idx)),
        ConstString { dst, str_idx } => format!("const-string{} v{dst}, {}", if op == 0x1b { "/jumbo" } else { "" }, serde_json::to_string(dex.string(*str_idx)).unwrap()),
        MonitorEnter { reg } => format!("monitor-enter v{reg}"),
        MonitorExit { reg } => format!("monitor-exit v{reg}"),
        CheckCast { reg, type_idx } => format!("check-cast v{reg}, {}", dex.type_name(*type_idx)),
        InstanceOf { dst, src, type_idx } => format!("instance-of v{dst}, v{src}, {}", dex.type_name(*type_idx)),
        ArrayLength { dst, src } => format!("array-length v{dst}, v{src}"),
        NewInstance { dst, type_idx } => format!("new-instance v{dst}, {}", dex.type_name(*type_idx)),
        NewArray { dst, size, type_idx } => format!("new-array v{dst}, v{size}, {}", dex.type_name(*type_idx)),
        FilledNewArray { regs: values, type_idx } => format!("filled-new-array{} {}, {}", if op == 0x25 { "/range" } else { "" }, regs(values), dex.type_name(*type_idx)),
        FillArrayData { reg, payload_pc } => format!("fill-array-data v{reg}, :{payload_pc:04x}"),
        Throw { reg } => format!("throw v{reg}"),
        Goto { target } => format!("goto{} :{target:04x}", match op { 0x29 => "/16", 0x2a => "/32", _ => "" }),
        PackedSwitch { reg, payload_pc } => format!("packed-switch v{reg}, :{payload_pc:04x}"),
        SparseSwitch { reg, payload_pc } => format!("sparse-switch v{reg}, :{payload_pc:04x}"),
        Cmp { dst, a, b, .. } => format!("{} v{dst}, v{a}, v{b}", match op { 0x2d => "cmpl-float", 0x2e => "cmpg-float", 0x2f => "cmpl-double", 0x30 => "cmpg-double", _ => "cmp-long" }),
        If { op, a, b, z, target } => {
            let name = format!("{op:?}").to_lowercase();
            if *z { format!("if-{name}z v{a}, :{target:04x}") } else { format!("if-{name} v{a}, v{b}, :{target:04x}") }
        }
        AGet { dst, array, index, .. } => format!("aget{} v{dst}, v{array}, v{index}", suffix(op, 0x44)),
        APut { value, array, index, .. } => format!("aput{} v{value}, v{array}, v{index}", suffix(op, 0x4b)),
        IGet { dst, obj, field_idx } => format!("iget{} v{dst}, v{obj}, {}", suffix(op, 0x52), field(dex, *field_idx)),
        IPut { value, obj, field_idx } => format!("iput{} v{value}, v{obj}, {}", suffix(op, 0x59), field(dex, *field_idx)),
        SGet { dst, field_idx } => format!("sget{} v{dst}, {}", suffix(op, 0x60), field(dex, *field_idx)),
        SPut { value, field_idx } => format!("sput{} v{value}, {}", suffix(op, 0x67), field(dex, *field_idx)),
        Invoke { kind, regs: values, method_idx } => format!("invoke-{}{} {}, {}", format!("{kind:?}").to_lowercase(), if (0x74..=0x78).contains(&op) || op == 0xfb { "/range" } else { "" }, regs(values), method(dex, *method_idx)),
        Un { dst, src, op, from, to } => match op {
            UnArith::Conv => format!("{}-to-{} v{dst}, v{src}", ty(*from), ty(*to)),
            _ => format!("{}-{} v{dst}, v{src}", format!("{op:?}").to_lowercase(), ty(*from)),
        },
        Bin { op: operation, dst, a, b, ty: kind } => {
            let name = format!("{operation:?}").to_lowercase();
            if (0xb0..=0xcf).contains(&op) { format!("{name}-{}/2addr v{dst}, v{b}", ty(*kind)) }
            else { format!("{name}-{} v{dst}, v{a}, v{b}", ty(*kind)) }
        }
        BinLit { op: operation, dst, a, lit, rsub } => {
            let name = if *rsub { "rsub".into() } else { format!("{operation:?}").to_lowercase() };
            let width = if op >= 0xd8 { "/lit8" } else if *rsub { "" } else { "/lit16" };
            format!("{name}-int{width} v{dst}, v{a}, {lit}")
        }
        ConstMethodHandle { dst, handle_idx } => format!("const-method-handle v{dst}, method_handle@{handle_idx}"),
        ConstMethodType { dst, proto_idx } => format!("const-method-type v{dst}, {}", dex.proto_desc(*proto_idx)),
        InvokeCustom { call_site_idx, regs: values } => format!("invoke-custom{} {}, call_site@{call_site_idx}", if op == 0xfd { "/range" } else { "" }, regs(values)),
        Unknown => format!(".unknown 0x{op:02x}"),
    }
}
