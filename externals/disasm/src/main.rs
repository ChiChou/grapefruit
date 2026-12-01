fn run() -> Result<(), String> {
    let args: Vec<_> = std::env::args().collect();
    let bytes = std::fs::read("/work/input").map_err(|e| e.to_string())?;
    let output = match args.get(1).map(String::as_str) {
        Some("headers") => serde_json::to_string(&igf_disasm::headers::parse(&bytes)?),
        Some("image") => serde_json::to_string(&igf_disasm::image::parse(&bytes)?),
        Some(mode @ ("analyze" | "linear" | "starts")) => {
            let base = args.get(2).ok_or("Missing address")?;
            let base = u64::from_str_radix(base.strip_prefix("0x").unwrap_or(base), 16)
                .map_err(|e| e.to_string())?;
            if mode == "starts" {
                serde_json::to_string(&igf_disasm::headers::starts(&bytes, base)?)
            } else if mode == "linear" {
                {
                    let raw: std::collections::BTreeMap<String, String> = serde_json::from_slice(
                        &std::fs::read("/work/pointers").unwrap_or_else(|_| b"{}".to_vec()),
                    )
                    .map_err(|e| e.to_string())?;
                    let parse = |v: &str| {
                        u64::from_str_radix(v.strip_prefix("0x").unwrap_or(v), 16)
                            .map_err(|e| e.to_string())
                    };
                    let memory = raw
                        .iter()
                        .map(|(k, v)| Ok((parse(k)?, parse(v)?)))
                        .collect::<Result<std::collections::BTreeMap<_, _>, String>>()?;
                    serde_json::to_string(&igf_disasm::linear_with(&bytes, base, &memory)?)
                }
            } else {
                serde_json::to_string(&igf_disasm::analyze(&bytes, base)?)
            }
        }
        _ => return Err("Expected image or analyze".into()),
    }
    .map_err(|e| e.to_string())?;
    println!("{output}");
    Ok(())
}
fn main() {
    if let Err(error) = run() {
        eprintln!("{error}");
        std::process::exit(1);
    }
}
