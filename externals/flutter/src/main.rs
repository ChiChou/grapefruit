use serde_json::json;

fn inspect() -> Result<serde_json::Value, String> {
    let data = std::fs::read("/work/input").map_err(|e| e.to_string())?;
    let messages = dae::locale::messages(dae::locale::Lang::En);
    let platform = dae::cli::resolve_platform(&data, None, &messages)?;
    let (offsets, fallback) = dae::platform::locate_snapshots(&data, &platform)?;
    let (profile, detection) =
        dae::profile::detect::detect_sdk(&data, offsets.0 as usize, offsets.1 as usize)
            .ok_or("Unsupported Dart snapshot version")?;
    let analyzer = dae::Analyzer::new_located(&data, profile, &platform, offsets, fallback)?;
    let functions: Vec<_> = analyzer
        .build_functions(true)
        .into_iter()
        .flat_map(|(_, classes)| classes)
        .flat_map(|(_, functions)| functions)
        .filter_map(|f| {
            let (offset, size) = analyzer.code_range(f.idx)?;
            let offset = offset.checked_add(analyzer.slice_off)?;
            if offset.checked_add(size)? > data.len() as u64 {
                return None;
            }
            Some(json!({ "offset": offset, "name": f.mangled,
                "library": f.lib, "class": f.cls, "size": size }))
        })
        .collect();
    let strings: Vec<_> = analyzer
        .vm
        .strings
        .iter()
        .chain(analyzer.iso.strings.iter())
        .filter_map(|(id, value)| {
            value
                .as_ref()
                .map(|value| json!({ "id": id, "value": value }))
        })
        .collect();
    let fields: Vec<_> = analyzer
        .field_rows()
        .into_iter()
        .map(|f| {
            json!({
                "class": f.class, "name": f.name, "offset": f.off, "source": f.source,
            })
        })
        .collect();
    let fingerprint = analyzer
        .fingerprint
        .as_ref()
        .map(|f| json!({ "hash": f.version_hash, "features": f.features, "kind": f.kind }));
    let pool: Vec<_> = analyzer
        .iso
        .objectpool_entries
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .enumerate()
        .map(|(i, entry)| {
            let mut description = String::new();
            let kind = dae::export::ppobjs::pp_describe(&analyzer, &mut description, entry);
            json!({ "index": i, "offset": dae::export::ppobjs::pp_offset(i), "kind": kind,
            "value": entry.value.map(|v| v.to_string()), "description": description })
        })
        .collect();
    Ok(
        json!({ "functions": functions, "classes": analyzer.cname_by_cid,
        "strings": strings, "fields": fields, "pool": pool, "fingerprint": fingerprint,
        "warnings": analyzer.warnings, "exactVersion": detection.hash_hit }),
    )
}

fn main() {
    match inspect() {
        Ok(value) => println!("{value}"),
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(1);
        }
    }
}
