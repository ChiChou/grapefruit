use crate::hex;
use object::{Object, ObjectSection, ObjectSegment, ObjectSymbol};
use serde::Serialize;

#[derive(Debug, Serialize)]
pub struct Region {
    pub name: String,
    pub address: String,
    pub size: String,
    pub offset: u64,
    pub file_size: u64,
}

#[derive(Debug, Serialize)]
pub struct Symbol {
    pub name: String,
    pub address: String,
    pub size: String,
    pub function: bool,
}

#[derive(Debug, Serialize)]
pub struct Image {
    pub format: String,
    pub entry: String,
    pub segments: Vec<Region>,
    pub sections: Vec<Region>,
    pub symbols: Vec<Symbol>,
}

/// Parses an executable directly from its bytes, without temporary files or r2.
/// File offsets and virtual addresses remain separate (including zero-fill).
pub fn parse(bytes: &[u8]) -> Result<Image, String> {
    let file = object::File::parse(bytes).map_err(|e| e.to_string())?;
    if file.architecture() != object::Architecture::Aarch64 || !file.is_little_endian() {
        return Err("Only little-endian ARM64 executables are supported".into());
    }
    let segments = file
        .segments()
        .map(|s| {
            let (offset, file_size) = s.file_range();
            Region {
                name: s.name().ok().flatten().unwrap_or("").into(),
                address: hex(s.address()),
                size: hex(s.size()),
                offset,
                file_size,
            }
        })
        .collect();
    let sections = file
        .sections()
        .map(|s| {
            let (offset, file_size) = s.file_range().unwrap_or((0, 0));
            Region {
                name: s.name().unwrap_or("").into(),
                address: hex(s.address()),
                size: hex(s.size()),
                offset,
                file_size,
            }
        })
        .collect();
    let mut symbols: Vec<_> = file
        .symbols()
        .chain(file.dynamic_symbols())
        .filter(|s| s.is_definition())
        .map(|s| Symbol {
            name: s.name().unwrap_or("").into(),
            address: hex(s.address()),
            size: hex(s.size()),
            function: s.kind() == object::SymbolKind::Text,
        })
        .collect();
    symbols.sort_by(|a, b| (&a.address, &a.name).cmp(&(&b.address, &b.name)));
    symbols.dedup_by(|a, b| a.address == b.address && a.name == b.name);
    Ok(Image {
        format: format!("{:?}", file.format()),
        entry: hex(file.entry()),
        segments,
        sections,
        symbols,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_truncated_images() {
        for bytes in [b"\x7fELF".as_slice(), b"MZ", b"\xcf\xfa\xed\xfe", b""] {
            assert!(parse(bytes).is_err());
        }
    }
}
