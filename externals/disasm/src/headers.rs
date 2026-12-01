//! Headers from a loaded image: offsets describe the file, addresses describe
//! its preferred layout. No section contents or on-disk symbol table is required.
use crate::{hex, image::Region};
use serde::Serialize;

#[derive(Debug, Serialize)]
pub struct Headers {
    pub format: &'static str,
    pub base: String,
    pub identity: Option<String>,
    pub segments: Vec<Region>,
    pub sections: Vec<Region>,
    pub functions: Option<Table>,
}
#[derive(Debug, Serialize)]
pub struct Table {
    pub offset: u64,
    pub size: u64,
}

struct Bytes<'a>(&'a [u8]);
impl Bytes<'_> {
    fn slice(&self, at: usize, len: usize) -> Result<&[u8], String> {
        self.0
            .get(at..at.checked_add(len).ok_or("Header overflow")?)
            .ok_or("Truncated image headers".into())
    }
    fn u16(&self, at: usize) -> Result<u16, String> {
        Ok(u16::from_le_bytes(self.slice(at, 2)?.try_into().unwrap()))
    }
    fn u32(&self, at: usize) -> Result<u32, String> {
        Ok(u32::from_le_bytes(self.slice(at, 4)?.try_into().unwrap()))
    }
    fn u64(&self, at: usize) -> Result<u64, String> {
        Ok(u64::from_le_bytes(self.slice(at, 8)?.try_into().unwrap()))
    }
    fn name(&self, at: usize, len: usize) -> Result<String, String> {
        let bytes = self.slice(at, len)?;
        Ok(
            String::from_utf8_lossy(&bytes[..bytes.iter().position(|b| *b == 0).unwrap_or(len)])
                .into(),
        )
    }
}

pub fn parse(bytes: &[u8]) -> Result<Headers, String> {
    if bytes.len() > 1024 * 1024 {
        return Err("Image headers exceed 1 MiB".into());
    }
    let b = Bytes(bytes);
    match b.u32(0)? {
        0xfeedfacf => macho(&b),
        0x464c457f => elf(&b),
        value if value & 0xffff == 0x5a4d => pe(&b),
        _ => Err("Unsupported executable header".into()),
    }
}
fn macho(b: &Bytes) -> Result<Headers, String> {
    if b.u32(4)? != 0x100000c {
        return Err("Only ARM64 Mach-O images are supported".into());
    }
    let count = b.u32(16)? as usize;
    let size = b.u32(20)? as usize;
    b.slice(32, size)?;
    if count > size / 8 {
        return Err("Invalid Mach-O load command count".into());
    }
    let mut result = Headers {
        format: "Mach-O",
        base: hex(0),
        identity: None,
        segments: vec![],
        sections: vec![],
        functions: None,
    };
    let mut cursor = 32;
    for _ in 0..count {
        let cmd = b.u32(cursor)?;
        let len = b.u32(cursor + 4)? as usize;
        if len < 8 || len % 8 != 0 || cursor.checked_add(len).is_none_or(|end| end > 32 + size) {
            return Err("Invalid Mach-O load command size".into());
        }
        if cmd == 0x19 {
            if len < 72 {
                return Err("Truncated Mach-O segment".into());
            }
            let address = b.u64(cursor + 24)?;
            let offset = b.u64(cursor + 40)?;
            let file_size = b.u64(cursor + 48)?;
            let nsects = b.u32(cursor + 64)? as usize;
            if nsects > (len - 72) / 80 {
                return Err("Invalid Mach-O section count".into());
            }
            if (offset == 0 && file_size > 0) || b.name(cursor + 8, 16)? == "__TEXT" {
                result.base = hex(address);
            }
            result.segments.push(Region {
                name: b.name(cursor + 8, 16)?,
                address: hex(address),
                size: hex(b.u64(cursor + 32)?),
                offset,
                file_size,
            });
            for i in 0..nsects {
                let at = cursor + 72 + i * 80;
                let size = b.u64(at + 40)?;
                let kind = b.u32(at + 64)? & 0xff;
                result.sections.push(Region {
                    name: b.name(at, 16)?,
                    address: hex(b.u64(at + 32)?),
                    size: hex(size),
                    offset: b.u32(at + 48)? as u64,
                    file_size: if [1, 0xc, 0x12].contains(&kind) {
                        0
                    } else {
                        size
                    },
                });
            }
        } else if cmd == 0x26 {
            if len < 16 {
                return Err("Truncated function-starts command".into());
            }
            result.functions = Some(Table {
                offset: b.u32(cursor + 8)? as u64,
                size: b.u32(cursor + 12)? as u64,
            });
        } else if cmd == 0x1b {
            if len < 24 {
                return Err("Truncated Mach-O UUID".into());
            }
            result.identity = Some(
                b.slice(cursor + 8, 16)?
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect(),
            );
        }
        cursor += len;
    }
    if cursor != 32 + size {
        return Err("Mach-O load command size mismatch".into());
    }
    Ok(result)
}
fn elf(b: &Bytes) -> Result<Headers, String> {
    if b.slice(4, 3)? != [2, 1, 1] || b.u16(18)? != 183 {
        return Err("Only little-endian ELF64 ARM64 images are supported".into());
    }
    let offset = usize::try_from(b.u64(32)?).map_err(|_| "ELF program header offset overflow")?;
    let stride = b.u16(54)? as usize;
    let count = b.u16(56)? as usize;
    if stride < 56 || count == 0xffff {
        return Err("Unsupported ELF program header table".into());
    }
    b.slice(
        offset,
        count.checked_mul(stride).ok_or("ELF header overflow")?,
    )?;
    let mut result = Headers {
        format: "ELF",
        base: hex(0),
        identity: None,
        segments: vec![],
        sections: vec![],
        functions: None,
    };
    let mut preferred = None;
    for i in 0..count {
        let at = offset + i * stride;
        if b.u32(at)? != 1 {
            continue;
        }
        let address = b.u64(at + 16)?;
        let file_offset = b.u64(at + 8)?;
        let file_size = b.u64(at + 32)?;
        let size = b.u64(at + 40)?;
        if file_size > size {
            return Err("ELF file size exceeds memory size".into());
        }
        if file_offset == 0 {
            preferred = Some(address);
        }
        result.segments.push(Region {
            name: format!("LOAD{i}"),
            address: hex(address),
            size: hex(size),
            offset: file_offset,
            file_size,
        });
    }
    result.base = hex(preferred.ok_or("ELF headers have no load mapping")?);
    Ok(result)
}
fn pe(b: &Bytes) -> Result<Headers, String> {
    let pe = b.u32(0x3c)? as usize;
    if b.u32(pe)? != 0x4550 || b.u16(pe + 4)? != 0xaa64 {
        return Err("Only ARM64 PE images are supported".into());
    }
    let count = b.u16(pe + 6)? as usize;
    let opt_size = b.u16(pe + 20)? as usize;
    let opt = pe + 24;
    b.slice(opt, opt_size)?;
    if opt_size < 112 || b.u16(opt)? != 0x20b {
        return Err("Invalid PE32+ optional header".into());
    }
    let base = b.u64(opt + 24)?;
    let mut result = Headers {
        format: "PE",
        base: hex(base),
        identity: None,
        segments: vec![],
        sections: vec![],
        functions: None,
    };
    let start = opt + opt_size;
    b.slice(start, count * 40)?;
    for i in 0..count {
        let at = start + i * 40;
        let address = base
            .checked_add(b.u32(at + 12)? as u64)
            .ok_or("PE address overflow")?;
        result.sections.push(Region {
            name: b.name(at, 8)?,
            address: hex(address),
            size: hex(b.u32(at + 8)? as u64),
            offset: b.u32(at + 20)? as u64,
            file_size: b.u32(at + 16)? as u64,
        });
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn u32(b: &mut [u8], at: usize, value: u32) {
        b[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }
    fn u64(b: &mut [u8], at: usize, value: u64) {
        b[at..at + 8].copy_from_slice(&value.to_le_bytes());
    }
    #[test]
    fn macho_loaded_headers_do_not_need_file_contents() {
        let mut b = vec![0; 128];
        u32(&mut b, 0, 0xfeedfacf);
        u32(&mut b, 4, 0x100000c);
        u32(&mut b, 16, 2);
        u32(&mut b, 20, 96);
        u32(&mut b, 32, 0x19);
        u32(&mut b, 36, 72);
        u64(&mut b, 56, 0x100000000);
        u64(&mut b, 64, 0x8000);
        u64(&mut b, 80, 0x8000);
        u32(&mut b, 104, 0x1b);
        u32(&mut b, 108, 24);
        let h = parse(&b).unwrap();
        assert_eq!(h.base, "0x100000000");
        assert_eq!(h.segments[0].file_size, 0x8000);
        assert!(h.identity.is_some());
        u32(&mut b, 36, 0);
        assert!(parse(&b).is_err());
    }
    #[test]
    fn elf_does_not_read_unmapped_section_table() {
        let mut b = vec![0; 120];
        b[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        b[18] = 183;
        u64(&mut b, 32, 64);
        u64(&mut b, 40, 0x200000);
        b[54] = 56;
        b[56] = 1;
        u32(&mut b, 64, 1);
        u64(&mut b, 80, 0x400000);
        u64(&mut b, 96, 0x8000);
        u64(&mut b, 104, 0x9000);
        let h = parse(&b).unwrap();
        assert_eq!(h.base, "0x400000");
        assert_eq!(h.segments.len(), 1);
        b[18] = 62;
        assert!(parse(&b).is_err());
    }
    #[test]
    fn pe_keeps_rvas_separate_from_file_offsets() {
        let mut b = vec![0; 240];
        b[..2].copy_from_slice(b"MZ");
        u32(&mut b, 60, 64);
        u32(&mut b, 64, 0x4550);
        b[68..70].copy_from_slice(&0xaa64u16.to_le_bytes());
        b[70] = 1;
        b[84] = 112;
        b[88..90].copy_from_slice(&0x20bu16.to_le_bytes());
        u64(&mut b, 112, 0x140000000);
        u32(&mut b, 208, 0x1000);
        u32(&mut b, 212, 0x2000);
        u32(&mut b, 216, 512);
        u32(&mut b, 220, 1024);
        let h = parse(&b).unwrap();
        assert_eq!(h.sections[0].address, "0x140002000");
        assert_eq!(h.sections[0].offset, 1024);
        assert!(parse(&b[..230]).is_err());
    }
    #[test]
    fn short_buffers_never_panic() {
        for length in 0..64 {
            assert!(parse(&vec![0; length]).is_err());
        }
    }
}

pub fn starts(bytes: &[u8], base: u64) -> Result<Vec<String>, String> {
    let mut result = Vec::new();
    let mut address = base;
    let mut delta = 0u64;
    let mut shift = 0;
    for &byte in bytes {
        if shift >= 64 || (shift == 63 && byte & 127 > 1) {
            return Err("Function-start delta overflow".into());
        }
        delta |= ((byte & 127) as u64) << shift;
        if byte & 128 != 0 {
            shift += 7;
            continue;
        }
        if delta == 0 {
            return Ok(result);
        }
        address = address
            .checked_add(delta)
            .ok_or("Function address overflow")?;
        if address % 4 != 0 {
            return Err("Unaligned ARM64 function start".into());
        }
        result.push(hex(address));
        delta = 0;
        shift = 0;
    }
    Err("Truncated function-start table".into())
}
