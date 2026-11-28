use astc_decode::Footprint;
use lzfse_rust::LzfseRingDecoder;
use std::cell::RefCell;
use std::io::{self, Write};

thread_local! {
    static INPUT: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    static OUTPUT: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

struct Limit<'a> {
    buf: &'a mut Vec<u8>,
    max: usize,
}

impl Write for Limit<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let end = self.buf.len().checked_add(data.len()).ok_or_else(|| {
            io::Error::new(io::ErrorKind::OutOfMemory, "decoded image is too large")
        })?;
        if end > self.max {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "decoded data exceeds expected size",
            ));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[no_mangle]
pub extern "C" fn input_alloc(len: u32) -> u32 {
    INPUT.with(|cell| {
        let mut buf = cell.borrow_mut();
        buf.clear();
        buf.resize(len as usize, 0);
        buf.as_mut_ptr() as u32
    })
}

#[no_mangle]
pub extern "C" fn output_ptr() -> u32 {
    OUTPUT.with(|cell| cell.borrow().as_ptr() as u32)
}

#[no_mangle]
pub extern "C" fn output_len() -> u32 {
    OUTPUT.with(|cell| cell.borrow().len() as u32)
}

#[no_mangle]
pub extern "C" fn decode_lzfse(len: u32, limit: u32) -> i32 {
    INPUT.with(|input| {
        let input = input.borrow();
        let Some(data) = input.get(..len as usize) else {
            return -1;
        };
        OUTPUT.with(|output| {
            let mut output = output.borrow_mut();
            output.clear();
            if output.try_reserve_exact(limit as usize).is_err() {
                return -2;
            }
            let mut reader = data;
            let mut writer = Limit {
                buf: &mut output,
                max: limit as usize,
            };
            let mut decoder = LzfseRingDecoder::default();
            if decoder.decode(&mut reader, &mut writer).is_err() {
                return -3;
            }
            0
        })
    })
}

#[no_mangle]
pub extern "C" fn decode_astc(len: u32, width: u32, height: u32) -> i32 {
    let Some(size) = (width as usize)
        .checked_mul(height as usize)
        .and_then(|pixels| pixels.checked_mul(4))
    else {
        return -1;
    };
    INPUT.with(|input| {
        let input = input.borrow();
        let Some(data) = input.get(..len as usize) else {
            return -2;
        };
        OUTPUT.with(|output| {
            let mut output = output.borrow_mut();
            output.clear();
            if output.try_reserve_exact(size).is_err() {
                return -3;
            }
            output.resize(size, 0);
            let result = astc_decode::astc_decode(
                data,
                width,
                height,
                Footprint::ASTC_4X4,
                |x, y, color| {
                    let offset = ((y * width + x) * 4) as usize;
                    output[offset..offset + 4].copy_from_slice(&color);
                },
            );
            if result.is_err() {
                output.clear();
                return -4;
            }
            0
        })
    })
}
