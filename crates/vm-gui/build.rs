use std::fs;
use std::path::Path;

fn main() {
    ensure_default_rgba_icon(Path::new("icons/icon.png"));
    println!("cargo:rerun-if-changed=icons/icon.png");
    tauri_build::build();
}

/// Generates a minimal valid 32x32 8-bit RGBA PNG if `icons/icon.png` is missing,
/// satisfying `tauri::generate_context!()` compile-time icon embedding.
fn ensure_default_rgba_icon(path: &Path) {
    if path.exists() {
        return;
    }
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }

    const W: u32 = 32;
    const H: u32 = 32;
    let mut raw = Vec::with_capacity((H * (1 + W * 4)) as usize);
    for y in 0..H {
        raw.push(0); // filter type 0 (None)
        for x in 0..W {
            let border = x < 2 || x >= W - 2 || y < 2 || y >= H - 2;
            if border {
                raw.extend_from_slice(&[59, 130, 246, 255]); // CAwere accent blue
            } else {
                raw.extend_from_slice(&[22, 27, 34, 255]); // CAwere dark slate
            }
        }
    }

    let mut zlib = Vec::with_capacity(raw.len() + 11);
    zlib.extend_from_slice(&[0x78, 0x01]); // zlib header (no compression)
    let len = raw.len() as u16;
    zlib.push(0x01); // BFINAL=1, BTYPE=00 (stored)
    zlib.extend_from_slice(&len.to_le_bytes());
    zlib.extend_from_slice(&(!len).to_le_bytes());
    zlib.extend_from_slice(&raw);
    zlib.extend_from_slice(&adler32(&raw).to_be_bytes());

    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&W.to_be_bytes());
    ihdr.extend_from_slice(&H.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]); // 8-bit RGBA

    let mut png = Vec::new();
    png.extend_from_slice(&[137, 80, 78, 71, 13, 10, 26, 10]);
    push_chunk(&mut png, b"IHDR", &ihdr);
    push_chunk(&mut png, b"IDAT", &zlib);
    push_chunk(&mut png, b"IEND", &[]);

    let _ = fs::write(path, png);
}

fn push_chunk(out: &mut Vec<u8>, tag: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(tag);
    out.extend_from_slice(data);
    let mut crc_buf = Vec::with_capacity(4 + data.len());
    crc_buf.extend_from_slice(tag);
    crc_buf.extend_from_slice(data);
    out.extend_from_slice(&crc32(&crc_buf).to_be_bytes());
}

fn adler32(data: &[u8]) -> u32 {
    const MOD: u32 = 65521;
    let mut a: u32 = 1;
    let mut b: u32 = 0;
    for &byte in data {
        a = (a + byte as u32) % MOD;
        b = (b + a) % MOD;
    }
    (b << 16) | a
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}
