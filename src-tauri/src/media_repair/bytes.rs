pub(super) const MAX_MP4_BOX_CAP: u64 = 512 * 1024 * 1024; // 512 MiB safety cap for carved box sizing
pub(super) const PNG_SIGNATURE: [u8; 8] = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
pub(super) const PNG_IEND_CHUNK: [u8; 12] = [
    0x00, 0x00, 0x00, 0x00, b'I', b'E', b'N', b'D', 0xAE, 0x42, 0x60, 0x82,
];

pub(super) fn is_uniform_or_empty(data: &[u8]) -> bool {
    if data.is_empty() {
        return true;
    }
    let first = data[0];
    data.iter().all(|&b| b == first)
}

pub(super) fn has_nontrivial_bytes(data: &[u8], min_non_uniform: usize) -> bool {
    if data.len() < min_non_uniform {
        return false;
    }
    let mut non_zero = 0usize;
    let mut non_ff = 0usize;
    for &b in data.iter().take(65_536) {
        if b != 0x00 {
            non_zero += 1;
        }
        if b != 0xFF {
            non_ff += 1;
        }
        if non_zero >= min_non_uniform && non_ff >= min_non_uniform {
            return true;
        }
    }
    false
}

pub(super) fn read_u16_be(data: &[u8], off: usize) -> Option<u16> {
    let bytes: [u8; 2] = data.get(off..off + 2)?.try_into().ok()?;
    Some(u16::from_be_bytes(bytes))
}

pub(super) fn read_u32_be(data: &[u8], off: usize) -> Option<u32> {
    let bytes: [u8; 4] = data.get(off..off + 4)?.try_into().ok()?;
    Some(u32::from_be_bytes(bytes))
}

pub(super) fn read_u64_be(data: &[u8], off: usize) -> Option<u64> {
    let bytes: [u8; 8] = data.get(off..off + 8)?.try_into().ok()?;
    Some(u64::from_be_bytes(bytes))
}

pub(super) fn read_u16_le(data: &[u8], off: usize) -> Option<u16> {
    let bytes: [u8; 2] = data.get(off..off + 2)?.try_into().ok()?;
    Some(u16::from_le_bytes(bytes))
}

pub(super) fn read_u32_le(data: &[u8], off: usize) -> Option<u32> {
    let bytes: [u8; 4] = data.get(off..off + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

pub(super) fn read_i32_le(data: &[u8], off: usize) -> Option<i32> {
    let bytes: [u8; 4] = data.get(off..off + 4)?.try_into().ok()?;
    Some(i32::from_le_bytes(bytes))
}

// ============================================================================
// Pure-Rust IEEE 802.3 CRC-32 (used for PNG chunk verification and synthesis)
// ============================================================================

pub(super) const CRC32_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut c = i as u32;
        let mut j = 0;
        while j < 8 {
            if (c & 1) != 0 {
                c = 0xEDB8_8320 ^ (c >> 1);
            } else {
                c >>= 1;
            }
            j += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
};

pub(super) fn crc32_update(mut crc: u32, data: &[u8]) -> u32 {
    for &b in data {
        crc = CRC32_TABLE[((crc ^ u32::from(b)) & 0xFF) as usize] ^ (crc >> 8);
    }
    crc
}

pub(super) fn crc32(data: &[u8]) -> u32 {
    !crc32_update(!0u32, data)
}

pub(super) fn crc32_two(a: &[u8], b: &[u8]) -> u32 {
    let c = crc32_update(!0u32, a);
    !crc32_update(c, b)
}
