//! A minimal zip writer for tests: every entry stored, with its real size and checksum.

/// A zip archive holding `entries` uncompressed.
pub fn stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut directory = Vec::new();
    for (name, data) in entries {
        let mut checksum = flate2::Crc::new();
        checksum.update(data);
        let size = u32::try_from(data.len()).expect("size fits").to_le_bytes();
        let name_len = u16::try_from(name.len()).expect("name fits").to_le_bytes();
        let offset = u32::try_from(out.len()).expect("offset fits").to_le_bytes();
        // Version, flags, method, time and date, then checksum, sizes and lengths.
        let mut shared = vec![20, 0];
        shared.extend_from_slice(&[0; 8]);
        shared.extend_from_slice(&checksum.sum().to_le_bytes());
        shared.extend_from_slice(&size);
        shared.extend_from_slice(&size);
        shared.extend_from_slice(&name_len);
        shared.extend_from_slice(&[0; 2]);
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&shared);
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(data);
        directory.extend_from_slice(b"PK\x01\x02\x14\x00");
        directory.extend_from_slice(&shared);
        directory.extend_from_slice(&[0; 10]);
        directory.extend_from_slice(&offset);
        directory.extend_from_slice(name.as_bytes());
    }
    let count = u16::try_from(entries.len())
        .expect("count fits")
        .to_le_bytes();
    let start = u32::try_from(out.len()).expect("offset fits").to_le_bytes();
    let size = u32::try_from(directory.len())
        .expect("size fits")
        .to_le_bytes();
    out.extend_from_slice(&directory);
    out.extend_from_slice(b"PK\x05\x06\0\0\0\0");
    out.extend_from_slice(&count);
    out.extend_from_slice(&count);
    out.extend_from_slice(&size);
    out.extend_from_slice(&start);
    out.extend_from_slice(&[0; 2]);
    out
}
