//! Bounded streaming Mach-O metadata, not executable or signature validation.
//! ABI facts: apple-oss-distributions/xnu EXTERNAL_HEADERS/mach-o/{loader,fat}.h.
use crate::{Error, Result};
use std::io::{Read, Seek, SeekFrom};

pub struct Image {
    pub file_type: u32,
    pub uuid: Option<String>,
}
fn word(b: &[u8], i: usize, big: bool) -> Result<u32> {
    let bytes = b
        .get(i..i + 4)
        .ok_or(Error::Configuration)?
        .try_into()
        .map_err(|_| Error::Configuration)?;
    Ok(if big {
        u32::from_be_bytes(bytes)
    } else {
        u32::from_le_bytes(bytes)
    })
}
fn quad(b: &[u8], i: usize) -> Result<u64> {
    Ok(u64::from_be_bytes(
        b.get(i..i + 8)
            .ok_or(Error::Configuration)?
            .try_into()
            .map_err(|_| Error::Configuration)?,
    ))
}
fn at<const N: usize>(reader: &mut (impl Read + Seek), offset: u64) -> Result<[u8; N]> {
    let mut b = [0; N];
    reader
        .seek(SeekFrom::Start(offset))
        .and_then(|_| reader.read_exact(&mut b))
        .map_err(|_| Error::Configuration)?;
    Ok(b)
}
fn arm_slice(reader: &mut (impl Read + Seek), file_bytes: u64) -> Result<(u64, u64)> {
    if file_bytes < 8 {
        return Err(Error::Configuration);
    }
    let h = at::<8>(reader, 0)?;
    let magic = word(&h, 0, true)?;
    if word(&h, 0, false)? == 0xfeedfacf {
        return if file_bytes >= 32 {
            Ok((0, file_bytes))
        } else {
            Err(Error::Configuration)
        };
    }
    let entry_bytes = match magic {
        0xcafebabe => 20u64,
        0xcafebabf => 32,
        _ => return Err(Error::Configuration),
    };
    let count = word(&h, 4, true)? as u64;
    let table_end = count
        .checked_mul(entry_bytes)
        .and_then(|n| n.checked_add(8))
        .ok_or(Error::Configuration)?;
    if count == 0 || table_end > file_bytes {
        return Err(Error::Configuration);
    }
    let mut chosen = None;
    for index in 0..count {
        let mut b = [0; 32];
        reader
            .seek(SeekFrom::Start(8 + index * entry_bytes))
            .and_then(|_| reader.read_exact(&mut b[..entry_bytes as usize]))
            .map_err(|_| Error::Configuration)?;
        let (offset, len) = if entry_bytes == 20 {
            (word(&b, 8, true)? as u64, word(&b, 12, true)? as u64)
        } else {
            (quad(&b, 8)?, quad(&b, 16)?)
        };
        if offset < table_end
            || len < 32
            || offset.checked_add(len).is_none_or(|end| end > file_bytes)
        {
            return Err(Error::Configuration);
        }
        if word(&b, 0, true)? == 0x0100000c && chosen.replace((offset, len)).is_some() {
            return Err(Error::Configuration);
        }
    }
    chosen.ok_or(Error::Configuration)
}
fn install_name(reader: &mut (impl Read + Seek), offset: u64, bytes: u64) -> Result<String> {
    reader
        .seek(SeekFrom::Start(offset))
        .map_err(|_| Error::Configuration)?;
    let mut name = Vec::new();
    let mut ended = false;
    let mut remaining = bytes;
    let mut buffer = [0u8; 1024];
    while remaining > 0 {
        let count = remaining.min(buffer.len() as u64) as usize;
        reader
            .read_exact(&mut buffer[..count])
            .map_err(|_| Error::Configuration)?;
        for byte in &buffer[..count] {
            if ended {
                if *byte != 0 {
                    return Err(Error::Configuration);
                }
            } else if *byte == 0 {
                ended = true;
            } else {
                if name.len() >= 16384 {
                    return Err(Error::Configuration);
                }
                name.push(*byte);
            }
        }
        remaining -= count as u64;
    }
    if !ended || name.is_empty() {
        return Err(Error::Configuration);
    }
    String::from_utf8(name).map_err(|_| Error::Configuration)
}
/// Visit every dependency immediately: memory does not grow with an adversarial
/// load-command count. Reject RPATH and dyld environment commands explicitly.
pub fn read(
    reader: &mut (impl Read + Seek),
    file_bytes: u64,
    mut dependency: impl FnMut(&str) -> Result<()>,
) -> Result<Image> {
    let (base, len) = arm_slice(reader, file_bytes)?;
    let h = at::<32>(reader, base)?;
    if word(&h, 0, false)? != 0xfeedfacf || word(&h, 4, false)? != 0x0100000c {
        return Err(Error::Configuration);
    }
    let count = word(&h, 16, false)? as u64;
    let command_bytes = word(&h, 20, false)? as u64;
    if command_bytes > len - 32 || count > command_bytes / 8 {
        return Err(Error::Configuration);
    }
    let end = base + 32 + command_bytes;
    let mut position = base + 32;
    let mut uuid = None;
    for _ in 0..count {
        if position.checked_add(8).is_none_or(|n| n > end) {
            return Err(Error::Configuration);
        }
        let c = at::<8>(reader, position)?;
        let cmd = word(&c, 0, false)?;
        let size = word(&c, 4, false)? as u64;
        if size < 8 || !size.is_multiple_of(8) || position.checked_add(size).is_none_or(|n| n > end)
        {
            return Err(Error::Configuration);
        }
        match cmd & 0x7fffffff {
            0x1c | 0x27 | 0x6 | 0x10 => return Err(Error::Configuration),
            0x1b => {
                if size != 24 || uuid.is_some() {
                    return Err(Error::Configuration);
                }
                let b = at::<16>(reader, position + 8)?;
                uuid = Some(b.iter().map(|n| format!("{n:02x}")).collect());
            }
            0xc | 0x18 | 0x1f | 0x20 | 0x23 | 0xe => {
                let minimum = if cmd & 0x7fffffff == 0xe { 12 } else { 24 };
                if size < minimum {
                    return Err(Error::Configuration);
                }
                let name_offset = word(&at::<4>(reader, position + 8)?, 0, false)? as u64;
                if name_offset < minimum || name_offset >= size {
                    return Err(Error::Configuration);
                }
                let name = install_name(reader, position + name_offset, size - name_offset)?;
                dependency(&name)?;
            }
            _ => {}
        }
        position += size;
    }
    if position != end {
        return Err(Error::Configuration);
    }
    Ok(Image {
        file_type: word(&h, 12, false)?,
        uuid,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    fn image(commands: &[Vec<u8>]) -> Vec<u8> {
        let mut b = vec![0; 32];
        b[..4].copy_from_slice(&0xfeedfacfu32.to_le_bytes());
        b[4..8].copy_from_slice(&0x0100000cu32.to_le_bytes());
        b[12..16].copy_from_slice(&2u32.to_le_bytes());
        b[16..20].copy_from_slice(&(commands.len() as u32).to_le_bytes());
        b[20..24]
            .copy_from_slice(&(commands.iter().map(Vec::len).sum::<usize>() as u32).to_le_bytes());
        for c in commands {
            b.extend_from_slice(c);
        }
        b
    }
    fn command(tag: u32, n: usize) -> Vec<u8> {
        let mut b = vec![0; n];
        b[..4].copy_from_slice(&tag.to_le_bytes());
        b[4..8].copy_from_slice(&(n as u32).to_le_bytes());
        b
    }
    fn parse(b: Vec<u8>) -> Result<Image> {
        let len = b.len() as u64;
        read(&mut Cursor::new(b), len, |_| Ok(()))
    }
    #[test]
    fn exact_arm_uuid_and_streamed_dependency() {
        let mut uuid = command(0x1b, 24);
        uuid[8..].copy_from_slice(&[0xab; 16]);
        let name = b"/usr/lib/libSystem.B.dylib";
        let n = (24 + name.len() + 1).next_multiple_of(8);
        let mut dep = command(0xc, n);
        dep[8..12].copy_from_slice(&24u32.to_le_bytes());
        dep[24..24 + name.len()].copy_from_slice(name);
        let b = image(&[uuid, dep]);
        let mut seen = Vec::new();
        let r = read(&mut Cursor::new(&b), b.len() as u64, |name| {
            seen.push(name.to_owned());
            Ok(())
        })
        .unwrap();
        assert_eq!(r.file_type, 2);
        assert_eq!(r.uuid.as_deref(), Some("abababababababababababababababab"));
        assert_eq!(seen, ["/usr/lib/libSystem.B.dylib"]);
    }
    #[test]
    fn malformed_commands_and_truncations_fail_closed() {
        let good = image(&[command(0x1b, 24)]);
        for len in 0..good.len() {
            assert!(parse(good[..len].to_vec()).is_err(), "length {len}");
        }
        assert!(parse(image(&[command(0x1b, 24), command(0x1b, 24)])).is_err());
        for tag in [0x1c, 0x8000001c, 0x27, 0x6, 0x10] {
            assert!(parse(image(&[command(tag, 8)])).is_err());
        }
        let mut bad = good;
        bad[36..40].copy_from_slice(&7u32.to_le_bytes());
        assert!(parse(bad).is_err());
    }
    #[test]
    fn fat_slice_bounds_and_ambiguity_are_rejected() {
        let thin = image(&[command(0x1b, 24)]);
        let mut fat = vec![0; 48];
        fat[..4].copy_from_slice(&0xcafebabeu32.to_be_bytes());
        fat[4..8].copy_from_slice(&2u32.to_be_bytes());
        for start in [8, 28] {
            fat[start..start + 4].copy_from_slice(&0x0100000cu32.to_be_bytes());
            fat[start + 8..start + 12].copy_from_slice(&48u32.to_be_bytes());
            fat[start + 12..start + 16].copy_from_slice(&(thin.len() as u32).to_be_bytes());
        }
        fat.extend_from_slice(&thin);
        assert!(parse(fat.clone()).is_err());
        fat[28..32].copy_from_slice(&7u32.to_be_bytes());
        assert!(parse(fat.clone()).is_ok());
        fat[16..20].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(parse(fat).is_err());
    }
}
