use std::io::Read;

#[derive(Debug, Clone, Copy)]
pub struct Record {
    pub stage: u32,
    pub elapsed_us: u64,
}
pub fn decode(bytes: &[u8]) -> Result<Vec<Record>, &'static str> {
    if bytes.len() > 48 || !bytes.len().is_multiple_of(16) {
        return Err("startup numeric channel length");
    }
    let mut records = Vec::new();
    for chunk in bytes.as_chunks::<16>().0 {
        if &chunk[..4] != b"ACPD" {
            return Err("startup numeric channel magic");
        }
        let stage = u32::from_le_bytes(chunk[4..8].try_into().unwrap());
        let elapsed_us = u64::from_le_bytes(chunk[8..16].try_into().unwrap());
        if !matches!(stage, 1 | 3 | 4 | 5)
            || records.iter().any(|r: &Record| r.stage == stage)
            || (matches!(stage, 3 | 4) && records.iter().any(|r| matches!(r.stage, 3 | 4)))
            || (stage == 3 && elapsed_us >= 50_000)
            || (stage == 4 && elapsed_us < 50_000)
        {
            return Err("startup numeric channel stage");
        }
        records.push(Record { stage, elapsed_us });
    }
    Ok(records)
}
pub fn read_after_reap(reader: &mut impl Read) -> Vec<Record> {
    let mut bytes = Vec::new();
    reader.take(49).read_to_end(&mut bytes).unwrap();
    decode(&bytes).expect("malformed or oversized startup diagnostic channel")
}
pub fn expired_before_ready(records: &[Record]) -> bool {
    // Caller must also prove no Ready was received and the exact child exited71.
    !records.iter().any(|r| r.stage == 3)
        && records
            .iter()
            .any(|r| matches!(r.stage, 4 | 5) && r.elapsed_us >= 50_000)
}

#[cfg(test)]
mod checks {
    use super::*;
    fn record(stage: u32, elapsed: u64) -> Vec<u8> {
        [
            b"ACPD".as_slice(),
            &stage.to_le_bytes(),
            &elapsed.to_le_bytes(),
        ]
        .concat()
    }
    #[test]
    fn startup_only_expiry_is_not_execution_expiry() {
        let late = decode(&[record(1, 1000), record(5, 50001)].concat()).unwrap();
        assert!(expired_before_ready(&late));
        let execution =
            decode(&[record(1, 1000), record(3, 31000), record(5, 50001)].concat()).unwrap();
        assert!(!expired_before_ready(&execution));
    }
    #[test]
    fn malformed_diagnostics_are_not_invalid_sample_escape() {
        for bad in [
            vec![0; 49],
            vec![0; 16],
            record(2, 1000),
            record(3, 50000),
            record(4, 49999),
            [record(3, 30000), record(4, 50000)].concat(),
            [record(1, 1), record(1, 2)].concat(),
        ] {
            assert!(decode(&bad).is_err());
        }
    }
}
