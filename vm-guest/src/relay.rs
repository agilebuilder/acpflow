//! Bounded, byte-preserving guest stdio adaptation. No body logging or Runtime
//! policy lives here; the caller owns nonblocking descriptors and polling.
use crate::{Error, Result, macos_wire};
use std::{
    io::{Read, Write},
    time::{Duration, Instant},
};
use zeroize::{Zeroize, Zeroizing};

pub const BUFFER_BYTES: usize = 8192;
pub struct Direction {
    bytes: Zeroizing<[u8; BUFFER_BYTES]>,
    start: usize,
    end: usize,
    eof: bool,
}
impl Default for Direction {
    fn default() -> Self {
        Self {
            bytes: Zeroizing::new([0; BUFFER_BYTES]),
            start: 0,
            end: 0,
            eof: false,
        }
    }
}
impl Direction {
    pub fn buffered(&self) -> usize {
        self.end - self.start
    }
    pub fn can_read(&self) -> bool {
        !self.eof && self.buffered() < BUFFER_BYTES
    }
    pub fn can_write(&self) -> bool {
        self.buffered() != 0
    }
    pub fn finished(&self) -> bool {
        self.eof && !self.can_write()
    }
    /// At most one nonblocking syscall, so a busy direction cannot monopolize
    /// the caller's control/deadline/cancellation loop.
    pub fn read_from(&mut self, source: &mut impl Read) -> Result<()> {
        if !self.can_read() {
            return Ok(());
        }
        if self.end == BUFFER_BYTES {
            let remaining = self.buffered();
            self.bytes.copy_within(self.start..self.end, 0);
            self.bytes[remaining..].zeroize();
            self.start = 0;
            self.end = remaining;
        }
        match source.read(&mut self.bytes[self.end..]) {
            Ok(0) => self.eof = true,
            Ok(n) if n <= BUFFER_BYTES - self.end => self.end += n,
            Ok(_) => return Err(Error::Storage),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                ) => {}
            Err(_) => return Err(Error::Storage),
        }
        Ok(())
    }
    pub fn write_to(&mut self, target: &mut impl Write) -> Result<()> {
        if !self.can_write() {
            return Ok(());
        }
        match target.write(&self.bytes[self.start..self.end]) {
            Ok(0) => return Err(Error::Storage),
            Ok(n) if n <= self.buffered() => {
                self.bytes[self.start..self.start + n].zeroize();
                self.start += n;
                if self.start == self.end {
                    self.start = 0;
                    self.end = 0;
                }
            }
            Ok(_) => return Err(Error::Storage),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                ) => {}
            Err(_) => return Err(Error::Storage),
        }
        Ok(())
    }
}

/// Incremental existing LE control codec, polled alongside ACP. Call advance
/// only after control readiness. The first attempt starts the same absolute
/// header+body frame timeout; short reads never reset it.
pub struct ControlFrame {
    header: [u8; 4],
    header_used: usize,
    body: Zeroizing<Vec<u8>>,
    body_used: usize,
    end: Option<Instant>,
    failed: bool,
}
impl Default for ControlFrame {
    fn default() -> Self {
        Self {
            header: [0; 4],
            header_used: 0,
            body: Zeroizing::new(Vec::new()),
            body_used: 0,
            end: None,
            failed: false,
        }
    }
}
impl ControlFrame {
    pub fn poll_delay(&self, now: Instant) -> Result<Duration> {
        if self.failed {
            return Err(Error::Transition);
        }
        let maximum = Duration::from_millis(20);
        match self.end {
            Some(end) => end
                .checked_duration_since(now)
                .filter(|remaining| !remaining.is_zero())
                .map(|remaining| remaining.min(maximum))
                .ok_or(Error::AgentTimeout),
            None => Ok(maximum),
        }
    }
    pub fn advance(&mut self, source: &mut impl Read) -> Result<Option<macos_wire::Message>> {
        self.advance_clock(source, Instant::now)
    }
    fn advance_clock(
        &mut self,
        source: &mut impl Read,
        mut clock: impl FnMut() -> Instant,
    ) -> Result<Option<macos_wire::Message>> {
        let result = self.advance_inner(source, &mut clock);
        if result.is_err() {
            self.failed = true;
        }
        result
    }
    fn advance_inner(
        &mut self,
        source: &mut impl Read,
        clock: &mut impl FnMut() -> Instant,
    ) -> Result<Option<macos_wire::Message>> {
        let now = clock();
        self.poll_delay(now)?;
        self.end.get_or_insert(now + macos_wire::FRAME_TIMEOUT);
        let header = self.header_used < self.header.len();
        let buffer = if header {
            &mut self.header[self.header_used..]
        } else {
            &mut self.body[self.body_used..]
        };
        let offered = buffer.len();
        let read = source.read(buffer);
        self.poll_delay(clock())?;
        let n = match read {
            Ok(0) => return Err(Error::Storage),
            Ok(n) if n <= offered => n,
            Ok(_) => return Err(Error::Storage),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                ) =>
            {
                return Ok(None);
            }
            Err(_) => return Err(Error::Storage),
        };
        if header {
            self.header_used += n;
            if self.header_used == 4 {
                let size = u32::from_le_bytes(self.header) as usize;
                if size == 0 || size > macos_wire::MAX_FRAME_BYTES {
                    return Err(Error::Corrupt);
                }
                self.body.resize(size, 0);
            }
            return Ok(None);
        }
        self.body_used += n;
        if self.body_used != self.body.len() {
            return Ok(None);
        }
        let message = macos_wire::decode(&self.body)?;
        self.poll_delay(clock())?;
        self.body.zeroize();
        self.header = [0; 4];
        self.header_used = 0;
        self.body_used = 0;
        self.end = None;
        Ok(Some(message))
    }
}

#[cfg(test)]
mod root_relay_tests {
    use super::*;
    use std::io::{self, Cursor};
    struct Chunks<T> {
        inner: T,
        maximum: usize,
    }
    impl<T: Read> Read for Chunks<T> {
        fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
            let n = bytes.len().min(self.maximum);
            self.inner.read(&mut bytes[..n])
        }
    }
    impl Write for Chunks<Vec<u8>> {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.inner.write(&bytes[..bytes.len().min(self.maximum)])
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    struct Block;
    impl Read for Block {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::ErrorKind::WouldBlock.into())
        }
    }
    impl Write for Block {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::ErrorKind::WouldBlock.into())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    #[test]
    fn root_short_io_compaction_preserves_every_byte() {
        let original: Vec<_> = (0..40961).map(|i| (i % 251) as u8).collect();
        let mut source = Chunks {
            inner: Cursor::new(original.clone()),
            maximum: 43,
        };
        let mut target = Chunks {
            inner: Vec::new(),
            maximum: 11,
        };
        let mut direction = Direction::default();
        for _ in 0..20000 {
            direction.read_from(&mut source).unwrap();
            assert!(direction.buffered() <= BUFFER_BYTES);
            direction.write_to(&mut target).unwrap();
            if direction.finished() {
                break;
            }
        }
        assert!(direction.finished());
        assert_eq!(target.inner, original);
    }
    #[test]
    fn root_eof_waits_for_drain_and_would_block_preserves_queue() {
        let mut direction = Direction::default();
        direction.read_from(&mut Block).unwrap();
        assert!(!direction.finished());
        let mut input = Cursor::new(b"public".to_vec());
        direction.read_from(&mut input).unwrap();
        direction.read_from(&mut input).unwrap();
        assert!(!direction.finished());
        direction.write_to(&mut Block).unwrap();
        assert_eq!(direction.buffered(), 6);
        let mut out = Vec::new();
        direction.write_to(&mut out).unwrap();
        assert!(direction.finished());
        assert_eq!(out, b"public");
    }
    #[test]
    fn root_full_direction_does_not_read_or_block_reverse_direction() {
        struct Forbidden;
        impl Read for Forbidden {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                panic!("read despite full buffer")
            }
        }
        let mut forward = Direction::default();
        forward
            .read_from(&mut Cursor::new(vec![9; BUFFER_BYTES + 1]))
            .unwrap();
        forward.read_from(&mut Forbidden).unwrap();
        assert_eq!(forward.buffered(), BUFFER_BYTES);
        let mut reverse = Direction::default();
        reverse.read_from(&mut Cursor::new(b"reply")).unwrap();
        let mut result = Vec::new();
        reverse.write_to(&mut result).unwrap();
        assert_eq!(result, b"reply");
    }
    #[test]
    fn root_fragmented_control_uses_original_codec_and_rejects_invalid_length() {
        let message = macos_wire::Message::Revoke {
            protocol: crate::macos_model::GUEST_PROTOCOL.into(),
            nonce: "22222222-2222-4222-8222-222222222222".into(),
            profile_sha256: "a".repeat(64),
            seq: 1,
        };
        let mut bytes = Vec::new();
        macos_wire::write_frame(&mut bytes, &message).unwrap();
        let mut input = Chunks {
            inner: Cursor::new(bytes.clone()),
            maximum: 1,
        };
        let mut control = ControlFrame::default();
        let mut completed = None;
        for _ in 0..bytes.len() {
            if let Some(frame) = control.advance(&mut input).unwrap() {
                completed = Some(frame);
                break;
            }
        }
        assert!(matches!(
            completed,
            Some(macos_wire::Message::Revoke { seq: 1, .. })
        ));
        let mut invalid = ControlFrame::default();
        assert!(matches!(
            invalid.advance(&mut Cursor::new([0; 4])),
            Err(Error::Corrupt)
        ));
        assert!(matches!(
            invalid.advance(&mut Cursor::new(bytes)),
            Err(Error::Transition)
        ));
    }
}
