//! Bounded hidden input. A session spans all prompts so typed-ahead input cannot
//! be echoed between prompts; pending input is discarded before restoring mode.
use acpflow::{Error, Result};
use std::io::Write;
use zeroize::{Zeroize, Zeroizing};

pub(super) enum Finish {
    Line,
    Value,
}
pub(super) struct Terminal {
    native: native::Terminal,
    skip_lf: bool,
}
impl Terminal {
    pub(super) fn open() -> Result<Self> {
        Ok(Self {
            native: native::Terminal::open()?,
            skip_lf: false,
        })
    }
    pub(super) fn read(
        &mut self,
        prompt: &str,
        limit: usize,
        finish: Finish,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let mut output = std::io::stderr().lock();
        output
            .write_all(prompt.as_bytes())
            .and_then(|_| output.flush())
            .map_err(|_| Error::SecretInput)?;
        let mut value = Zeroizing::new(Vec::<u8>::new());
        loop {
            let ch = self.native.character()?;
            if self.skip_lf && ch == '\n' {
                self.skip_lf = false;
                continue;
            }
            self.skip_lf = false;
            match ch {
                '\u{3}' => return Err(Error::SecretInput),
                '\u{4}' | '\u{1a}' => match finish {
                    Finish::Line => return Err(Error::SecretInput),
                    Finish::Value => break,
                },
                '\r' | '\n' => {
                    self.skip_lf = ch == '\r';
                    if matches!(finish, Finish::Line) {
                        break;
                    }
                    if value.len() >= limit {
                        return Err(Error::SecretInput);
                    }
                    value.push(b'\n');
                }
                '\u{8}' | '\u{7f}' => {
                    if !value.is_empty() {
                        let mut start = value.len() - 1;
                        while start > 0 && value[start] & 0xc0 == 0x80 {
                            start -= 1;
                        }
                        value[start..].zeroize();
                        value.truncate(start);
                    }
                }
                ch => {
                    let mut bytes = Zeroizing::new([0u8; 4]);
                    let text = ch.encode_utf8(&mut *bytes);
                    if value
                        .len()
                        .checked_add(text.len())
                        .is_none_or(|n| n > limit)
                    {
                        return Err(Error::SecretInput);
                    }
                    value.extend_from_slice(text.as_bytes());
                }
            }
        }
        output
            .write_all(b"\n")
            .and_then(|_| output.flush())
            .map_err(|_| Error::SecretInput)?;
        Ok(value)
    }
    pub(super) fn close(&mut self) -> Result<()> {
        self.native.close()
    }
}

#[cfg(windows)]
mod native {
    use super::*;
    use windows_sys::Win32::{
        Foundation::{HANDLE, INVALID_HANDLE_VALUE},
        System::Console::*,
    };
    pub(super) struct Terminal {
        input: HANDLE,
        mode: u32,
        active: bool,
    }
    impl Terminal {
        pub(super) fn open() -> Result<Self> {
            let input = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
            let mut mode = 0;
            if input.is_null()
                || input == INVALID_HANDLE_VALUE
                || unsafe { GetConsoleMode(input, &mut mode) } == 0
            {
                return Err(Error::SecretInput);
            }
            let hidden = mode
                & !(ENABLE_ECHO_INPUT
                    | ENABLE_LINE_INPUT
                    | ENABLE_PROCESSED_INPUT
                    | ENABLE_VIRTUAL_TERMINAL_INPUT);
            if unsafe { SetConsoleMode(input, hidden) } == 0 {
                return Err(Error::SecretInput);
            }
            Ok(Self {
                input,
                mode,
                active: true,
            })
        }
        fn unit(&self) -> Result<u16> {
            let mut unit = Zeroizing::new([0u16; 1]);
            let mut count = 0;
            if unsafe {
                ReadConsoleW(
                    self.input,
                    unit.as_mut_ptr().cast(),
                    1,
                    &mut count,
                    std::ptr::null(),
                )
            } == 0
                || count != 1
            {
                return Err(Error::SecretInput);
            }
            Ok(unit[0])
        }
        pub(super) fn character(&self) -> Result<char> {
            let first = self.unit()?;
            let scalar = if (0xd800..=0xdbff).contains(&first) {
                let second = self.unit()?;
                if !(0xdc00..=0xdfff).contains(&second) {
                    return Err(Error::SecretInput);
                }
                0x10000 + ((u32::from(first) - 0xd800) << 10) + (u32::from(second) - 0xdc00)
            } else {
                u32::from(first)
            };
            char::from_u32(scalar).ok_or(Error::SecretInput)
        }
        pub(super) fn close(&mut self) -> Result<()> {
            if !self.active {
                return Ok(());
            }
            let flushed = unsafe { FlushConsoleInputBuffer(self.input) } != 0;
            let restored = unsafe { SetConsoleMode(self.input, self.mode) } != 0;
            self.active = !restored;
            if flushed && restored {
                Ok(())
            } else {
                Err(Error::SecretInput)
            }
        }
    }
    impl Drop for Terminal {
        fn drop(&mut self) {
            let _ = self.close();
        }
    }
}

#[cfg(unix)]
mod native {
    use super::*;
    pub(super) struct Terminal {
        mode: libc::termios,
        active: bool,
    }
    impl Terminal {
        pub(super) fn open() -> Result<Self> {
            let mut mode = unsafe { std::mem::zeroed::<libc::termios>() };
            if unsafe { libc::isatty(libc::STDIN_FILENO) } != 1
                || unsafe { libc::tcgetattr(libc::STDIN_FILENO, &mut mode) } != 0
            {
                return Err(Error::SecretInput);
            }
            let mut hidden = mode;
            unsafe {
                libc::cfmakeraw(&mut hidden);
            }
            if unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &hidden) } != 0 {
                return Err(Error::SecretInput);
            }
            Ok(Self { mode, active: true })
        }
        fn byte(&self) -> Result<u8> {
            let mut value = Zeroizing::new([0u8; 1]);
            loop {
                let count = unsafe { libc::read(libc::STDIN_FILENO, value.as_mut_ptr().cast(), 1) };
                if count == 1 {
                    return Ok(value[0]);
                }
                if count < 0
                    && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted
                {
                    continue;
                }
                return Err(Error::SecretInput);
            }
        }
        pub(super) fn character(&self) -> Result<char> {
            let mut bytes = Zeroizing::new([0u8; 4]);
            bytes[0] = self.byte()?;
            let len = match bytes[0] {
                0..=0x7f => 1,
                0xc2..=0xdf => 2,
                0xe0..=0xef => 3,
                0xf0..=0xf4 => 4,
                _ => return Err(Error::SecretInput),
            };
            for byte in &mut bytes[1..len] {
                *byte = self.byte()?;
            }
            std::str::from_utf8(&bytes[..len])
                .ok()
                .and_then(|s| s.chars().next())
                .ok_or(Error::SecretInput)
        }
        pub(super) fn close(&mut self) -> Result<()> {
            if !self.active {
                return Ok(());
            }
            let flushed = unsafe { libc::tcflush(libc::STDIN_FILENO, libc::TCIFLUSH) } == 0;
            let restored =
                unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &self.mode) } == 0;
            self.active = !restored;
            if flushed && restored {
                Ok(())
            } else {
                Err(Error::SecretInput)
            }
        }
    }
    impl Drop for Terminal {
        fn drop(&mut self) {
            let _ = self.close();
        }
    }
}
