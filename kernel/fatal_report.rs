//! Allocation-free emergency diagnostic formatting shared by both fatal
//! paths. Rendering/serialization and ownership remain in the panic sink.
use core::fmt::{self, Write};
use crate::fb_console::PANIC_TEXT_BYTES;

pub(crate) struct Message {
    bytes: [u8; PANIC_TEXT_BYTES],
    len: usize,
}

impl Message {
    pub(crate) fn format(args: fmt::Arguments<'_>) -> Self {
        let mut message = Self { bytes: [0; PANIC_TEXT_BYTES], len: 0 };
        let _ = fmt::write(&mut message, args);
        message
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

impl Write for Message {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        let count = text.len().min(self.bytes.len() - self.len);
        self.bytes[self.len..self.len + count].copy_from_slice(&text.as_bytes()[..count]);
        self.len += count;
        if count == text.len() { Ok(()) } else { Err(fmt::Error) }
    }
}

pub(crate) struct Exception {
    pub vector: u64,
    pub error: u64,
    pub rip: u64,
    pub cr2: u64,
    pub cs: u64,
    pub rflags: u64,
}

impl fmt::Display for Exception {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Preserve the existing serial failure/symbolization contract.
        // CR2 is the hardware register snapshot, not necessarily a fault
        // address for non-page-fault exceptions.
        write!(out, "FATAL VECTOR={:016x} ERROR={:016x} RIP={:016x} CR2={:016x}\r\nCS={:016x} RFLAGS={:016x}\r\n",
            self.vector, self.error, self.rip, self.cr2, self.cs, self.rflags)
    }
}
