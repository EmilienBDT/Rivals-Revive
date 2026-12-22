//! 24-bit `TDF` (`Heat2`) 4-character field tags (6 bits per character).

use std::fmt;

use crate::ProtocolError;

/// Compact 3-byte `TDF` field tag packed as four 6-bit characters.
///
/// Big-endian byte ordering matches ascending `Heat2` tag order directly
/// (`ADDR < AMAP < CERT < MSGS < NMAP < SECU < XDNS`).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TdfTag([u8; 3]);

impl TdfTag {
    /// Encodes a 1-to-4-character ASCII tag (`0x20..=0x5F`) into 3 wire bytes.
    ///
    /// Shorter labels are right-padded with spaces (`0` in 6-bit encoding).
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::InvalidTdfTag`] if empty, longer than 4 bytes,
    /// or containing bytes outside `0x20..=0x5F`.
    pub fn encode(label: &str) -> Result<Self, ProtocolError> {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 4 {
            return Err(ProtocolError::InvalidTdfTag(format!(
                "tag '{label}' must be 1..=4 ASCII characters"
            )));
        }

        let mut padded = [b' '; 4];
        padded[..bytes.len()].copy_from_slice(bytes);
        let mut raw = 0u32;
        for b in padded {
            if !(0x20..=0x5F).contains(&b) {
                return Err(ProtocolError::InvalidTdfTag(format!(
                    "tag '{label}' contains unsupported byte 0x{b:02x}"
                )));
            }
            let code = if b == b' ' { 0 } else { u32::from(b - 0x20) };
            raw = (raw << 6) | code;
        }
        let be = raw.to_be_bytes();
        Ok(Self([be[1], be[2], be[3]]))
    }

    /// Constructs a tag directly from its 3 raw `Heat2` wire bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 3]) -> Self {
        Self(bytes)
    }

    /// Returns the 3 raw `Heat2` wire bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> [u8; 3] {
        self.0
    }

    /// Decodes the tag into its 4-character label (space-padded on the right).
    #[must_use]
    pub fn to_label(&self) -> String {
        let raw = u32::from_be_bytes([0, self.0[0], self.0[1], self.0[2]]);
        let mut out = String::with_capacity(4);
        for shift in [18u32, 12, 6, 0] {
            let code = u8::try_from((raw >> shift) & 0x3F).unwrap_or(0);
            let ch = if code == 0 {
                ' '
            } else {
                char::from(code + 0x20)
            };
            out.push(ch);
        }
        out
    }

    /// Decodes the tag and trims trailing padding spaces.
    #[must_use]
    pub fn trimmed_label(&self) -> String {
        self.to_label().trim_end().to_owned()
    }
}

impl fmt::Debug for TdfTag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TdfTag({:?})", self.to_label())
    }
}

impl fmt::Display for TdfTag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_label())
    }
}

/// Compile-time encoder for valid 4-byte uppercase ASCII `TDF` tags (e.g. `tdf_tag(b"GID ")`).
#[must_use]
pub const fn tdf_tag(bytes: &[u8; 4]) -> TdfTag {
    let mut raw = 0u32;
    let mut idx = 0;
    while idx < 4 {
        let b = bytes[idx];
        let code = if b == b' ' {
            0
        } else {
            (b.wrapping_sub(0x20) & 0x3F) as u32
        };
        raw = (raw << 6) | code;
        idx += 1;
    }
    let be = raw.to_be_bytes();
    TdfTag([be[1], be[2], be[3]])
}
