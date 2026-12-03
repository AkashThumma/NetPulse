use crate::model::FieldSpan;
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    Truncated {
        context: &'static str,
        needed: usize,
        available: usize,
        offset: usize,
    },
    Malformed(String),
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated {
                context,
                needed,
                available,
                offset,
            } => write!(
                f,
                "Truncated {context} at offset {offset}: needed {needed} bytes, had {available}"
            ),
            Self::Malformed(msg) => write!(f, "Malformed packet: {msg}"),
        }
    }
}

/// Bounds-checked slice cursor that preserves exact byte offsets relative to the full packet.
#[derive(Debug, Clone, Copy)]
pub struct ByteCursor<'a> {
    full: &'a [u8],
    end: usize,
    pos: usize,
}

impl<'a> ByteCursor<'a> {
    pub fn new(full: &'a [u8]) -> Self {
        Self {
            full,
            end: full.len(),
            pos: 0,
        }
    }

    /// Underlying complete packet slice (needed e.g. for DNS pointer decompression).
    pub fn full_packet(&self) -> &'a [u8] {
        self.full
    }

    pub fn offset(&self) -> usize {
        self.pos
    }

    pub fn end(&self) -> usize {
        self.end
    }

    pub fn remaining(&self) -> usize {
        self.end.saturating_sub(self.pos)
    }

    pub fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    pub fn remaining_slice(&self) -> &'a [u8] {
        &self.full[self.pos..self.end]
    }

    pub fn remaining_span(&self) -> FieldSpan {
        FieldSpan::new(self.pos, self.end)
    }

    /// Create a bounded child cursor covering `[self.pos .. self.pos + len]` and advance `self`.
    pub fn take_subslice(
        &mut self,
        len: usize,
        context: &'static str,
    ) -> Result<ByteCursor<'a>, ParseError> {
        if len > self.remaining() {
            return Err(ParseError::Truncated {
                context,
                needed: len,
                available: self.remaining(),
                offset: self.pos,
            });
        }
        let sub = ByteCursor {
            full: self.full,
            end: self.pos + len,
            pos: self.pos,
        };
        self.pos += len;
        Ok(sub)
    }

    /// Create a non-advancing subslice bounded to at most `max_len` bytes from `self.pos`.
    pub fn bounded_tail(&self, max_len: usize) -> ByteCursor<'a> {
        let clamped = max_len.min(self.remaining());
        ByteCursor {
            full: self.full,
            end: self.pos + clamped,
            pos: self.pos,
        }
    }

    pub fn read_u8(&mut self, context: &'static str) -> Result<(u8, FieldSpan), ParseError> {
        if self.remaining() < 1 {
            return Err(ParseError::Truncated {
                context,
                needed: 1,
                available: self.remaining(),
                offset: self.pos,
            });
        }
        let start = self.pos;
        let val = self.full[self.pos];
        self.pos += 1;
        Ok((val, FieldSpan::new(start, self.pos)))
    }

    pub fn read_u16_be(&mut self, context: &'static str) -> Result<(u16, FieldSpan), ParseError> {
        let (bytes, span) = self.read_array::<2>(context)?;
        Ok((u16::from_be_bytes(bytes), span))
    }

    pub fn read_u32_be(&mut self, context: &'static str) -> Result<(u32, FieldSpan), ParseError> {
        let (bytes, span) = self.read_array::<4>(context)?;
        Ok((u32::from_be_bytes(bytes), span))
    }

    pub fn read_array<const N: usize>(
        &mut self,
        context: &'static str,
    ) -> Result<([u8; N], FieldSpan), ParseError> {
        if self.remaining() < N {
            return Err(ParseError::Truncated {
                context,
                needed: N,
                available: self.remaining(),
                offset: self.pos,
            });
        }
        let start = self.pos;
        let mut out = [0u8; N];
        out.copy_from_slice(&self.full[self.pos..self.pos + N]);
        self.pos += N;
        Ok((out, FieldSpan::new(start, self.pos)))
    }

    pub fn read_slice(
        &mut self,
        len: usize,
        context: &'static str,
    ) -> Result<(&'a [u8], FieldSpan), ParseError> {
        if self.remaining() < len {
            return Err(ParseError::Truncated {
                context,
                needed: len,
                available: self.remaining(),
                offset: self.pos,
            });
        }
        let start = self.pos;
        let slice = &self.full[self.pos..self.pos + len];
        self.pos += len;
        Ok((slice, FieldSpan::new(start, self.pos)))
    }

    pub fn skip(&mut self, len: usize, context: &'static str) -> Result<FieldSpan, ParseError> {
        let (_, span) = self.read_slice(len, context)?;
        Ok(span)
    }
}
