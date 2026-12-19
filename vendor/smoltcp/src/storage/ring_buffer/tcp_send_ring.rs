use super::RingBuffer;

#[derive(Debug)]
struct Extension<'a> {
    bytes: &'a mut [u8],
    base_start: usize,
}

enum Span {
    Base { start: usize, available: usize },
    Extension { start: usize },
}

impl Extension<'_> {
    fn span(&self, index: usize, base_len: usize) -> Span {
        let base_tail = base_len - self.base_start;
        if index < base_tail {
            Span::Base {
                start: self.base_start + index,
                available: base_tail - index,
            }
        } else if index < base_len {
            Span::Base {
                start: index - base_tail,
                available: base_len - index,
            }
        } else {
            Span::Extension {
                start: index - base_len,
            }
        }
    }
}

/// The ordinary TCP send ring with at most one additional borrowed region.
/// While extended, its logical order is base suffix, base prefix, extension.
/// The ordinary ring's indices are relative to this order until release.
#[derive(Debug)]
pub struct TcpSendRing<'a> {
    base: RingBuffer<'a, u8>,
    extension: Option<Extension<'a>>,
}

impl<'a> TcpSendRing<'a> {
    pub fn new(base: RingBuffer<'a, u8>) -> Self {
        Self {
            base,
            extension: None,
        }
    }

    #[must_use]
    pub fn extend(&mut self, storage: &mut Option<&'a mut [u8]>) -> bool {
        if self.extension.is_some() || storage.as_ref().is_none_or(|bytes| bytes.is_empty()) {
            return false;
        }

        self.extension = storage.take().map(|bytes| Extension {
            bytes,
            base_start: self.base.read_at,
        });
        self.base.read_at = 0;
        true
    }

    /// An occupied interval fits in the base if it never enters the extra
    /// region. Crossing the original base's physical end is still allowed.
    pub fn can_release(&self) -> bool {
        let base_len = self.base.capacity();
        self.extension.is_none()
            || self.is_empty()
            || (self.base.read_at < base_len && self.len() <= base_len - self.base.read_at)
    }

    pub fn release(&mut self) -> Option<&'a mut [u8]> {
        if !self.can_release() {
            return None;
        }
        let extension = self.extension.take()?;
        self.base.read_at = if self.is_empty() {
            0
        } else {
            let base_tail = self.base.capacity() - extension.base_start;
            if self.base.read_at < base_tail {
                extension.base_start + self.base.read_at
            } else {
                self.base.read_at - base_tail
            }
        };
        Some(extension.bytes)
    }

    /// True when the base can hold the remaining queue.
    pub fn can_reclaim(&self) -> bool {
        self.len() <= self.base.capacity()
    }

    /// Return the extension, moving its occupied bytes into the base if needed.
    pub fn reclaim(&mut self) -> Option<&'a mut [u8]> {
        if let Some(extension) = self.release() {
            return Some(extension);
        }
        if !self.can_reclaim() {
            return None;
        }

        let extension = self.extension.as_ref()?;
        let base_len = self.base.capacity();
        let read_at = self.base.read_at;
        let prefix = base_len.saturating_sub(read_at);
        let extra_start = read_at.saturating_sub(base_len);
        let extra_len = (self.base.length - prefix).min(extension.bytes.len() - extra_start);
        let suffix = self.base.length - prefix - extra_len;
        let extra = &extension.bytes[extra_start..extra_start + extra_len];
        let base = &mut self.base.storage[..];

        self.base.read_at = match (prefix, suffix) {
            (0, 0) => {
                base[..extra_len].copy_from_slice(extra);
                0
            }
            (_, 0) => {
                let start = Self::wrap(extension.base_start, read_at, base_len);
                Self::copy_to_ring(base, extension.base_start, extra);
                start
            }
            (0, _) => {
                let start = Self::wrap(extension.base_start, base_len - extra_len, base_len);
                Self::copy_to_ring(base, start, extra);
                start
            }
            (_, _) => {
                // Removing the extension leaves the prefix and suffix adjacent
                // in the base ring. Make them contiguous, then open a gap for
                // the extension. This case requires an extension shorter than
                // the base.
                base.rotate_left(Self::wrap(extension.base_start, read_at, base_len));
                base.copy_within(prefix..prefix + suffix, prefix + extra_len);
                base[prefix..prefix + extra_len].copy_from_slice(extra);
                0
            }
        };
        self.extension.take().map(|extension| extension.bytes)
    }

    fn copy_to_ring(base: &mut [u8], start: usize, bytes: &[u8]) {
        let (before, after) = base.split_at_mut(start);
        let (first, rest) = bytes.split_at(bytes.len().min(after.len()));
        after[..first.len()].copy_from_slice(first);
        before[..rest.len()].copy_from_slice(rest);
    }

    pub fn clear(&mut self) {
        self.base.clear();
    }

    #[inline]
    pub fn capacity(&self) -> usize {
        self.extension
            .as_ref()
            .map_or(self.base.capacity(), |extension| {
                self.base.capacity() + extension.bytes.len()
            })
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.base.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.base.is_empty()
    }

    #[inline]
    pub fn is_full(&self) -> bool {
        self.len() == self.capacity()
    }

    // Offsets are at most the joined capacity. Avoid both division and overflow
    // in the extended path by wrapping once at the end of the region.
    fn wrap(read_at: usize, offset: usize, capacity: usize) -> usize {
        let until_end = capacity - read_at;
        if offset < until_end {
            read_at + offset
        } else {
            offset - until_end
        }
    }

    pub fn enqueue_many_with<'b, R, F>(&'b mut self, f: F) -> (usize, R)
    where
        F: FnOnce(&'b mut [u8]) -> (usize, R),
    {
        let Some(extension) = &mut self.extension else {
            return self.base.enqueue_many_with(f);
        };
        if self.base.length == 0 {
            self.base.read_at = 0;
            extension.base_start = 0;
        }

        let base_len = self.base.capacity();
        let capacity = base_len + extension.bytes.len();
        let index = Self::wrap(self.base.read_at, self.base.length, capacity);
        let remaining = capacity - self.base.length;
        let slice = match extension.span(index, base_len) {
            Span::Base { start, available } => self
                .base
                .storage
                .get_mut(start..start + remaining.min(available)),
            Span::Extension { start } => {
                let count = remaining.min(extension.bytes.len() - start);
                extension.bytes.get_mut(start..start + count)
            }
        }
        .unwrap_or_default();
        let limit = slice.len();
        let (size, result) = f(slice);
        assert!(size <= limit);
        self.base.length += size;
        (size, result)
    }

    #[must_use]
    pub fn enqueue_slice(&mut self, mut data: &[u8]) -> usize {
        if self.extension.is_none() {
            return self.base.enqueue_slice(data);
        }
        let requested = data.len();
        while !data.is_empty() {
            let (copied, rest) = self.enqueue_many_with(|buffer| {
                let count = buffer.len().min(data.len());
                let (filled, rest) = data.split_at(count);
                let (destination, _) = buffer.split_at_mut(count);
                destination.copy_from_slice(filled);
                (count, rest)
            });
            if copied == 0 {
                break;
            }
            data = rest;
        }
        requested - data.len()
    }

    #[must_use]
    pub fn get_allocated(&self, offset: usize, size: usize) -> &[u8] {
        let Some(extension) = &self.extension else {
            return self.base.get_allocated(offset, size);
        };
        if offset >= self.base.length {
            return &[];
        }

        let base_len = self.base.capacity();
        let index = Self::wrap(self.base.read_at, offset, base_len + extension.bytes.len());
        let size = size.min(self.base.length - offset);
        match extension.span(index, base_len) {
            Span::Base { start, available } => {
                self.base.storage.get(start..start + size.min(available))
            }
            Span::Extension { start } => {
                let count = size.min(extension.bytes.len() - start);
                extension.bytes.get(start..start + count)
            }
        }
        .unwrap_or_default()
    }

    pub fn dequeue_allocated(&mut self, count: usize) {
        let Some(extension) = &self.extension else {
            self.base.dequeue_allocated(count);
            return;
        };
        assert!(count <= self.base.length);
        self.base.read_at = Self::wrap(
            self.base.read_at,
            count,
            self.base.capacity() + extension.bytes.len(),
        );
        self.base.length -= count;
    }

    #[cfg(test)]
    #[must_use]
    pub fn dequeue_many(&mut self, size: usize) -> &mut [u8] {
        assert!(self.extension.is_none());
        self.base.dequeue_many(size)
    }
}
