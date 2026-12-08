use std::io::{self, Read, Seek, SeekFrom};

use msixvc::layout::PAGE_SIZE;

/// Verify only the pages that contain the archive index or the small config.
/// Unverified bytes are never returned to the PAK decoder. The final logical
/// page is zero padded exactly as in the stored-plaintext verifier.
pub(super) struct VerifiedReader<R, V> {
    reader: R,
    verify: V,
    length: u64,
    position: u64,
    cached: Option<u64>,
    page: [u8; PAGE_SIZE],
}

impl<R, V> VerifiedReader<R, V> {
    pub(super) fn new(reader: R, length: u64, verify: V) -> Self {
        Self {
            reader,
            verify,
            length,
            position: 0,
            cached: None,
            page: [0; PAGE_SIZE],
        }
    }
}

impl<R: Read + Seek, V: Fn(usize, &[u8; PAGE_SIZE]) -> bool> Read for VerifiedReader<R, V> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.position >= self.length || out.is_empty() {
            return Ok(0);
        }
        let index = self.position / PAGE_SIZE as u64;
        let page_start = index * PAGE_SIZE as u64;
        let within = (self.position - page_start) as usize;
        let available = (self.length - page_start).min(PAGE_SIZE as u64) as usize;
        if self.cached != Some(index) {
            self.cached = None;
            self.reader.seek(SeekFrom::Start(page_start))?;
            self.page.fill(0);
            self.reader.read_exact(&mut self.page[..available])?;
            let index_usize = usize::try_from(index).map_err(|_| io::ErrorKind::InvalidInput)?;
            if !(self.verify)(index_usize, &self.page) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "WinGDK archive page failed package verification",
                ));
            }
            self.cached = Some(index);
        }
        let written = out.len().min(available - within);
        out[..written].copy_from_slice(&self.page[within..within + written]);
        self.position += written as u64;
        Ok(written)
    }
}

impl<R, V> Seek for VerifiedReader<R, V> {
    fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
        let position = match from {
            SeekFrom::Start(position) => Some(position),
            SeekFrom::Current(delta) => self.position.checked_add_signed(delta),
            SeekFrom::End(delta) => self.length.checked_add_signed(delta),
        };
        self.position = position.ok_or(io::ErrorKind::InvalidInput)?;
        Ok(self.position)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::RefCell, io::Cursor};

    #[test]
    fn verifies_touched_pages_and_zero_pads_the_last_page() {
        let mut raw = vec![3; PAGE_SIZE + 2];
        raw[PAGE_SIZE..].copy_from_slice(b"ok");
        let seen = RefCell::new(Vec::new());
        let verify = |index, bytes: &[u8; PAGE_SIZE]| {
            seen.borrow_mut().push(index);
            index == 0 && bytes.iter().all(|b| *b == 3)
                || index == 1 && &bytes[..2] == b"ok" && bytes[2..].iter().all(|b| *b == 0)
        };
        let mut verified = VerifiedReader::new(Cursor::new(&raw), raw.len() as u64, verify);
        verified.seek(SeekFrom::End(-2)).unwrap();
        let mut two = [0; 2];
        verified.read_exact(&mut two).unwrap();
        assert_eq!(&two, b"ok");
        verified.seek(SeekFrom::End(-1)).unwrap();
        assert_eq!(verified.read(&mut two).unwrap(), 1);
        verified.seek(SeekFrom::End(-3)).unwrap();
        verified.read_exact(&mut two).unwrap();
        assert_eq!(two, [3, b'o']);
        assert_eq!(*seen.borrow(), [1, 0, 1]);
    }

    #[test]
    fn never_returns_bytes_from_a_rejected_page() {
        let mut reader =
            VerifiedReader::new(Cursor::new(b"altered"), 7, |_, _: &[u8; PAGE_SIZE]| false);
        let mut out = [0xcc; 4];
        assert_eq!(
            reader.read(&mut out).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(out, [0xcc; 4]);
        assert_eq!(reader.stream_position().unwrap(), 0);
        assert_eq!(
            reader.seek(SeekFrom::Current(-1)).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }
}
