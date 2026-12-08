//! Checked byte ranges and progress for blocking and completion-driven I/O.
use std::io::{self, SeekFrom};

// Seeking beyond EOF is valid; negative positions and overflow are not.
pub fn seek_target(position: u64, length: u64, from: SeekFrom) -> io::Result<u64> {
    match from {
        SeekFrom::Start(offset) => Some(offset),
        SeekFrom::End(delta) => length.checked_add_signed(delta),
        SeekFrom::Current(delta) => position.checked_add_signed(delta),
    }
    .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid logical file offset"))
}

#[cfg(feature = "store")]
pub struct ExactTransfer {
    offset: u64,
    length: usize,
    done: usize,
    zero: io::ErrorKind,
}

#[cfg(feature = "store")]
impl ExactTransfer {
    pub fn end(offset: u64, length: usize) -> io::Result<u64> {
        offset
            .checked_add(u64::try_from(length).map_err(io::Error::other)?)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "physical file range overflow")
            })
    }

    pub fn new(offset: u64, length: usize, zero: io::ErrorKind) -> io::Result<Self> {
        Self::end(offset, length)?;
        Ok(Self {
            offset,
            length,
            done: 0,
            zero,
        })
    }

    pub fn next(&self) -> Option<(usize, u64)> {
        (self.done < self.length).then_some((self.done, self.offset + self.done as u64))
    }

    pub fn complete(&mut self, result: io::Result<usize>) -> io::Result<()> {
        match result {
            Ok(0) => Err(self.zero.into()),
            Ok(count) if count <= self.length - self.done => {
                self.done += count;
                Ok(())
            }
            Ok(_) => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "physical I/O exceeded requested range",
            )),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => Ok(()),
            Err(error) => Err(error),
        }
    }
}

#[cfg(feature = "store")]
pub fn transfer_at(
    length: usize,
    offset: u64,
    short: io::ErrorKind,
    mut transfer: impl FnMut(usize, u64) -> io::Result<usize>,
) -> io::Result<()> {
    let mut progress = ExactTransfer::new(offset, length, short)?;
    while let Some((done, offset)) = progress.next() {
        progress.complete(transfer(done, offset))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn logical_seek_accepts_past_end_but_preserves_position_on_overflow() -> io::Result<()> {
        assert_eq!(seek_target(7, 10, SeekFrom::End(2))?, 12);
        assert_eq!(seek_target(7, 10, SeekFrom::Current(-7))?, 0);
        assert_eq!(seek_target(7, 10, SeekFrom::Start(u64::MAX))?, u64::MAX);
        assert_eq!(
            seek_target(0, 10, SeekFrom::Current(-1))
                .err()
                .map(|error| error.kind()),
            Some(io::ErrorKind::InvalidInput)
        );
        assert_eq!(
            seek_target(u64::MAX, 10, SeekFrom::Current(1))
                .err()
                .map(|error| error.kind()),
            Some(io::ErrorKind::InvalidInput)
        );
        Ok(())
    }

    #[cfg(feature = "store")]
    #[test]
    fn invalid_physical_range_is_rejected_before_io() -> io::Result<()> {
        let mut calls = 0;
        let result = transfer_at(2, u64::MAX - 1, io::ErrorKind::WriteZero, |_, _| {
            calls += 1;
            Ok(1)
        });
        assert_eq!(
            result.err().map(|error| error.kind()),
            Some(io::ErrorKind::InvalidInput)
        );
        assert_eq!(calls, 0);
        transfer_at(0, u64::MAX, io::ErrorKind::WriteZero, |_, _| {
            calls += 1;
            Ok(0)
        })?;
        assert_eq!(calls, 0);
        Ok(())
    }
}
