//! Logical writes since process start. File payloads exclude filesystem
//! metadata, journaling and device write amplification. These counters stay
//! in memory across reloads and never enter the persisted stats snapshot.

use std::io::{self, Write};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

pub(crate) static LIST_BODIES: WriteCounter = WriteCounter::new();
pub(crate) static TEMP_SHARDS: WriteCounter = WriteCounter::new();
pub(crate) static NODE_OBJECTS: WriteCounter = WriteCounter::new();
pub(crate) static ROSTER: WriteCounter = WriteCounter::new();
pub(super) static STATS_SNAPSHOTS: WriteCounter = WriteCounter::new();
pub(super) static QUERY_LOG: WriteCounter = WriteCounter::new();

pub(crate) struct WriteCounter {
    operations: AtomicU64,
    bytes: AtomicU64,
}

impl WriteCounter {
    const fn new() -> Self {
        Self {
            operations: AtomicU64::new(0),
            bytes: AtomicU64::new(0),
        }
    }

    pub(crate) fn record(&self, bytes: u64) {
        self.record_batch(1, bytes);
    }

    pub(crate) fn record_batch(&self, operations: u64, bytes: u64) {
        self.operations.fetch_add(operations, Ordering::Relaxed);
        self.bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    pub(crate) fn snapshot(&self) -> WriteTotals {
        WriteTotals {
            operations: self.operations.load(Ordering::Relaxed),
            bytes: self.bytes.load(Ordering::Relaxed),
        }
    }

    /// Place below any buffer to count what the file accepts, including
    /// short writes, without adding work to each serialized field.
    pub(crate) fn writer<W: Write>(&self, inner: W) -> CountedWriter<'_, W> {
        CountedWriter {
            inner,
            counter: self,
        }
    }
}

pub(crate) struct CountedWriter<'a, W> {
    pub(crate) inner: W,
    counter: &'a WriteCounter,
}

impl<W: Write> Write for CountedWriter<'_, W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let written = self.inner.write(buf)?;
        if written != 0 {
            self.counter.record(written as u64);
        }
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Independently sampled counters. A concurrent write can appear in the
/// operation count and byte count on different status polls.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WriteTotals {
    pub operations: u64,
    pub bytes: u64,
}

/// Logical writes by component. Unused components report zero.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskWrites {
    pub list_bodies: WriteTotals,
    pub temp_shards: WriteTotals,
    pub node_objects: WriteTotals,
    pub roster: WriteTotals,
    pub stats_snapshots: WriteTotals,
    pub query_log: WriteTotals,
}

pub(crate) fn snapshot() -> DiskWrites {
    DiskWrites {
        list_bodies: LIST_BODIES.snapshot(),
        temp_shards: TEMP_SHARDS.snapshot(),
        node_objects: NODE_OBJECTS.snapshot(),
        roster: ROSTER.snapshot(),
        stats_snapshots: STATS_SNAPSHOTS.snapshot(),
        query_log: QUERY_LOG.snapshot(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn totals_accumulate_across_reads() {
        let counter = WriteCounter::new();
        assert_eq!(counter.snapshot(), WriteTotals::default());
        counter.record(42);
        assert_eq!(counter.snapshot().bytes, 42);
        counter.record_batch(3, 50);
        assert_eq!(
            counter.snapshot(),
            WriteTotals {
                operations: 4,
                bytes: 92,
            }
        );
    }

    #[test]
    fn buffered_writes_count_only_bytes_the_sink_accepts() {
        let counter = WriteCounter::new();
        let mut bytes = [0; 5];
        let mut writer = io::BufWriter::with_capacity(16, counter.writer(&mut bytes[..]));
        writer.write_all(b"one").unwrap();
        writer.write_all(b"two").unwrap();
        assert_eq!(counter.snapshot(), WriteTotals::default());
        // The fixed-size sink accepts a prefix, then reports zero progress.
        assert_eq!(writer.flush().unwrap_err().kind(), io::ErrorKind::WriteZero);
        drop(writer);
        assert_eq!(&bytes, b"onetw");
        assert_eq!(
            counter.snapshot(),
            WriteTotals {
                operations: 1,
                bytes: 5,
            }
        );
    }
}
