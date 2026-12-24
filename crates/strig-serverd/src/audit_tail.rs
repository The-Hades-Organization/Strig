//! Finding where the audit chain of an existing file ends.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

/// Bytes read at a time, from the end of the file backwards.
const CHUNK: u64 = 64 * 1024;

/// The hash of the last record of the file, to resume the chain from; `None` when there is no file, no
/// record, or the last one has no hash (written before the server chained them).
///
/// A last line cut short, by a crash in the middle of a write, is passed over. With `repair` it also
/// gets its line break, so the next record starts on a line of its own.
///
/// # Errors
///
/// The file cannot be read, or its last complete line is not a record.
pub fn last_hash(path: &Path, repair: bool) -> io::Result<Option<String>> {
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    // A pipe or a terminal has no past to read.
    if !file.metadata()?.is_file() {
        return Ok(None);
    }
    let mut start = file.metadata()?.len();
    let mut tail = Vec::new();
    // Read back until the tail holds a whole line: two line breaks, or the beginning of the file.
    while start > 0 && tail.iter().filter(|b| **b == b'\n').count() < 2 {
        let step = CHUNK.min(start);
        start -= step;
        file.seek(SeekFrom::Start(start))?;
        let mut chunk = vec![0; usize::try_from(step).unwrap_or_default()];
        file.read_exact(&mut chunk)?;
        chunk.append(&mut tail);
        tail = chunk;
    }
    let complete = tail.iter().rposition(|b| *b == b'\n').map_or(0, |at| at + 1);
    if complete < tail.len() {
        tracing::warn!(path = %path.display(), "the last audit record was cut short");
        if repair {
            OpenOptions::new().append(true).open(path)?.write_all(b"\n")?;
        }
    }
    let Some(line) = tail[..complete].split(|b| *b == b'\n').rfind(|line| !line.is_empty()) else {
        return Ok(None);
    };
    let record: serde_json::Value = serde_json::from_slice(line).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("the last record cannot be read: {e}"),
        )
    })?;
    Ok(record.get("hash").and_then(|h| h.as_str()).map(str::to_owned))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_chain_ends_at_the_last_complete_record() {
        let path = std::env::temp_dir().join(format!("strig-tail-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let hash = |repair| last_hash(&path, repair).unwrap();
        assert_eq!(hash(true), None);

        let long = "x".repeat(200_000);
        std::fs::write(
            &path,
            format!("{{\"hash\":\"a\"}}\n{{\"pad\":\"{long}\",\"hash\":\"b\"}}\n"),
        )
        .unwrap();
        assert_eq!(hash(true).as_deref(), Some("b"));

        OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(b"{\"hash\":\"c")
            .unwrap();
        assert_eq!(hash(false).as_deref(), Some("b"));
        assert!(!std::fs::read(&path).unwrap().ends_with(b"\n"));
        assert_eq!(hash(true).as_deref(), Some("b"));
        assert!(std::fs::read(&path).unwrap().ends_with(b"\n"));

        std::fs::write(&path, "{\"at\":1}\n").unwrap();
        assert_eq!(hash(true), None);
        std::fs::write(&path, "not a record\n").unwrap();
        assert!(last_hash(&path, true).is_err());
        std::fs::remove_file(path).unwrap();
    }
}
