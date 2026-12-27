//! Finding where the audit chain of an existing file ends.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

/// Bytes read at a time, from the end of the file backwards.
const CHUNK: u64 = 64 * 1024;

/// The hash of the last record of the file, to resume the chain from; `None` when there is no file, no
/// record, or the last one has no hash (written before the server chained them).
///
/// A last line cut short, by a crash in the middle of a write, is passed over. With `repair` it is also
/// moved to a file next to this one, with `.partial` added to the name, so this one holds only whole
/// records.
///
/// # Errors
///
/// The file cannot be read, or its last complete line is not a record.
pub fn last_hash(path: &Path, repair: bool) -> io::Result<Option<String>> {
    // A pipe or a terminal has no past to read, and opening a pipe to look would wait for a writer.
    match std::fs::metadata(path) {
        Ok(found) if found.is_file() => {}
        Ok(_) => return Ok(None),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    }
    let mut file = File::open(path)?;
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
            let mut aside = path.as_os_str().to_owned();
            aside.push(".partial");
            let mut aside = OpenOptions::new().create(true).append(true).open(aside)?;
            aside.write_all(&tail[complete..])?;
            aside.write_all(b"\n")?;
            aside.sync_all()?;
            let whole = start + u64::try_from(complete).map_err(io::Error::other)?;
            OpenOptions::new().write(true).open(path)?.set_len(whole)?;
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
        let path = std::env::temp_dir().join(format!("strig-tail-{}.jsonl", std::process::id()));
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
        let whole = std::fs::metadata(&path).unwrap().len() - 10;
        for _ in 0..2 {
            assert_eq!(hash(true).as_deref(), Some("b"));
            assert_eq!(std::fs::metadata(&path).unwrap().len(), whole);
        }
        let aside = path.with_extension("jsonl.partial");
        assert_eq!(std::fs::read_to_string(&aside).unwrap(), "{\"hash\":\"c\n");
        std::fs::remove_file(aside).unwrap();

        std::fs::write(&path, "{\"at\":1}\n").unwrap();
        assert_eq!(hash(true), None);
        std::fs::write(&path, "not a record\n").unwrap();
        assert!(last_hash(&path, true).is_err());
        std::fs::remove_file(path).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_named_pipe_is_not_opened_to_be_read() {
        let path = std::env::temp_dir().join(format!("strig-tail-{}.fifo", std::process::id()));
        let _ = std::fs::remove_file(&path);
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&path)
                .status()
                .unwrap()
                .success()
        );
        let (sent, answer) = std::sync::mpsc::channel();
        let pipe = path.clone();
        std::thread::spawn(move || sent.send(last_hash(&pipe, true).unwrap()));
        assert_eq!(answer.recv_timeout(std::time::Duration::from_secs(10)), Ok(None));
        std::fs::remove_file(path).unwrap();
    }
}
