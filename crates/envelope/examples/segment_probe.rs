//! Local codec measurement only. A single bounded piece is in flight.
//! No endpoints, real files, credentials or persistent recovery material.
use sha2::{Digest, Sha256};
use std::{
    io::{Read, Seek},
    ops::ControlFlow,
    time::Instant,
};
use wildbloom_envelope::{
    InputKey, Limits, TempDirLock, decrypt_file_to_private_temp, encrypt, envelope_bytes,
};

const MIB: u64 = 1024 * 1024;
const PIECE: u64 = 32 * MIB;
const NAME: &str = "piece.bin";
const MEDIA: &str = "application/octet-stream";

// Vary the data across and within pieces so that a repeated or reordered
// piece does not accidentally produce the right file digest.
struct Synthetic<'a> {
    offset: u64,
    digest: &'a mut Sha256,
}

impl Read for Synthetic<'_> {
    fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
        for (i, byte) in bytes.iter_mut().enumerate() {
            let n = self.offset + i as u64;
            *byte = (n ^ (n >> 11) ^ (n >> 25)) as u8;
        }
        self.offset += bytes.len() as u64;
        self.digest.update(&*bytes);
        Ok(bytes.len())
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mib: u64 = std::env::args().nth(1).ok_or("expected MiB")?.parse()?;
    if !(1..=5120).contains(&mib) {
        return Err("choose 1 to 5120 MiB".into());
    }
    let size = mib * MIB;
    let scratch = tempfile::tempdir()?;
    let root = scratch.path().join("private");
    let _lock = TempDirLock::acquire(&root)?;
    let reserve = PIECE + envelope_bytes(NAME, MEDIA, PIECE)?;
    if fs2::available_space(&root)? < reserve + 1024 * MIB {
        return Err("insufficient scratch space".into());
    }
    let mut expected = Sha256::new();
    let mut restored = Sha256::new();
    let key = InputKey::random()?;
    let mut progress = |_, _| ControlFlow::Continue(());
    let start = Instant::now();
    let mut restored_bytes = 0;
    let mut peak = 0;
    let mut encoded = 0;
    let mut buffer = vec![0; 64 * 1024];
    while restored_bytes < size {
        let len = PIECE.min(size - restored_bytes);
        let source = Synthetic {
            offset: restored_bytes,
            digest: &mut expected,
        };
        let mut envelope = tempfile::NamedTempFile::new_in(&root)?;
        let info = encrypt(
            &key,
            source.take(len),
            len,
            NAME,
            MEDIA,
            Limits::BROWSER,
            envelope.as_file_mut(),
            &mut progress,
        )?;
        assert_eq!(info.envelope_bytes, envelope.as_file().metadata()?.len());
        encoded += info.envelope_bytes;
        let (meta, mut file) = decrypt_file_to_private_temp(
            &key,
            envelope.path(),
            Limits::BROWSER,
            &root,
            &mut progress,
        )?;
        assert_eq!(meta, info.metadata);
        file.rewind()?;
        let before = restored_bytes;
        loop {
            let used = file.read(&mut buffer)?;
            if used == 0 {
                break;
            }
            restored.update(&buffer[..used]);
            restored_bytes += used as u64;
        }
        assert_eq!(restored_bytes - before, len);
        peak = peak.max(len + info.envelope_bytes);
    }
    let digest = restored.finalize();
    assert_eq!(expected.finalize(), digest);
    assert_eq!(size, restored_bytes);
    assert!(peak <= reserve);
    println!(
        "{}",
        serde_json::json!({
            "source_bytes": size, "restored_bytes": restored_bytes, "sha256": hex::encode(digest),
            "peak_temp_file_bytes": peak, "pieces": size.div_ceil(PIECE), "encoded_bytes": encoded,
            "elapsed_ms": start.elapsed().as_millis()
        })
    );
    Ok(())
}
