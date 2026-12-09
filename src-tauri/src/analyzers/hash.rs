use md5::Md5;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;
use std::path::Path;

#[derive(Debug, Clone)]
pub struct StreamingHashResult {
    pub sha256: String,
    pub sha1: String,
    pub md5: String,
    pub entropy: f64,
    pub bytes_read: u64,
}

pub fn shannon_entropy_from_counts(counts: &[u64; 256], total: u64) -> f64 {
    if total == 0 {
        return 0.0;
    }
    let total_f = total as f64;
    let mut entropy = 0.0_f64;
    for &c in counts {
        if c > 0 {
            let p = (c as f64) / total_f;
            entropy -= p * p.log2();
        }
    }
    (entropy * 1000.0).round() / 1000.0
}

pub fn shannon_entropy_slice(data: &[u8]) -> f64 {
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    shannon_entropy_from_counts(&counts, data.len() as u64)
}

/// Computes SHA-256, SHA-1, MD5, and Shannon entropy in a single streaming pass (64 KB buffer).
pub fn compute_streaming_hashes_and_entropy(path: &Path) -> std::io::Result<StreamingHashResult> {
    let mut file = File::open(path)?;
    let mut sha256_h = Sha256::new();
    let mut sha1_h = Sha1::new();
    let mut md5_h = Md5::new();
    let mut byte_counts = [0u64; 256];
    let mut total: u64 = 0;

    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let slice = &buf[..n];
        sha256_h.update(slice);
        sha1_h.update(slice);
        md5_h.update(slice);
        for &b in slice {
            byte_counts[b as usize] += 1;
        }
        total += n as u64;
    }

    Ok(StreamingHashResult {
        sha256: hex::encode(sha256_h.finalize()),
        sha1: hex::encode(sha1_h.finalize()),
        md5: hex::encode(md5_h.finalize()),
        entropy: shannon_entropy_from_counts(&byte_counts, total),
        bytes_read: total,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn hashes_known_payload_accurately() {
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        let payload = b"abc";
        tmp.write_all(payload).unwrap();
        let res = compute_streaming_hashes_and_entropy(tmp.path()).unwrap();
        assert_eq!(
            res.sha256,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(res.bytes_read, 3);
        assert!(res.entropy > 1.5);
    }
}
