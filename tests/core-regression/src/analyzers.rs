#[path = "../../../src-tauri/src/analyzers/code.rs"]
pub mod code;

pub mod archive {
    use crate::models::ArchiveInspection;
    use crate::security::limits::SecurityLimits;
    use std::path::Path;

    pub fn inspect_zip_safely(
        _path: &Path,
        _password: Option<&str>,
        _limits: &SecurityLimits,
    ) -> Result<ArchiveInspection, String> {
        Err("archive analyzer is stubbed in focused core regression tests".to_string())
    }
}

pub mod hash {
    use std::path::Path;

    pub struct HashResult {
        pub sha256: String,
    }

    pub fn compute_streaming_hashes_and_entropy(_path: &Path) -> Result<HashResult, String> {
        Err("hash analyzer is stubbed in focused core regression tests".to_string())
    }
}

pub mod pe {
    use crate::models::PeMetadata;
    use std::path::Path;

    pub fn analyze_pe_file(_path: &Path) -> Result<Option<PeMetadata>, String> {
        Ok(None)
    }
}

pub mod signature {
    use crate::models::SignatureInfo;
    use std::path::Path;

    pub fn inspect_authenticode_signature(_path: &Path) -> SignatureInfo {
        SignatureInfo {
            is_signed: false,
            signature_valid: false,
            verification_status: "not checked in focused core regression tests".to_string(),
            signer_subject: None,
            issuer: None,
            timestamp_present: false,
        }
    }
}

#[path = "../../../src-tauri/src/analyzers/folder.rs"]
pub mod folder;
#[path = "../../../src-tauri/src/analyzers/yara.rs"]
pub mod yara;
