use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use thiserror::Error;
use url::Url;

use super::limits::SecurityLimits;
use super::redaction::SecretRedactor;

#[derive(Debug, Error)]
pub enum ValidationError {
    #[error("Target path does not exist: {0}")]
    NotFound(String),
    #[error("Target path is not a regular file: {0}")]
    NotAFile(String),
    #[error("Target file is empty (0 bytes)")]
    EmptyFile,
    #[error("File size ({actual} bytes) exceeds maximum allowed limit ({limit} bytes)")]
    FileTooLarge { actual: u64, limit: u64 },
    #[error("File is not readable: {0}")]
    NotReadable(String),
    #[error("Invalid or unsupported URL: {0}")]
    InvalidUrl(String),
    #[error("URL uses disallowed scheme '{0}'. Only http and https are allowed.")]
    DisallowedUrlScheme(String),
}

#[derive(Debug, Clone)]
pub struct ValidatedFileInput {
    pub canonical_path: PathBuf,
    pub file_name: String,
    pub size_bytes: u64,
    pub extension: String,
    pub magic_bytes: Vec<u8>,
    pub detected_type: String,
    pub extension_matches_magic: bool,
    pub modified_epoch_secs: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct ValidatedUrlInput {
    pub sanitized_url: String,
    pub passive_lookup_url: String,
    pub scheme: String,
    pub host: String,
    pub path: String,
    pub had_sensitive_params: bool,
    pub looks_like_direct_binary_download: bool,
}

pub fn detect_magic_type(magic: &[u8], ext: &str) -> (String, bool) {
    if magic.len() >= 2 && &magic[0..2] == b"MZ" {
        let is_dll = ext == "dll" || ext == "ocx" || ext == "sys" || ext == "cpl";
        let label = if is_dll {
            "PE/DLL (Windows Dynamic Library)"
        } else {
            "PE/EXE (Windows Executable)"
        };
        let matches = matches!(
            ext,
            "exe" | "dll" | "sys" | "scr" | "ocx" | "cpl" | "efi" | "drv" | ""
        );
        return (label.to_string(), matches);
    }
    if magic.len() >= 4 && &magic[0..4] == b"\x7fELF" {
        return (
            "ELF Binary".to_string(),
            matches!(ext, "elf" | "so" | "bin" | "out" | ""),
        );
    }
    if magic.len() >= 4 && &magic[0..4] == b"PK\x03\x04" {
        let label = match ext {
            "docx" | "xlsx" | "pptx" => "Office Open XML Container (ZIP-based)",
            "apk" => "Android Package (APK)",
            "jar" => "Java Archive (JAR)",
            _ => "ZIP Archive",
        };
        let matches = matches!(
            ext,
            "zip" | "jar" | "apk" | "docx" | "xlsx" | "pptx" | "nupkg" | "vsix" | "whl"
        );
        return (label.to_string(), matches);
    }
    if magic.len() >= 6 && &magic[0..6] == b"7z\xbc\xaf\x27\x1c" {
        return ("7-Zip Archive".to_string(), ext == "7z");
    }
    if magic.len() >= 6 && (&magic[0..6] == b"Rar!\x1a\x07" || magic.starts_with(b"Rar!")) {
        return ("RAR Archive".to_string(), ext == "rar");
    }
    if magic.len() >= 8 && magic[0..8] == [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1] {
        let label = if ext == "msi" {
            "Microsoft Installer (MSI)"
        } else {
            "OLE2 Compound Document (DOC/XLS/MSI)"
        };
        return (
            label.to_string(),
            matches!(ext, "msi" | "msp" | "doc" | "xls" | "ppt" | "msg"),
        );
    }
    if magic.len() >= 4 && &magic[0..4] == b"%PDF" {
        return ("PDF Document".to_string(), ext == "pdf");
    }
    if magic.starts_with(b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR") {
        return (
            "EICAR Standard Antivirus Test File".to_string(),
            matches!(ext, "com" | "txt" | "eicar" | "bin" | ""),
        );
    }

    // Heuristic text/script detection
    let is_ascii_text = !magic.is_empty()
        && magic
            .iter()
            .all(|&b| b.is_ascii_graphic() || b.is_ascii_whitespace());
    if is_ascii_text {
        let label = match ext {
            "ps1" | "psm1" => "PowerShell Script",
            "bat" | "cmd" => "Windows Batch Script",
            "vbs" | "vbe" => "VBScript",
            "js" | "mjs" | "cjs" => "JavaScript Source",
            "py" => "Python Script",
            "yar" | "yara" => "YARA Rule File",
            "json" => "JSON Document",
            "xml" | "svg" => "XML/Markup Document",
            _ => "Plain Text / Script",
        };
        return (label.to_string(), true);
    }

    let fallback = if ext.is_empty() {
        "Unknown Binary".to_string()
    } else {
        format!("Binary (.{})", ext.to_uppercase())
    };
    (fallback, true)
}

pub fn validate_file_input(
    raw_path: &str,
    limits: &SecurityLimits,
) -> Result<ValidatedFileInput, ValidationError> {
    let path = Path::new(raw_path);
    if !path.exists() {
        return Err(ValidationError::NotFound(SecretRedactor::redact_str(
            raw_path,
        )));
    }
    let meta =
        std::fs::symlink_metadata(path).map_err(|e| ValidationError::NotReadable(e.to_string()))?;
    if !meta.is_file() {
        return Err(ValidationError::NotAFile(SecretRedactor::redact_str(
            raw_path,
        )));
    }
    let size = meta.len();
    if size == 0 {
        return Err(ValidationError::EmptyFile);
    }
    if size > limits.max_input_file_bytes {
        return Err(ValidationError::FileTooLarge {
            actual: size,
            limit: limits.max_input_file_bytes,
        });
    }

    let mut file = File::open(path).map_err(|e| ValidationError::NotReadable(e.to_string()))?;
    let mut magic_buf = vec![0u8; 64.min(size as usize)];
    file.read_exact(&mut magic_buf)
        .map_err(|e| ValidationError::NotReadable(e.to_string()))?;

    let canonical_path = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("unknown")
        .to_string();
    let extension = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    let (detected_type, extension_matches_magic) = detect_magic_type(&magic_buf, &extension);

    let modified_epoch_secs = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64);

    Ok(ValidatedFileInput {
        canonical_path,
        file_name,
        size_bytes: size,
        extension,
        magic_bytes: magic_buf,
        detected_type,
        extension_matches_magic,
        modified_epoch_secs,
    })
}

pub fn validate_and_sanitize_url(raw_url: &str) -> Result<ValidatedUrlInput, ValidationError> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() || trimmed.len() > 2048 {
        return Err(ValidationError::InvalidUrl(
            "URL must be between 1 and 2048 characters".to_string(),
        ));
    }

    let parsed = Url::parse(trimmed).map_err(|e| ValidationError::InvalidUrl(e.to_string()))?;
    let scheme = parsed.scheme().to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(ValidationError::DisallowedUrlScheme(scheme));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| ValidationError::InvalidUrl("URL has no host".to_string()))?
        .to_string();

    // Query values and fragments can carry session identifiers, reset links,
    // user IDs, or one-off tokens under arbitrary parameter names. Treat every
    // query as potentially sensitive instead of relying on a key-name list.
    let had_sensitive_params = !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some();

    let mut sanitized = parsed.clone();
    let _ = sanitized.set_username("");
    let _ = sanitized.set_password(None);
    sanitized.set_fragment(None);
    sanitized.set_query(None);

    // Reputation providers receive only the query-free URL. URLScan receives
    // the validated host separately and never gets the target path.
    let passive_lookup_url = sanitized.to_string();

    let path = parsed.path().to_string();
    let lower_path = path.to_ascii_lowercase();
    let looks_like_direct_binary_download = [
        ".exe", ".dll", ".msi", ".ps1", ".bat", ".cmd", ".vbs", ".js", ".zip", ".rar", ".7z",
        ".iso", ".scr", ".apk",
    ]
    .iter()
    .any(|ext| lower_path.ends_with(ext));

    Ok(ValidatedUrlInput {
        sanitized_url: sanitized.to_string(),
        passive_lookup_url,
        scheme,
        host,
        path,
        had_sensitive_params,
        looks_like_direct_binary_download,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_strips_credentials_and_tokens() {
        let res = validate_and_sanitize_url(
            "https://user:pass@example.com/dl/app.exe?token=secret123&v=2#frag",
        )
        .expect("valid url");
        assert!(res.had_sensitive_params);
        assert!(res.looks_like_direct_binary_download);
        assert!(!res.sanitized_url.contains("secret123"));
        assert!(!res.sanitized_url.contains("pass"));
        assert_eq!(res.sanitized_url, "https://example.com/dl/app.exe");
        assert_eq!(res.passive_lookup_url, res.sanitized_url);
        assert!(!res.sanitized_url.contains("v=2"));
    }

    #[test]
    fn url_strips_arbitrary_query_names_from_history_and_provider_lookups() {
        let res = validate_and_sanitize_url("https://example.com/account/alice?x=private-id")
            .expect("valid url");
        assert!(res.had_sensitive_params);
        assert_eq!(res.sanitized_url, "https://example.com/account/alice");
        assert_eq!(res.passive_lookup_url, "https://example.com/account/alice");
        assert!(!res.sanitized_url.contains("private-id"));
    }

    #[test]
    fn fragment_only_redaction_is_reported_as_a_privacy_action() {
        let res = validate_and_sanitize_url("https://example.com/page#private-section")
            .expect("valid url");
        assert!(res.had_sensitive_params);
        assert_eq!(res.sanitized_url, "https://example.com/page");
    }

    #[test]
    fn url_rejects_javascript_scheme() {
        let err = validate_and_sanitize_url("javascript:alert(1)").unwrap_err();
        assert!(matches!(err, ValidationError::DisallowedUrlScheme(_)));
    }
}
