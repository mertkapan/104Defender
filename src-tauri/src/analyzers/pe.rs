use chrono::{TimeZone, Utc};
use goblin::pe::PE;
use std::collections::BTreeMap;
use std::path::Path;

use crate::analyzers::hash::shannon_entropy_slice;
use crate::models::{PeImportInfo, PeMetadata, PeSectionInfo};
use crate::security::redaction::SecretRedactor;

const SUSPICIOUS_API_LIST: &[&str] = &[
    "VirtualAllocEx",
    "WriteProcessMemory",
    "CreateRemoteThread",
    "NtCreateThreadEx",
    "QueueUserAPC",
    "SetThreadContext",
    "ResumeThread",
    "OpenProcess",
    "ReadProcessMemory",
    "MiniDumpWriteDump",
    "CryptUnprotectData",
    "RegSetValueEx",
    "CreateService",
    "StartService",
    "ShellExecute",
    "WinExec",
    "URLDownloadToFile",
    "InternetOpen",
    "HttpSendRequest",
    "WinHttpSendRequest",
    "WSAStartup",
    "SetWindowsHookEx",
    "GetAsyncKeyState",
    "IsDebuggerPresent",
    "CheckRemoteDebuggerPresent",
    "AddVectoredExceptionHandler",
];

fn section_characteristics_labels(ch: u32) -> Vec<String> {
    let mut labels = Vec::new();
    if ch & 0x2000_0000 != 0 {
        labels.push("MEM_EXECUTE".to_string());
    }
    if ch & 0x4000_0000 != 0 {
        labels.push("MEM_READ".to_string());
    }
    if ch & 0x8000_0000 != 0 {
        labels.push("MEM_WRITE".to_string());
    }
    if ch & 0x0000_0020 != 0 {
        labels.push("CNT_CODE".to_string());
    }
    if ch & 0x0000_0040 != 0 {
        labels.push("CNT_INITIALIZED_DATA".to_string());
    }
    if ch & 0x0000_0080 != 0 {
        labels.push("CNT_UNINITIALIZED_DATA".to_string());
    }
    labels
}

fn subsystem_name(sub: u16) -> String {
    match sub {
        1 => "Native".to_string(),
        2 => "Windows GUI".to_string(),
        3 => "Windows CUI (Console)".to_string(),
        5 => "OS/2 CUI".to_string(),
        7 => "POSIX CUI".to_string(),
        9 => "Windows CE GUI".to_string(),
        10 => "EFI Application".to_string(),
        11 => "EFI Boot Service Driver".to_string(),
        12 => "EFI Runtime Driver".to_string(),
        14 => "Xbox".to_string(),
        16 => "Windows Boot Application".to_string(),
        other => format!("Subsystem({})", other),
    }
}

fn machine_name(machine: u16) -> String {
    match machine {
        0x014c => "x86 (I386)".to_string(),
        0x8664 => "x64 (AMD64)".to_string(),
        0x01c4 => "ARM Thumb-2".to_string(),
        0xaa64 => "ARM64 (AArch64)".to_string(),
        other => format!("0x{:04X}", other),
    }
}

pub fn analyze_pe_file(path: &Path) -> Result<Option<PeMetadata>, String> {
    use std::io::Read;
    let file = std::fs::File::open(path)
        .map_err(|e| format!("Failed to open file for PE parsing: {e}"))?;
    let total_size = file.metadata().map(|m| m.len()).unwrap_or(0);
    // Read bounded prefix (up to 48 MiB) so multi-hundred-MB installers with huge overlays parse without OOM.
    let cap = (48 * 1024 * 1024_u64).min(total_size) as usize;
    let mut bytes = Vec::with_capacity(cap.min(4 * 1024 * 1024));
    file.take(48 * 1024 * 1024)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("Failed to read file for PE parsing: {e}"))?;
    analyze_pe_bytes(&bytes, total_size)
}

pub fn analyze_pe_bytes(bytes: &[u8], total_file_size: u64) -> Result<Option<PeMetadata>, String> {
    if bytes.len() < 64 || &bytes[0..2] != b"MZ" {
        return Ok(None);
    }

    let pe = match PE::parse(bytes) {
        Ok(pe) => pe,
        Err(e) => return Err(format!("Malformed or non-standard PE header: {e}")),
    };

    let machine = machine_name(pe.header.coff_header.machine);
    let is_64bit = pe.is_64;
    let is_dll = pe.is_lib;

    let subsystem = pe
        .header
        .optional_header
        .as_ref()
        .map(|oh| subsystem_name(oh.windows_fields.subsystem))
        .unwrap_or_else(|| "Unknown".to_string());

    let ts = pe.header.coff_header.time_date_stamp;
    let compile_timestamp = if ts > 0 {
        Utc.timestamp_opt(ts as i64, 0)
            .single()
            .map(|dt| dt.to_rfc3339())
    } else {
        None
    };

    let entry_point = format!("0x{:08X}", pe.entry);
    let image_base = format!("0x{:016X}", pe.image_base);

    let has_clr_dotnet = pe
        .header
        .optional_header
        .as_ref()
        .and_then(|oh| oh.data_directories.get_clr_runtime_header())
        .is_some_and(|dd| dd.virtual_address != 0 && dd.size != 0);

    let has_tls_callbacks = pe
        .tls_data
        .as_ref()
        .is_some_and(|t| !t.callbacks.is_empty());

    let mut max_raw_end: u64 = 0;
    let mut sections = Vec::with_capacity(pe.sections.len());
    for sec in &pe.sections {
        let name = String::from_utf8_lossy(&sec.name)
            .trim_end_matches('\0')
            .to_string();
        let start = sec.pointer_to_raw_data as usize;
        let size = sec.size_of_raw_data as usize;
        let end = start.saturating_add(size).min(bytes.len());
        if end as u64 > max_raw_end {
            max_raw_end = end as u64;
        }
        let entropy = if start < bytes.len() && end > start {
            shannon_entropy_slice(&bytes[start..end])
        } else {
            0.0
        };
        sections.push(PeSectionInfo {
            name,
            virtual_address: format!("0x{:08X}", sec.virtual_address),
            virtual_size: sec.virtual_size,
            raw_size: sec.size_of_raw_data,
            entropy,
            characteristics: section_characteristics_labels(sec.characteristics),
        });
    }

    let file_len = total_file_size.max(bytes.len() as u64);
    let cert_end = pe
        .header
        .optional_header
        .as_ref()
        .and_then(|oh| oh.data_directories.get_certificate_table())
        .map(|dd| (dd.virtual_address as u64).saturating_add(dd.size as u64))
        .unwrap_or(0);
    let covered_end = max_raw_end.max(cert_end);
    let has_overlay = file_len > covered_end && (file_len - covered_end) > 16;
    let overlay_size = if has_overlay {
        file_len - covered_end
    } else {
        0
    };

    let pdb_path_redacted = pe
        .debug_data
        .as_ref()
        .and_then(|dd| dd.codeview_pdb70_debug_info.as_ref())
        .map(|cv| {
            let raw = String::from_utf8_lossy(cv.filename)
                .trim_end_matches('\0')
                .to_string();
            SecretRedactor::redact_str(&raw)
        })
        .filter(|s| !s.is_empty());

    let mut import_map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut suspicious_apis = Vec::new();
    for imp in &pe.imports {
        let dll = imp.dll.to_string();
        let fn_name = imp.name.to_string();
        if SUSPICIOUS_API_LIST
            .iter()
            .any(|s| fn_name.eq_ignore_ascii_case(s) || fn_name.starts_with(s))
            && !suspicious_apis.contains(&fn_name)
        {
            suspicious_apis.push(fn_name.clone());
        }
        import_map.entry(dll).or_default().push(fn_name);
    }

    let imports: Vec<PeImportInfo> = import_map
        .into_iter()
        .map(|(dll, functions)| PeImportInfo { dll, functions })
        .collect();

    let exports: Vec<String> = pe
        .exports
        .iter()
        .filter_map(|e| e.name.map(|n| n.to_string()))
        .take(200)
        .collect();

    Ok(Some(PeMetadata {
        machine,
        is_64bit,
        is_dll,
        subsystem,
        compile_timestamp,
        entry_point,
        image_base,
        has_clr_dotnet,
        has_tls_callbacks,
        has_overlay,
        overlay_size,
        pdb_path_redacted,
        imphash_note: Some(format!("{} DLL(s) imported", imports.len())),
        sections,
        imports,
        exports,
        suspicious_apis,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn analyzes_system_notepad_or_kernel32_read_only() {
        let candidate = Path::new(r"C:\Windows\System32\notepad.exe");
        if candidate.exists() {
            let meta = analyze_pe_file(candidate)
                .expect("should parse notepad")
                .expect("should be PE");
            assert!(meta.is_64bit);
            assert!(!meta.imports.is_empty());
            assert!(!meta.sections.is_empty());
        }
    }
}
