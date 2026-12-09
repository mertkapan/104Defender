use std::path::Path;

use crate::models::SignatureInfo;

#[cfg(windows)]
fn classify_verification_status(
    status: i32,
    embedded_signature_present: bool,
) -> (bool, bool, String) {
    const TRUST_E_NOSIGNATURE: i32 = 0x800B0100_u32 as i32;
    const TRUST_E_SUBJECT_FORM_UNKNOWN: i32 = 0x800B0003_u32 as i32;
    const TRUST_E_PROVIDER_UNKNOWN: i32 = 0x800B0001_u32 as i32;
    const TRUST_E_EXPLICIT_DISTRUST: i32 = 0x800B0111_u32 as i32;
    const TRUST_E_SUBJECT_NOT_TRUSTED: i32 = 0x800B0004_u32 as i32;
    const CRYPT_E_SECURITY_SETTINGS: i32 = 0x80092026_u32 as i32;

    match status {
        0 => (true, true, "Valid Authenticode signature".to_string()),
        TRUST_E_NOSIGNATURE => (
            embedded_signature_present,
            false,
            if embedded_signature_present {
                "Embedded signature is present but Windows did not verify it".to_string()
            } else {
                "File is not digitally signed".to_string()
            },
        ),
        TRUST_E_SUBJECT_FORM_UNKNOWN | TRUST_E_PROVIDER_UNKNOWN => (
            embedded_signature_present,
            false,
            if embedded_signature_present {
                "Embedded signature is present but could not be verified".to_string()
            } else {
                "File does not contain a verifiable Authenticode signature".to_string()
            },
        ),
        TRUST_E_EXPLICIT_DISTRUST => (
            true,
            false,
            "Signature explicitly distrusted by system policy".to_string(),
        ),
        TRUST_E_SUBJECT_NOT_TRUSTED => (
            true,
            false,
            "Signature is present but subject is not trusted".to_string(),
        ),
        CRYPT_E_SECURITY_SETTINGS => (
            true,
            false,
            "Signature blocked by cryptographic security settings".to_string(),
        ),
        code => (
            embedded_signature_present,
            false,
            if embedded_signature_present {
                format!(
                    "Embedded signature verification failed (WinVerifyTrust 0x{:08X})",
                    code as u32
                )
            } else {
                format!(
                    "No embedded signature was found (WinVerifyTrust 0x{:08X})",
                    code as u32
                )
            },
        ),
    }
}

#[cfg(windows)]
pub fn inspect_authenticode_signature(path: &Path) -> SignatureInfo {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows::core::{GUID, PCWSTR, PWSTR};
    use windows::Win32::Foundation::{HANDLE, HWND};
    use windows::Win32::Security::Cryptography::{
        CertCloseStore, CertFindCertificateInStore, CertFreeCertificateContext, CertGetNameStringW,
        CryptMsgClose, CryptMsgGetParam, CryptQueryObject, CERT_FIND_SUBJECT_CERT,
        CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
        CERT_QUERY_FORMAT_FLAG_BINARY, CERT_QUERY_OBJECT_FILE, CMSG_SIGNER_INFO,
        CMSG_SIGNER_INFO_PARAM, PKCS_7_ASN_ENCODING, X509_ASN_ENCODING,
    };
    use windows::Win32::Security::WinTrust::{
        WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0,
        WINTRUST_DATA_UICONTEXT, WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE,
        WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
    };

    let wide_path: Vec<u16> = OsStr::new(path)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    unsafe {
        let mut file_info = WINTRUST_FILE_INFO {
            cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
            pcwszFilePath: PCWSTR(wide_path.as_ptr()),
            hFile: HANDLE::default(),
            pgKnownSubject: std::ptr::null_mut(),
        };

        let mut trust_data = WINTRUST_DATA {
            cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
            pPolicyCallbackData: std::ptr::null_mut(),
            pSIPClientData: std::ptr::null_mut(),
            dwUIChoice: WTD_UI_NONE,
            fdwRevocationChecks: WTD_REVOKE_NONE,
            dwUnionChoice: WTD_CHOICE_FILE,
            Anonymous: WINTRUST_DATA_0 {
                pFile: &mut file_info,
            },
            dwStateAction: WTD_STATEACTION_VERIFY,
            hWVTStateData: HANDLE::default(),
            pwszURLReference: PWSTR::null(),
            dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
            dwUIContext: WINTRUST_DATA_UICONTEXT(0),
            pSignatureSettings: std::ptr::null_mut(),
        };

        let mut action: GUID = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let status = WinVerifyTrust(
            HWND::default(),
            &mut action,
            (&mut trust_data as *mut WINTRUST_DATA).cast(),
        );

        trust_data.dwStateAction = WTD_STATEACTION_CLOSE;
        let _ = WinVerifyTrust(
            HWND::default(),
            &mut action,
            (&mut trust_data as *mut WINTRUST_DATA).cast(),
        );

        let mut presence_store = windows::Win32::Security::Cryptography::HCERTSTORE::default();
        let mut presence_message: *mut std::ffi::c_void = std::ptr::null_mut();
        let presence_result = CryptQueryObject(
            CERT_QUERY_OBJECT_FILE,
            wide_path.as_ptr().cast(),
            CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
            CERT_QUERY_FORMAT_FLAG_BINARY,
            0,
            None,
            None,
            None,
            Some(&mut presence_store),
            Some(&mut presence_message),
            None,
        );
        let embedded_signature_present = presence_result.is_ok() && !presence_message.is_null();
        if !presence_message.is_null() {
            let _ = CryptMsgClose(Some(presence_message));
        }
        if !presence_store.is_invalid() {
            let _ = CertCloseStore(Some(presence_store), 0);
        }

        let (is_signed, signature_valid, verification_status) =
            classify_verification_status(status, embedded_signature_present);

        let mut signer_subject: Option<String> = None;
        let mut issuer: Option<String> = None;
        let mut timestamp_present = false;

        if is_signed {
            let mut cert_store = windows::Win32::Security::Cryptography::HCERTSTORE::default();
            let mut crypt_msg: *mut std::ffi::c_void = std::ptr::null_mut();
            let q_ok = CryptQueryObject(
                CERT_QUERY_OBJECT_FILE,
                wide_path.as_ptr().cast(),
                CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
                CERT_QUERY_FORMAT_FLAG_BINARY,
                0,
                None,
                None,
                None,
                Some(&mut cert_store),
                Some(&mut crypt_msg),
                None,
            );

            if q_ok.is_ok() && !crypt_msg.is_null() {
                let mut signer_size: u32 = 0;
                if CryptMsgGetParam(crypt_msg, CMSG_SIGNER_INFO_PARAM, 0, None, &mut signer_size)
                    .is_ok()
                    && signer_size > 0
                {
                    let mut buf = vec![0u8; signer_size as usize];
                    if CryptMsgGetParam(
                        crypt_msg,
                        CMSG_SIGNER_INFO_PARAM,
                        0,
                        Some(buf.as_mut_ptr().cast()),
                        &mut signer_size,
                    )
                    .is_ok()
                    {
                        let signer_info = &*(buf.as_ptr().cast::<CMSG_SIGNER_INFO>());
                        timestamp_present = signer_info.UnauthAttrs.cAttr > 0;

                        let cert_info = windows::Win32::Security::Cryptography::CERT_INFO {
                            Issuer: signer_info.Issuer,
                            SerialNumber: signer_info.SerialNumber,
                            ..Default::default()
                        };

                        if !cert_store.is_invalid() {
                            let cert_ctx = CertFindCertificateInStore(
                                cert_store,
                                X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                                0,
                                CERT_FIND_SUBJECT_CERT,
                                Some((&cert_info as *const windows::Win32::Security::Cryptography::CERT_INFO).cast()),
                                None,
                            );
                            if !cert_ctx.is_null() {
                                let mut name_buf = [0u16; 256];
                                let len = CertGetNameStringW(
                                    cert_ctx,
                                    CERT_NAME_SIMPLE_DISPLAY_TYPE,
                                    0,
                                    None,
                                    Some(&mut name_buf),
                                );
                                if len > 1 {
                                    signer_subject = Some(String::from_utf16_lossy(
                                        &name_buf[..(len as usize - 1)],
                                    ));
                                }

                                let mut iss_buf = [0u16; 256];
                                let iss_len = CertGetNameStringW(
                                    cert_ctx,
                                    CERT_NAME_SIMPLE_DISPLAY_TYPE,
                                    windows::Win32::Security::Cryptography::CERT_NAME_ISSUER_FLAG,
                                    None,
                                    Some(&mut iss_buf),
                                );
                                if iss_len > 1 {
                                    issuer = Some(String::from_utf16_lossy(
                                        &iss_buf[..(iss_len as usize - 1)],
                                    ));
                                }

                                let _ = CertFreeCertificateContext(Some(cert_ctx));
                            }
                        }
                    }
                }
                let _ = CryptMsgClose(Some(crypt_msg));
            }
            if !cert_store.is_invalid() {
                let _ = CertCloseStore(Some(cert_store), 0);
            }
        }

        SignatureInfo {
            is_signed,
            signature_valid,
            verification_status,
            signer_subject,
            issuer,
            timestamp_present,
        }
    }
}

#[cfg(not(windows))]
pub fn inspect_authenticode_signature(_path: &Path) -> SignatureInfo {
    SignatureInfo {
        is_signed: false,
        signature_valid: false,
        verification_status: "Authenticode verification is only available on Windows".to_string(),
        signer_subject: None,
        issuer: None,
        timestamp_present: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsigned_temp_file_reports_not_signed() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(tmp.path(), b"MZtest").unwrap();
        let info = inspect_authenticode_signature(tmp.path());
        assert!(!info.is_signed);
        assert!(!info.signature_valid);
    }

    #[test]
    fn unknown_wintrust_error_does_not_prove_a_signature_exists() {
        let (is_signed, signature_valid, _) =
            classify_verification_status(0x80096010_u32 as i32, false);
        assert!(!is_signed);
        assert!(!signature_valid);
    }

    #[test]
    fn failed_digest_keeps_detected_embedded_signature_visible() {
        let (is_signed, signature_valid, _) =
            classify_verification_status(0x80096010_u32 as i32, true);
        assert!(is_signed);
        assert!(!signature_valid);
    }
}

