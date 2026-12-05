use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, Result};

const DEFAULT_FINGERPRINTS: &[&str] = &["QEMU", "BOCHS", "BXPC", "OVMF", "EDK II", "Red Hat"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OvmfStringFinding {
    pub pattern: String,
    pub encoding: String,
    pub count: usize,
    pub first_offset: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OvmfAuditReport {
    pub binary_path: PathBuf,
    pub size_bytes: u64,
    pub findings: Vec<OvmfStringFinding>,
    pub clean: bool,
}

/// Recommended exact-length ASCII/UTF-16LE replacements for `OVMF_CODE.fd` stealth copies.
pub fn default_ovmf_replacements() -> Vec<(&'static str, &'static str)> {
    vec![
        ("QEMU", "DELL"),
        ("BOCHS", "INTEL"),
        ("BXPC", "CBX3"),
        ("OVMF", "UEFI"),
        ("EDK II", "BIOS  "),
        ("Red Hat", "DellInc"),
    ]
}

/// Audits an OVMF UEFI binary file for residual QEMU/Bochs/EDK2 fingerprint strings.
pub fn audit_ovmf_file(path: impl AsRef<Path>) -> Result<OvmfAuditReport> {
    let path = path.as_ref();
    let data = fs::read(path)?;
    let findings = audit_ovmf_bytes(&data);
    let clean = findings.is_empty();
    Ok(OvmfAuditReport {
        binary_path: path.to_path_buf(),
        size_bytes: data.len() as u64,
        findings,
        clean,
    })
}

/// Scans raw firmware bytes for ASCII and UTF-16LE virtualization fingerprints.
pub fn audit_ovmf_bytes(data: &[u8]) -> Vec<OvmfStringFinding> {
    let mut findings = Vec::new();
    for &pat in DEFAULT_FINGERPRINTS {
        let ascii_hits = find_all_subslice(data, pat.as_bytes());
        if !ascii_hits.is_empty() {
            findings.push(OvmfStringFinding {
                pattern: pat.to_string(),
                encoding: "ASCII".into(),
                count: ascii_hits.len(),
                first_offset: ascii_hits[0],
            });
        }

        let utf16 = to_utf16le_bytes(pat);
        let u16_hits = find_all_subslice(data, &utf16);
        if !u16_hits.is_empty() {
            findings.push(OvmfStringFinding {
                pattern: pat.to_string(),
                encoding: "UTF-16LE".into(),
                count: u16_hits.len(),
                first_offset: u16_hits[0],
            });
        }
    }
    findings
}

/// Creates a stealth-patched copy of `src` at `dst` using exact-length string replacements.
pub fn patch_ovmf_copy(
    src: impl AsRef<Path>,
    dst: impl AsRef<Path>,
    replacements: &[(&str, &str)],
) -> Result<usize> {
    let mut data = fs::read(src.as_ref())?;
    let count = patch_ovmf_bytes(&mut data, replacements)?;
    let dst = dst.as_ref();
    if let Some(parent) = dst.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    fs::write(dst, data)?;
    Ok(count)
}

/// Replaces matching ASCII and UTF-16LE byte sequences in-place while preserving exact binary layout.
pub fn patch_ovmf_bytes(data: &mut [u8], replacements: &[(&str, &str)]) -> Result<usize> {
    for (needle, repl) in replacements {
        if needle.len() != repl.len() || needle.chars().count() != repl.chars().count() {
            return Err(CoreError::InvalidConfig(format!(
                "OVMF replacement '{needle}' -> '{repl}' must preserve exact byte and char length"
            )));
        }
    }

    let mut total = 0usize;
    for (needle, repl) in replacements {
        total += replace_all_exact(data, needle.as_bytes(), repl.as_bytes());
        let n_u16 = to_utf16le_bytes(needle);
        let r_u16 = to_utf16le_bytes(repl);
        total += replace_all_exact(data, &n_u16, &r_u16);
    }
    Ok(total)
}

fn find_all_subslice(haystack: &[u8], needle: &[u8]) -> Vec<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return Vec::new();
    }
    let mut positions = Vec::new();
    let mut i = 0;
    while i + needle.len() <= haystack.len() {
        if &haystack[i..i + needle.len()] == needle {
            positions.push(i);
            i += needle.len();
        } else {
            i += 1;
        }
    }
    positions
}

fn replace_all_exact(data: &mut [u8], needle: &[u8], repl: &[u8]) -> usize {
    if needle.is_empty() || data.len() < needle.len() {
        return 0;
    }
    let mut count = 0;
    let mut i = 0;
    while i + needle.len() <= data.len() {
        if &data[i..i + needle.len()] == needle {
            data[i..i + needle.len()].copy_from_slice(repl);
            count += 1;
            i += needle.len();
        } else {
            i += 1;
        }
    }
    count
}

fn to_utf16le_bytes(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() * 2);
    for unit in s.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out
}
