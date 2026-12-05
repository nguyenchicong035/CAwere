use vm_core::{
    audit_ovmf_bytes, default_ovmf_replacements, patch_ovmf_bytes,
};

#[test]
fn ovmf_auditor_and_patcher_scrub_ascii_and_utf16le_preserving_size() {
    let mut firmware = Vec::new();
    firmware.extend_from_slice(b"\x00\x01QEMU BIOS BOCHS BXPC EDK II OVMF Red Hat\x00");
    for unit in "QEMU OVMF".encode_utf16() {
        firmware.extend_from_slice(&unit.to_le_bytes());
    }
    let original_len = firmware.len();

    let pre_findings = audit_ovmf_bytes(&firmware);
    assert!(!pre_findings.is_empty());

    let repls = default_ovmf_replacements();
    let count = patch_ovmf_bytes(&mut firmware, &repls).unwrap();
    assert!(count >= 8);
    assert_eq!(firmware.len(), original_len);

    let post_findings = audit_ovmf_bytes(&firmware);
    assert!(
        post_findings.is_empty(),
        "expected clean firmware after patch, got: {post_findings:?}"
    );
}

#[test]
fn ovmf_patcher_rejects_mismatched_lengths() {
    let mut data = b"QEMU".to_vec();
    let err = patch_ovmf_bytes(&mut data, &[("QEMU", "LONGSTRING")]).unwrap_err();
    assert!(err.to_string().contains("exact byte and char length"));
}
