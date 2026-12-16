#![cfg(all(feature = "compiler", feature = "mmap-reader"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Corrupt-file rejection suite (`docs/ARULE_FORMAT.md` §7 & §8).
//! Systematically breaks every invariant in §7 and verifies `RuleMatcher::from_bytes`
//! returns an error and NEVER panics.

use aether_rules::format::{CHECKSUM_LEN, HEADER_SIZE, SectionKind, offset};
use aether_rules::{AruleError, CompileOptions, RuleMatcher, SourceRule, compile_rules};

fn build_valid_blob() -> Vec<u8> {
    let rules = vec![
        SourceRule::DomainExact {
            domain: "exact.example.com".to_string(),
            target: "REJECT".to_string(),
        },
        SourceRule::DomainKeyword {
            keyword: "ads".to_string(),
            target: "REJECT".to_string(),
        },
        SourceRule::DomainKeyword {
            keyword: "tracker".to_string(),
            target: "Proxy".to_string(),
        },
        SourceRule::IpCidr {
            cidr: "10.0.0.0/24".to_string(),
            target: "DIRECT".to_string(),
            no_resolve: false,
        },
        SourceRule::IpCidr {
            cidr: "198.51.100.0/24".to_string(),
            target: "Proxy".to_string(),
            no_resolve: false,
        },
        SourceRule::IpCidr {
            cidr: "2001:db8::/32".to_string(),
            target: "Proxy".to_string(),
            no_resolve: false,
        },
        SourceRule::Final {
            target: "Proxy".to_string(),
        },
    ];
    let opts = CompileOptions {
        generation: 7,
        groups: vec!["Proxy".to_string()],
        ..Default::default()
    };
    compile_rules(&rules, &opts).expect("compile valid").bytes
}

/// Recomputes and writes the BLAKE3 checksum into bytes `64..96` so structural
/// corruption tests reach §7.4–§7.7 instead of stopping at §7.3.
fn recompute_checksum(buf: &mut [u8]) {
    buf[offset::CHECKSUM..offset::CHECKSUM + CHECKSUM_LEN].fill(0);
    let hash = blake3::hash(buf);
    buf[offset::CHECKSUM..offset::CHECKSUM + CHECKSUM_LEN].copy_from_slice(hash.as_bytes());
}

fn find_section_slot(buf: &[u8], kind: SectionKind) -> (usize, u32, u32, u32) {
    for i in 0..7usize {
        let base = offset::SECTION_TABLE + i * 16;
        let k = u32::from_le_bytes(buf[base..base + 4].try_into().unwrap());
        if k == kind as u32 {
            let count = u32::from_le_bytes(buf[base + 4..base + 8].try_into().unwrap());
            let off = u32::from_le_bytes(buf[base + 8..base + 12].try_into().unwrap());
            let len = u32::from_le_bytes(buf[base + 12..base + 16].try_into().unwrap());
            return (base, count, off, len);
        }
    }
    panic!("section {kind:?} not found");
}

#[test]
fn rejects_too_small_and_size_mismatch() {
    for len in [0usize, 1, 64, HEADER_SIZE - 1] {
        let err = RuleMatcher::from_bytes(vec![0u8; len], None)
            .err()
            .expect("must fail");
        assert!(matches!(err, AruleError::FileTooSmall { .. }));
    }

    let mut blob = build_valid_blob();
    blob.push(0xAA);
    let err = RuleMatcher::from_bytes(blob, None)
        .err()
        .expect("must fail");
    assert!(matches!(err, AruleError::FileSizeMismatch { .. }));
}

#[test]
fn rejects_bad_magic_version_header_size_generation_and_checksum() {
    // Bad magic
    let mut blob = build_valid_blob();
    blob[0] = b'X';
    assert!(matches!(
        RuleMatcher::from_bytes(blob, None).err().unwrap(),
        AruleError::InvalidMagic(_)
    ));

    // Bad format_version (1 and 2 are valid since ADR-0012)
    let mut blob = build_valid_blob();
    blob[offset::FORMAT_VERSION..offset::FORMAT_VERSION + 2].copy_from_slice(&3u16.to_le_bytes());
    assert!(matches!(
        RuleMatcher::from_bytes(blob, None).err().unwrap(),
        AruleError::UnsupportedVersion(3)
    ));

    // Bad header_size
    let mut blob = build_valid_blob();
    blob[offset::HEADER_SIZE..offset::HEADER_SIZE + 2].copy_from_slice(&128u16.to_le_bytes());
    assert!(matches!(
        RuleMatcher::from_bytes(blob, None).err().unwrap(),
        AruleError::InvalidHeaderSize(128)
    ));

    // Generation mismatch
    let blob = build_valid_blob();
    assert!(matches!(
        RuleMatcher::from_bytes(blob, Some(999)).err().unwrap(),
        AruleError::GenerationMismatch {
            expected: 999,
            found: 7
        }
    ));

    // Checksum mismatch (flip 1 bit in payload without recomputing checksum)
    let mut blob = build_valid_blob();
    let last = blob.len() - 1;
    blob[last] ^= 0x01;
    assert_eq!(
        RuleMatcher::from_bytes(blob, None).err().unwrap(),
        AruleError::ChecksumMismatch
    );
}

#[test]
fn rejects_bad_section_table_and_overlaps() {
    // Wrong section_count
    let mut blob = build_valid_blob();
    blob[offset::SECTION_COUNT..offset::SECTION_COUNT + 4].copy_from_slice(&6u32.to_le_bytes());
    recompute_checksum(&mut blob);
    assert!(matches!(
        RuleMatcher::from_bytes(blob, None).err().unwrap(),
        AruleError::InvalidSectionCount(6)
    ));

    // Duplicate section kind
    let mut blob = build_valid_blob();
    let slot0 = offset::SECTION_TABLE;
    let slot1 = offset::SECTION_TABLE + 16;
    let k0 = blob[slot0..slot0 + 4].to_vec();
    blob[slot1..slot1 + 4].copy_from_slice(&k0);
    recompute_checksum(&mut blob);
    assert!(matches!(
        RuleMatcher::from_bytes(blob, None).err().unwrap(),
        AruleError::DuplicateSectionKind(_)
    ));

    // Unaligned section offset
    let mut blob = build_valid_blob();
    let (slot, _, off, _) = find_section_slot(&blob, SectionKind::Actions);
    blob[slot + 8..slot + 12].copy_from_slice(&(off + 1).to_le_bytes());
    recompute_checksum(&mut blob);
    assert!(matches!(
        RuleMatcher::from_bytes(blob, None).err().unwrap(),
        AruleError::InvalidSectionBounds { .. }
    ));

    // Overlapping sections
    let mut blob = build_valid_blob();
    let (_, _, off_fst, _) = find_section_slot(&blob, SectionKind::DomainFst);
    let (slot_kw, _, _, _) = find_section_slot(&blob, SectionKind::Keywords);
    blob[slot_kw + 8..slot_kw + 12].copy_from_slice(&off_fst.to_le_bytes());
    recompute_checksum(&mut blob);
    assert_eq!(
        RuleMatcher::from_bytes(blob, None).err().unwrap(),
        AruleError::OverlappingSections
    );
}

#[test]
fn rejects_corrupt_keywords_section() {
    // Out-of-bounds keyword string offset
    let mut blob = build_valid_blob();
    let (_, _, off, len) = find_section_slot(&blob, SectionKind::Keywords);
    let base = off as usize;
    blob[base..base + 4].copy_from_slice(&(len + 10).to_le_bytes());
    recompute_checksum(&mut blob);
    assert!(matches!(
        RuleMatcher::from_bytes(blob, None).err().unwrap(),
        AruleError::InvalidKeywordsSection(_)
    ));

    // Unsorted keyword priorities (make entry 0 priority > entry 1 priority)
    let mut blob = build_valid_blob();
    let (_, _, off, _) = find_section_slot(&blob, SectionKind::Keywords);
    let base = off as usize;
    blob[base + 8..base + 12].copy_from_slice(&999u32.to_le_bytes());
    recompute_checksum(&mut blob);
    assert!(matches!(
        RuleMatcher::from_bytes(blob, None).err().unwrap(),
        AruleError::InvalidKeywordsSection(_)
    ));
}

#[test]
fn rejects_corrupt_ip_sections() {
    // IPv4 start > end
    let mut blob = build_valid_blob();
    let (_, _, off, _) = find_section_slot(&blob, SectionKind::Ipv4All);
    let base = off as usize;
    blob[base..base + 4].copy_from_slice(&[10, 0, 1, 0]);
    blob[base + 4..base + 8].copy_from_slice(&[10, 0, 0, 1]);
    recompute_checksum(&mut blob);
    assert!(matches!(
        RuleMatcher::from_bytes(blob, None).err().unwrap(),
        AruleError::InvalidIpSection(_)
    ));

    // IPv4 overlapping / out-of-order entries (make entry 1 start == entry 0 start)
    let mut blob = build_valid_blob();
    let (_, _, off, _) = find_section_slot(&blob, SectionKind::Ipv4All);
    let base = off as usize;
    let first_start = blob[base..base + 4].to_vec();
    blob[base + 16..base + 20].copy_from_slice(&first_start);
    recompute_checksum(&mut blob);
    assert!(matches!(
        RuleMatcher::from_bytes(blob, None).err().unwrap(),
        AruleError::InvalidIpSection(_)
    ));

    // IPv6 start > end
    let mut blob = build_valid_blob();
    let (_, _, off, _) = find_section_slot(&blob, SectionKind::Ipv6All);
    let base = off as usize;
    blob[base..base + 16].fill(0xFF);
    blob[base + 16..base + 32].fill(0x00);
    recompute_checksum(&mut blob);
    assert!(matches!(
        RuleMatcher::from_bytes(blob, None).err().unwrap(),
        AruleError::InvalidIpSection(_)
    ));
}

#[test]
fn rejects_out_of_range_action_id() {
    let mut blob = build_valid_blob();
    blob[offset::FINAL_ACTION_ID..offset::FINAL_ACTION_ID + 4]
        .copy_from_slice(&99u32.to_le_bytes());
    recompute_checksum(&mut blob);
    assert!(matches!(
        RuleMatcher::from_bytes(blob, None).err().unwrap(),
        AruleError::InvalidActionId { action_id: 99, .. }
    ));
}
