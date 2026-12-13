use holonomy_core::table::TableError;
use holonomy_core::table::puffin_dv::{
    encode_deletion_vector_blob, encode_puffin_file_with_dv, parse_deletion_vector_blob,
    parse_puffin_file_dvs,
};
use roaring::RoaringTreemap;

#[test]
fn test_deletion_vector_blob_64bit_roundtrip_and_crc_validation() {
    let mut positions = RoaringTreemap::new();
    positions.insert(0);
    positions.insert(42);
    positions.insert(1_048_577);
    positions.insert((u32::MAX as u64) + 17);

    let blob = encode_deletion_vector_blob(&positions).unwrap();
    let decoded = parse_deletion_vector_blob(&blob).unwrap();
    assert_eq!(decoded, positions);

    // Corrupt a payload byte -> must fail closed on CRC32 check
    let mut corrupt_crc = blob.clone();
    corrupt_crc[9] ^= 0xFF;
    let err = parse_deletion_vector_blob(&corrupt_crc).unwrap_err();
    assert!(matches!(err, TableError::CorruptDeletionVector(_)));

    // Corrupt DV blob magic
    let mut bad_magic = blob.clone();
    bad_magic[4] = 0x00;
    let magic_err = parse_deletion_vector_blob(&bad_magic).unwrap_err();
    assert!(matches!(magic_err, TableError::CorruptDeletionVector(_)));
}

#[test]
fn test_puffin_file_dvs_filters_referenced_data_file_and_rejects_compressed_footer() {
    let mut positions = RoaringTreemap::new();
    positions.insert(3);
    positions.insert(9);

    let data_file = "s3://warehouse/db/users/data/00000.parquet";
    let puffin = encode_puffin_file_with_dv(data_file, &positions).unwrap();

    let matched = parse_puffin_file_dvs(&puffin, Some(data_file)).unwrap();
    assert_eq!(matched, positions);

    let unmatched =
        parse_puffin_file_dvs(&puffin, Some("s3://warehouse/db/users/data/00001.parquet")).unwrap();
    assert!(unmatched.is_empty());

    // Set compressed footer flag bit -> must fail closed as UnsupportedPuffinFeature
    let mut compressed_flag_puffin = puffin.clone();
    let len = compressed_flag_puffin.len();
    compressed_flag_puffin[len - 8] = 0x01;
    let err = parse_puffin_file_dvs(&compressed_flag_puffin, Some(data_file)).unwrap_err();
    assert!(matches!(err, TableError::UnsupportedPuffinFeature(_)));

    // Unknown reserved flag bit -> must fail closed as UnsupportedPuffinFeature
    let mut unknown_flag_puffin = puffin;
    unknown_flag_puffin[len - 8] = 0x02;
    let unknown_err = parse_puffin_file_dvs(&unknown_flag_puffin, Some(data_file)).unwrap_err();
    assert!(matches!(
        unknown_err,
        TableError::UnsupportedPuffinFeature(_)
    ));

    // Trailing unconsumed bytes after CRC32 -> must fail closed as CorruptDeletionVector
    let mut trailing_blob = encode_deletion_vector_blob(&positions).unwrap();
    trailing_blob.push(0xAA);
    let trailing_err = parse_deletion_vector_blob(&trailing_blob).unwrap_err();
    assert!(matches!(trailing_err, TableError::CorruptDeletionVector(_)));
}
