use tars_core::codec::{Buffer, Reader, TarsDecode, TarsEncode, TarsType};
use tars_core::{consts, TarsError};

#[test]
fn s1_negative_simple_list_length_returns_codec_error() {
    // tag 0, SimpleList (13) -> 0x0D; inner Byte (0) -> 0x00; length tag 0, Byte (0), value -1 (0xFF)
    let payload = [0x0Du8, 0x00, 0x00, 0xFF];
    let mut reader = Reader::new(&payload);
    let err = reader.read_bytes(0, true).unwrap_err();
    assert!(matches!(err, TarsError::Codec(_)), "unexpected error: {:?}", err);
}

#[test]
fn s1_negative_list_and_map_length_returns_codec_error() {
    // List (9) with negative size -5
    let list_payload = [0x09u8, 0x00, (-5i8) as u8];
    let mut reader = Reader::new(&list_payload);
    assert!(matches!(reader.read_bytes(0, true), Err(TarsError::Codec(_))));

    let mut reader = Reader::new(&list_payload);
    assert!(matches!(reader.read_list_begin(0, true), Err(TarsError::Codec(_))));

    // Map (8) with negative size -1
    let map_payload = [0x08u8, 0x00, 0xFF];
    let mut reader = Reader::new(&map_payload);
    assert!(matches!(reader.read_map_begin(0, true), Err(TarsError::Codec(_))));

    let mut reader = Reader::new(&map_payload);
    assert!(matches!(reader.read_string_map(0, true), Err(TarsError::Codec(_))));
}

#[test]
fn s2_deeply_nested_struct_begin_does_not_stack_overflow() {
    // 50,000 consecutive StructBegin (tag 0, type 10 = 0x0A) bytes
    let payload = vec![0x0Au8; 50_000];
    let mut reader = Reader::new(&payload);
    // Asking for tag 1 forces skip_to_tag -> skip_field -> skip_to_struct_end recursion
    let err = reader.read_int32(1, false).unwrap_err();
    assert!(
        matches!(err, TarsError::Codec(ref msg) if msg.contains("nesting depth")),
        "expected nesting depth error, got: {:?}",
        err
    );
}

#[test]
fn s3_huge_string4_and_simple_list_length_rejected_without_allocation() {
    // tag 0, String4 (7) = 0x07, followed by length = 0xE000_0000 (~3.75 GB), 4 bytes left
    let payload = [0x07u8, 0xE0, 0x00, 0x00, 0x00, b'a', b'b', b'c', b'd'];
    let mut reader = Reader::new(&payload);
    let err = reader.read_string(0, true).unwrap_err();
    assert!(
        matches!(err, TarsError::Codec(_)),
        "must return Codec error (not Transport/OOM), got: {:?}",
        err
    );

    // SimpleList claiming 0x7FFF_FFFF bytes
    let sl_payload = [0x0Du8, 0x00, 0x02, 0x7F, 0xFF, 0xFF, 0xFF];
    let mut reader = Reader::new(&sl_payload);
    let err = reader.read_bytes(0, true).unwrap_err();
    assert!(matches!(err, TarsError::Codec(_)), "got: {:?}", err);
}

#[test]
fn s4_skip_out_of_bounds_never_underflows_remaining() {
    // tag 0 String1 claiming 200 bytes when only 2 bytes follow, then ask for tag 1
    let payload = [0x06u8, 200, 0x41, 0x42];
    let mut reader = Reader::new(&payload);
    let err = reader.read_int32(1, false).unwrap_err();
    assert!(matches!(err, TarsError::Codec(_)), "got: {:?}", err);
    assert!(reader.remaining() <= payload.len());
}

#[test]
fn c1_unsigned_integers_widen_per_tars_spec() {
    let mut buf = Buffer::new();
    200u8.encode(&mut buf, 0).unwrap();
    50_000u16.encode(&mut buf, 1).unwrap();
    3_000_000_000u32.encode(&mut buf, 2).unwrap();
    u64::MAX.encode(&mut buf, 3).unwrap();

    let data = buf.to_bytes();

    // Decode via TarsDecode
    let mut reader = Reader::new(&data);
    assert_eq!(u8::decode(&mut reader, 0, true).unwrap(), 200u8);
    assert_eq!(u16::decode(&mut reader, 1, true).unwrap(), 50_000u16);
    assert_eq!(u32::decode(&mut reader, 2, true).unwrap(), 3_000_000_000u32);
    assert_eq!(u64::decode(&mut reader, 3, true).unwrap(), u64::MAX);

    // Verify wire compatibility with widened signed types (as read by TarsCpp/TarsGo)
    let mut reader = Reader::new(&data);
    assert_eq!(reader.read_int16(0, true).unwrap(), 200i16);
    assert_eq!(reader.read_int32(1, true).unwrap(), 50_000i32);
    assert_eq!(reader.read_int64(2, true).unwrap(), 3_000_000_000i64);

    // Ensure high nibble is tag and low nibble is type (C7)
    let mut head_buf = Buffer::new();
    head_buf.write_head(TarsType::Int, 5).unwrap();
    assert_eq!(head_buf.as_bytes(), &[(5 << 4) | 2]);
}

#[test]
fn official_basef_constants_match_spec() {
    assert_eq!(consts::TARS_VERSION, 1);
    assert_eq!(consts::TUP_VERSION, 3);
    assert_eq!(consts::XML_VERSION, 4);
    assert_eq!(consts::JSON_VERSION, 5);

    assert_eq!(consts::TARS_SERVER_SUCCESS, 0);
    assert_eq!(consts::TARS_SERVER_DECODE_ERR, -1);
    assert_eq!(consts::TARS_SERVER_ENCODE_ERR, -2);
    assert_eq!(consts::TARS_SERVER_NO_FUNC_ERR, -3);
    assert_eq!(consts::TARS_SERVER_NO_SERVANT_ERR, -4);
    assert_eq!(consts::TARS_SERVER_RESET_GRID, -5);
    assert_eq!(consts::TARS_SERVER_QUEUE_TIMEOUT, -6);
    assert_eq!(consts::TARS_INVOKE_TIMEOUT, -7);
    assert_eq!(consts::TARS_ASYNC_CALL_TIMEOUT, -7);
    assert_eq!(consts::TARS_PROXY_CONNECT_ERR, -8);
    assert_eq!(consts::TARS_SERVER_OVERLOAD, -9);
    assert_eq!(consts::TARS_ADAPTER_NULL, -10);
    assert_eq!(consts::TARS_INVOKE_BY_INVALID_ESET, -11);
    assert_eq!(consts::TARS_CLIENT_DECODE_ERR, -12);
    assert_eq!(consts::TARS_SEND_REQUEST_ERR, -13);
    assert_eq!(consts::TARS_SERVER_UNKNOWN_ERR, -99);

    assert_eq!(consts::TARS_MESSAGE_TYPE_NULL, 0x00);
    assert_eq!(consts::TARS_MESSAGE_TYPE_HASH, 0x01);
    assert_eq!(consts::TARS_MESSAGE_TYPE_GRID, 0x02);
    assert_eq!(consts::TARS_MESSAGE_TYPE_DYED, 0x04);
    assert_eq!(consts::TARS_MESSAGE_TYPE_SAMPLE, 0x08);
    assert_eq!(consts::TARS_MESSAGE_TYPE_ASYNC, 0x10);
    assert_eq!(consts::TARS_MESSAGE_TYPE_SET_NAME, 0x80);
    assert_eq!(consts::TARS_MESSAGE_TYPE_TRACE, 0x100);
}

#[test]
fn read_into_preserves_nonzero_defaults_when_absent() {
    let buf = Buffer::new();
    let mut reader = Reader::new(buf.as_bytes());

    let mut b = true;
    let mut i8v = -5i8;
    let mut i16v = -500i16;
    let mut i32v = 42i32;
    let mut i64v = 999i64;
    let mut u8v = 7u8;
    let mut u16v = 700u16;
    let mut u32v = 70_000u32;
    let mut f32v = 1.5f32;
    let mut f64v = 2.5f64;
    let mut s = "keep".to_string();
    let mut sl = "keep_lossy".to_string();
    let mut bytes = vec![1u8, 2, 3];

    assert!(!reader.read_bool_into(&mut b, 0, false).unwrap());
    assert!(!reader.read_int8_into(&mut i8v, 1, false).unwrap());
    assert!(!reader.read_int16_into(&mut i16v, 2, false).unwrap());
    assert!(!reader.read_int32_into(&mut i32v, 3, false).unwrap());
    assert!(!reader.read_int64_into(&mut i64v, 4, false).unwrap());
    assert!(!reader.read_uint8_into(&mut u8v, 5, false).unwrap());
    assert!(!reader.read_uint16_into(&mut u16v, 6, false).unwrap());
    assert!(!reader.read_uint32_into(&mut u32v, 7, false).unwrap());
    assert!(!reader.read_float_into(&mut f32v, 8, false).unwrap());
    assert!(!reader.read_double_into(&mut f64v, 9, false).unwrap());
    assert!(!reader.read_string_into(&mut s, 10, false).unwrap());
    assert!(!reader.read_string_lossy_into(&mut sl, 11, false).unwrap());
    assert!(!reader.read_bytes_into(&mut bytes, 12, false).unwrap());

    assert!(b);
    assert_eq!(i8v, -5);
    assert_eq!(i16v, -500);
    assert_eq!(i32v, 42);
    assert_eq!(i64v, 999);
    assert_eq!(u8v, 7);
    assert_eq!(u16v, 700);
    assert_eq!(u32v, 70_000);
    assert_eq!(f32v, 1.5);
    assert_eq!(f64v, 2.5);
    assert_eq!(s, "keep");
    assert_eq!(sl, "keep_lossy");
    assert_eq!(bytes, vec![1, 2, 3]);
}

#[test]
fn non_utf8_string_lossy_and_raw_bytes() {
    let gbk_bytes = vec![0xC4, 0xE3, 0xBA, 0xC3]; // GBK "你好" (invalid UTF-8)
    let mut buf = Buffer::new();
    buf.write_string_bytes(&gbk_bytes, 0).unwrap();

    // Strict UTF-8 fails
    let mut r1 = Reader::new(buf.as_bytes());
    assert!(matches!(r1.read_string(0, true), Err(TarsError::Codec(_))));

    // Lossy succeeds
    let mut r2 = Reader::new(buf.as_bytes());
    let lossy = r2.read_string_lossy(0, true).unwrap();
    assert!(lossy.contains('\u{FFFD}'));

    // Raw bytes returns exact bytes
    let mut r3 = Reader::new(buf.as_bytes());
    assert_eq!(r3.read_string_bytes(0, true).unwrap(), gbk_bytes);
}

#[test]
fn simple_list_and_list_head_validation_and_unsigned_bytes() {
    // SimpleList with invalid inner type (Int=2 instead of Byte=0)
    let bad_inner_ty = [0x0Du8, 0x02, 0x00, 0x01, 0x41];
    assert!(matches!(
        Reader::new(&bad_inner_ty).read_bytes(0, true),
        Err(TarsError::Codec(_))
    ));
    // Same when skipping SimpleList
    assert!(matches!(
        Reader::new(&bad_inner_ty).read_int32(1, false),
        Err(TarsError::Codec(_))
    ));

    // SimpleList with invalid inner tag (tag=1, Byte=0 => 0x10)
    let bad_inner_tag = [0x0Du8, 0x10, 0x00, 0x01, 0x41];
    assert!(matches!(
        Reader::new(&bad_inner_tag).read_bytes(0, true),
        Err(TarsError::Codec(_))
    ));

    // List with invalid element tag (tag=1, Byte=0 => 0x10)
    let bad_list_tag = [0x09u8, 0x00, 0x01, 0x10, 0x41];
    assert!(matches!(
        Reader::new(&bad_list_tag).read_bytes(0, true),
        Err(TarsError::Codec(_))
    ));

    // Valid List of unsigned bytes (0 via ZeroTag, 100 via Byte, 200 via Short)
    let mut buf = Buffer::new();
    buf.write_list(3, 0).unwrap();
    buf.write_uint8(0, 0).unwrap();
    buf.write_uint8(100, 0).unwrap();
    buf.write_uint8(200, 0).unwrap();
    let decoded = Reader::new(buf.as_bytes()).read_bytes(0, true).unwrap();
    assert_eq!(decoded, vec![0u8, 100, 200]);
}

#[test]
fn float_and_double_preserve_negative_zero() {
    let mut buf = Buffer::new();
    buf.write_float(-0.0f32, 0).unwrap();
    buf.write_double(-0.0f64, 1).unwrap();

    let mut reader = Reader::new(buf.as_bytes());
    let f = reader.read_float(0, true).unwrap();
    let d = reader.read_double(1, true).unwrap();
    assert!(f.is_sign_negative() && f == 0.0);
    assert!(d.is_sign_negative() && d == 0.0);
}

#[test]
fn tars_decode_collections_roundtrip() {
    use std::collections::HashMap;

    let v_i8: Vec<i8> = vec![-128, 0, 42, 127];
    let v_i32: Vec<i32> = vec![-100_000, 0, 100_000];
    let v_i64: Vec<i64> = vec![i64::MIN, 0, i64::MAX];
    let v_str: Vec<String> = vec!["a".into(), "bb".into(), "ccc".into()];
    let mut map: HashMap<i32, String> = HashMap::new();
    map.insert(1, "one".into());
    map.insert(2, "two".into());

    let mut buf = Buffer::new();
    v_i8.encode(&mut buf, 0).unwrap();
    v_i32.encode(&mut buf, 1).unwrap();
    v_i64.encode(&mut buf, 2).unwrap();
    v_str.encode(&mut buf, 3).unwrap();
    map.encode(&mut buf, 4).unwrap();

    let mut reader = Reader::new(buf.as_bytes());
    assert_eq!(Vec::<i8>::decode(&mut reader, 0, true).unwrap(), v_i8);
    assert_eq!(Vec::<i32>::decode(&mut reader, 1, true).unwrap(), v_i32);
    assert_eq!(Vec::<i64>::decode(&mut reader, 2, true).unwrap(), v_i64);
    assert_eq!(Vec::<String>::decode(&mut reader, 3, true).unwrap(), v_str);
    assert_eq!(
        HashMap::<i32, String>::decode(&mut reader, 4, true).unwrap(),
        map
    );
}

#[test]
fn runtime_max_package_length_controls_parse_package() {
    use tars_core::codec::{max_package_length, parse_package, set_max_package_length, PackageStatus};

    let original = max_package_length();
    assert_eq!(original, 10 * 1024 * 1024);

    set_max_package_length(16);
    let oversized = [0, 0, 0, 20, 1, 2, 3, 4];
    assert_eq!(parse_package(&oversized), (0, PackageStatus::Error));

    let valid = [0, 0, 0, 8, 1, 2, 3, 4];
    assert_eq!(parse_package(&valid), (8, PackageStatus::Full));

    set_max_package_length(original);
    assert_eq!(max_package_length(), 10 * 1024 * 1024);
}
