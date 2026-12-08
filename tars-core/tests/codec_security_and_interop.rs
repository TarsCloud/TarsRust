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
