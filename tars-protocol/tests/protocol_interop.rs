use tars_protocol::endpoint::{parse_endpoint_string, parse_obj_name, WeightType};
use tars_protocol::protocol::{MessageType, ResponsePacket, ReturnCode, TarsVersion};

#[test]
fn c2_ipv6_obj_name_and_address_formatting() {
    let (name, eps) = parse_obj_name(
        "App.Server.Obj@tcp -h ::1 -p 10000 -t 3000:ssl -h 2001:db8::1 -p 10443 -w 200 -v 1 -e 1 -s sz.a.1",
    );
    assert_eq!(name, "App.Server.Obj");
    assert_eq!(eps.len(), 2);

    assert_eq!(eps[0].host, "::1");
    assert_eq!(eps[0].port, 10000);
    assert_eq!(eps[0].address(), "[::1]:10000");
    assert_eq!(eps[0].hash_key(), "::1");
    assert!(eps[0].is_tcp());
    assert_eq!(eps[0].raw_weight, -1);
    assert_eq!(eps[0].weight, 0);

    assert_eq!(eps[1].host, "2001:db8::1");
    assert_eq!(eps[1].port, 10443);
    assert_eq!(eps[1].address(), "[2001:db8::1]:10443");
    assert_eq!(eps[1].hash_key(), "2001:db8::1");
    assert!(eps[1].is_tcp());
    assert!(eps[1].is_ssl());
    // Weight > 100 with weight_type != 0 clamps to 100 (matching TarsGo parse.go:32-34)
    assert_eq!(eps[1].weight, 100);
    assert_eq!(eps[1].get_weight_type(), WeightType::StaticWeight);
    assert_eq!(eps[1].auth_type, 1);
    assert_eq!(eps[1].set_id, "sz.a.1");
}

#[test]
fn c3_parse_endpoint_weight_sentinel_and_clamping() {
    let ep = parse_endpoint_string("tcp -h 127.0.0.1 -p 8080").unwrap();
    assert_eq!(ep.raw_weight, -1);
    assert_eq!(ep.weight, 0);
    assert_eq!(ep.timeout, 3000);
    assert_eq!(ep.get_weight_type(), WeightType::Loop);

    let ep_static = parse_endpoint_string("tcp -h 127.0.0.1 -p 8080 -v 1").unwrap();
    assert_eq!(ep_static.weight, 100);
    assert_eq!(ep_static.get_weight_type(), WeightType::StaticWeight);
}

#[test]
fn protocol_enums_aligned_with_basef() {
    assert_eq!(TarsVersion::Tars.as_i16(), 1);
    assert_eq!(TarsVersion::Tup.as_i16(), 3);
    assert_eq!(TarsVersion::Xml.as_i16(), 4);
    assert_eq!(TarsVersion::Json.as_i16(), 5);

    assert_eq!(MessageType::SAMPLE.0, 0x08);
    assert_eq!(MessageType::TRACE.0, 0x100);

    assert_eq!(ReturnCode::NoFuncError.as_i32(), -3);
    assert_eq!(ReturnCode::QueueTimeout.as_i32(), -6);
    assert_eq!(ReturnCode::InvokeTimeout.as_i32(), -7);
    assert_eq!(ReturnCode::ServerOverload.as_i32(), -9);

    let overload = ResponsePacket::overload(42);
    assert_eq!(overload.i_request_id, 42);
    assert_eq!(overload.i_ret, -9);

    let encoded = overload.encode().unwrap();
    let decoded = ResponsePacket::decode(&encoded).unwrap();
    assert_eq!(decoded.i_request_id, 42);
    assert_eq!(decoded.i_ret, -9);
}
