//! Comprehensive unit and integration tests for `TarsProtocol` and platform framework services
//! (`NodeFHelper`, `Admin`, `RConf`, `PropertyReportHelper`, `NotifyHelper`, `TarsHttpServer`,
//! `PushServer` / `PushClient`).

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use parking_lot::Mutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};

use tars_core::codec::{Buffer, Reader, TarsDecode};
use tars_core::{consts, Context, TarsError};
use tars_protocol::protocol::adminf::{
    decode_notify_rsp, encode_notify_req, ADMIN_NOTIFY, ADMIN_SHUTDOWN,
};
use tars_protocol::protocol::configf::{
    ConfigInfo, GetConfigListInfo, CONFIG_LIST_ALL_CONFIG_BY_INFO, CONFIG_LOAD_CONFIG_BY_INFO,
};
use tars_protocol::protocol::nodef::{ServerInfo, NODE_KEEP_ALIVE, NODE_REPORT_VERSION};
use tars_protocol::protocol::notifyf::{
    NotifyLevel as ProtoNotifyLevel, ReportInfo, NOTIFY_REPORT_NOTIFY_INFO,
};
use tars_protocol::protocol::propertyf::{
    decode_prop_map, StatPropMsgBody, StatPropMsgHead, PROPERTY_REPORT_PROP_MSG,
};
use tars_protocol::protocol::statf::{StatMicMsgBody, StatMicMsgHead};
use tars_protocol::{RequestPacket, ResponsePacket};
use tars_rpc::services::{
    Admin, Avg, Count, Distr, HttpResponse, Max, Min, NodeFHelper, NotifyHelper, NotifyLevel,
    PropertyPolicy, PropertyReport, PropertyReportHelper, PushClient, PushFuture, PushServer,
    PushServerHandler, RConf, Sum, TarsHttpConf, TarsHttpMux, TarsHttpServer,
    PROPERTY_REPORT_BATCH_SIZE,
};
use tars_rpc::services::nodef::{
    decode_keep_alive_rsp, decode_report_version_rsp, encode_keep_alive_req,
    encode_report_version_req,
};
use tars_rpc::services::notifyf::encode_report_notify_info_req;
use tars_rpc::services::propertyf::{decode_report_prop_msg_rsp, encode_report_prop_msg_req};
use tars_rpc::services::rconfig::{
    decode_list_all_config_rsp, decode_load_config_rsp, encode_list_all_config_req,
    encode_load_config_req,
};
use tars_rpc::{Communicator, Destroyable, DispatchFuture, TarsDispatch, TarsProtocol};
use tars_transport::filter::Filters;
use tars_transport::transport::{
    ServerProtocolHandler, TarsClientConfig, TarsServer, TarsServerConfig,
};
use tars_util::ServerConfig;

fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Helper to spin up a `TarsServer` backed by a `TarsProtocol<D>` on an ephemeral TCP port.
async fn start_tars_server<D: TarsDispatch + 'static>(
    protocol: TarsProtocol<D>,
) -> (std::net::SocketAddr, Arc<TarsServer>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let cfg = TarsServerConfig::tcp(&addr.to_string())
        .with_gracedown_timeout(Duration::from_secs(2));
    let server = TarsServer::new(Arc::new(protocol), cfg);
    let srv = Arc::clone(&server);
    let handle = tokio::spawn(async move {
        let _ = srv.serve_listener(listener).await;
    });
    (addr, server, handle)
}

// =============================================================================
// 1. TarsProtocol tests
// =============================================================================

struct TestDispatcher {
    dispatch_count: AtomicUsize,
    destroyed: AtomicBool,
}

impl TestDispatcher {
    fn new() -> Self {
        Self {
            dispatch_count: AtomicUsize::new(0),
            destroyed: AtomicBool::new(false),
        }
    }
}

impl Destroyable for TestDispatcher {
    fn destroy(&self) {
        self.destroyed.store(true, Ordering::SeqCst);
    }
}

impl TarsDispatch for TestDispatcher {
    fn dispatch<'a>(&'a self, ctx: &'a Context, req: &'a RequestPacket) -> DispatchFuture<'a> {
        self.dispatch_count.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            match req.s_func_name.as_str() {
                "echo" => {
                    ctx.set_res_status_value("res_st", "ok");
                    ctx.set_res_context_value("res_ctx", "val");
                    if let Some(d) = ctx.get_dyeing_key() {
                        ctx.set_res_status_value("seen_dye", d);
                    }
                    if let Some(t) = ctx.get_trace_key() {
                        ctx.set_res_status_value("seen_trace", t);
                    }
                    if let Some(c) = ctx.get("req_k") {
                        ctx.set_res_context_value("echo_req_k", c);
                    }
                    Ok(ResponsePacket::success(
                        req.i_request_id,
                        req.s_buffer.clone(),
                    ))
                }
                "codec_err" => Err(TarsError::Codec("bad wire payload".into())),
                "generic_err" => Err(TarsError::Protocol("generic failure".into())),
                "server_err" => Err(TarsError::server(consts::TARS_SERVER_NO_FUNC_ERR, "missing")),
                "panic_me" => panic!("intentional handler panic"),
                other => Err(TarsError::server(
                    consts::TARS_SERVER_NO_FUNC_ERR,
                    format!("unknown: {}", other),
                )),
            }
        })
    }
}

#[tokio::test]
async fn test_tars_protocol_ping_timeout_tup_filters_panic_oneway_and_close_msg() {
    let disp = Arc::new(TestDispatcher::new());
    let filter_log: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let stat_log: Arc<Mutex<Vec<(String, String, i32)>>> = Arc::new(Mutex::new(Vec::new()));

    let mut filters = Filters::new();
    {
        let log = Arc::clone(&filter_log);
        filters.register_pre_server_filter(Arc::new(move |ctx, next, imp, req, wc| {
            let log = Arc::clone(&log);
            Box::pin(async move {
                log.lock().push(format!("pre:{}", req.s_func_name));
                next(ctx, imp, req, wc).await
            })
        }));
    }
    {
        let log = Arc::clone(&filter_log);
        filters.register_post_server_filter(Arc::new(move |ctx, next, imp, req, wc| {
            let log = Arc::clone(&log);
            Box::pin(async move {
                log.lock().push(format!("post:{}", req.s_func_name));
                next(ctx, imp, req, wc).await
            })
        }));
    }

    let stat_cb = {
        let log = Arc::clone(&stat_log);
        Arc::new(move |func: &str, master: &str, ret: i32, _cost: i64| {
            log.lock().push((func.to_string(), master.to_string(), ret));
        })
    };

    let proto = TarsProtocol::from_arc(Arc::clone(&disp))
        .with_filters(Arc::new(filters))
        .with_stat_callback(stat_cb);

    // 1. tars_ping short-circuit (skips dispatcher and filters, preserves version & packet type)
    let mut ping_req = RequestPacket::new();
    ping_req.i_request_id = 101;
    ping_req.i_version = consts::TARS_VERSION;
    ping_req.s_func_name = "tars_ping".into();
    let mut ctx = Context::new();
    let raw_rsp = proto.invoke(&mut ctx, &ping_req.encode().unwrap()).await;
    let rsp = ResponsePacket::decode_framed(&raw_rsp).unwrap();
    assert_eq!(rsp.i_request_id, 101);
    assert_eq!(rsp.i_ret, consts::TARS_SERVER_SUCCESS);
    assert_eq!(rsp.i_version, consts::TARS_VERSION);
    assert_eq!(disp.dispatch_count.load(Ordering::SeqCst), 0);
    assert!(filter_log.lock().is_empty());

    // 2. Queue timeout BEFORE dispatch -> TARS_SERVER_QUEUE_TIMEOUT (-6)
    let mut expired_req = RequestPacket::new();
    expired_req.i_request_id = 102;
    expired_req.i_timeout = 50;
    expired_req.s_func_name = "echo".into();
    let mut ctx = Context::new();
    ctx.set_recv_pkg_ts(now_unix_ms() - 500); // queued 500ms ago, timeout was 50ms
    let raw_rsp = proto.invoke(&mut ctx, &expired_req.encode().unwrap()).await;
    let rsp = ResponsePacket::decode_framed(&raw_rsp).unwrap();
    assert_eq!(rsp.i_request_id, 102);
    assert_eq!(rsp.i_ret, consts::TARS_SERVER_QUEUE_TIMEOUT);
    assert_eq!(disp.dispatch_count.load(Ordering::SeqCst), 0);

    // 3. Normal call with filters, dyeing/trace bitflags, and res_status/res_context copy
    let mut echo_req = RequestPacket::new();
    echo_req.i_request_id = 103;
    echo_req.s_func_name = "echo".into();
    echo_req.s_buffer = b"hello".to_vec().into();
    echo_req.context.insert("req_k".into(), "req_v".into());
    echo_req
        .status
        .insert(consts::STATUS_DYED_KEY.into(), "dye-user-1".into());
    echo_req
        .status
        .insert(consts::STATUS_TRACE_KEY.into(), "trace-abc".into());
    echo_req.add_message_type(consts::TARS_MESSAGE_TYPE_DYED);
    echo_req.add_message_type(consts::TARS_MESSAGE_TYPE_TRACE);

    let mut ctx = Context::new();
    let raw_rsp = proto.invoke(&mut ctx, &echo_req.encode().unwrap()).await;
    let rsp = ResponsePacket::decode_framed(&raw_rsp).unwrap();
    assert_eq!(rsp.i_ret, 0);
    assert_eq!(&rsp.s_buffer[..], b"hello");
    assert_eq!(rsp.status.get("res_st").map(String::as_str), Some("ok"));
    assert_eq!(
        rsp.status.get("seen_dye").map(String::as_str),
        Some("dye-user-1")
    );
    assert_eq!(
        rsp.status.get("seen_trace").map(String::as_str),
        Some("trace-abc")
    );
    assert_eq!(rsp.context.get("res_ctx").map(String::as_str), Some("val"));
    assert_eq!(
        rsp.context.get("echo_req_k").map(String::as_str),
        Some("req_v")
    );
    assert_eq!(
        *filter_log.lock(),
        vec!["pre:echo".to_string(), "post:echo".to_string()]
    );

    // 4. Dyeing/trace NOT activated when bitflags are absent
    let mut no_flag_req = RequestPacket::new();
    no_flag_req.i_request_id = 104;
    no_flag_req.s_func_name = "echo".into();
    no_flag_req
        .status
        .insert(consts::STATUS_DYED_KEY.into(), "ignored-dye".into());
    no_flag_req
        .status
        .insert(consts::STATUS_TRACE_KEY.into(), "ignored-trace".into());
    let mut ctx = Context::new();
    let raw_rsp = proto.invoke(&mut ctx, &no_flag_req.encode().unwrap()).await;
    let rsp = ResponsePacket::decode_framed(&raw_rsp).unwrap();
    assert!(!rsp.status.contains_key("seen_dye"));
    assert!(!rsp.status.contains_key("seen_trace"));

    // 5. TUP v3 response encoded as RequestPacket layout via encode_auto()
    let mut tup_req = RequestPacket::new();
    tup_req.i_version = consts::TUP_VERSION;
    tup_req.i_request_id = 105;
    tup_req.s_func_name = "echo".into();
    tup_req.s_buffer = vec![9, 8, 7].into();
    let mut ctx = Context::new();
    let raw_tup = proto.invoke(&mut ctx, &tup_req.encode().unwrap()).await;
    let tup_decoded = RequestPacket::decode_framed(&raw_tup).unwrap();
    assert_eq!(tup_decoded.i_version, consts::TUP_VERSION);
    assert_eq!(tup_decoded.i_request_id, 105);
    assert_eq!(&tup_decoded.s_buffer[..], &[9, 8, 7]);
    assert_eq!(
        tup_decoded.status.get("res_st").map(String::as_str),
        Some("ok")
    );

    // 6. Panic catch returns error response instead of unwinding
    let mut panic_req = RequestPacket::new();
    panic_req.i_request_id = 106;
    panic_req.s_func_name = "panic_me".into();
    let mut ctx = Context::new();
    let raw_panic = proto.invoke(&mut ctx, &panic_req.encode().unwrap()).await;
    let rsp = ResponsePacket::decode_framed(&raw_panic).unwrap();
    assert_eq!(rsp.i_request_id, 106);
    assert_ne!(rsp.i_ret, 0);
    assert!(rsp.s_result_desc.contains("intentional handler panic"));

    // 7. Error code mapping: Codec -> -1, Generic -> 1, ServerError(-3) -> -3
    for (req_id, func, expected_code) in [
        (107, "codec_err", consts::TARS_SERVER_DECODE_ERR),
        (108, "generic_err", 1),
        (109, "server_err", consts::TARS_SERVER_NO_FUNC_ERR),
    ] {
        let mut req = RequestPacket::new();
        req.i_request_id = req_id;
        req.s_func_name = func.into();
        let mut ctx = Context::new();
        let raw = proto.invoke(&mut ctx, &req.encode().unwrap()).await;
        let rsp = ResponsePacket::decode_framed(&raw).unwrap();
        assert_eq!(rsp.i_request_id, req_id);
        assert_eq!(rsp.i_ret, expected_code);
    }

    // 8. Oneway suppresses reply bytes but still reports server stat with "one_way_client"
    let mut oneway_req = RequestPacket::new();
    oneway_req.i_request_id = 110;
    oneway_req.c_packet_type = consts::TARS_ONEWAY;
    oneway_req.s_func_name = "echo".into();
    let mut ctx = Context::new();
    let raw_oneway = proto.invoke(&mut ctx, &oneway_req.encode().unwrap()).await;
    assert!(raw_oneway.is_empty());
    assert_eq!(ctx.packet_type(), consts::TARS_ONEWAY);
    assert!(stat_log
        .lock()
        .iter()
        .any(|(f, m, r)| f == "echo" && m == "one_way_client" && *r == 0));
    assert!(stat_log
        .lock()
        .iter()
        .any(|(f, m, r)| f == "tars_ping" && m == "stat_from_server" && *r == 0));

    // 9. invoke_timeout (i_ret = 1, "server invoke timeout"), invoke_overload (-9), get_close_msg (_reconnect_)
    let raw_to = proto.invoke_timeout(&echo_req.encode().unwrap());
    let to_rsp = ResponsePacket::decode_framed(&raw_to).unwrap();
    assert_eq!(to_rsp.i_request_id, 103);
    assert_eq!(to_rsp.i_ret, 1);
    assert_eq!(to_rsp.s_result_desc, "server invoke timeout");

    let raw_ov = proto.invoke_overload(&echo_req.encode().unwrap());
    let ov_rsp = ResponsePacket::decode_framed(&raw_ov).unwrap();
    assert_eq!(ov_rsp.i_request_id, 103);
    assert_eq!(ov_rsp.i_ret, consts::TARS_SERVER_OVERLOAD);

    let close_msg = ResponsePacket::decode_framed(&proto.get_close_msg()).unwrap();
    assert_eq!(close_msg.i_version, consts::TARS_VERSION);
    assert_eq!(close_msg.i_request_id, 0);
    assert_eq!(close_msg.s_result_desc, consts::RECONNECT_MSG);

    // 10. Destroyable hook
    assert!(!disp.destroyed.load(Ordering::SeqCst));
    disp.destroy();
    assert!(disp.destroyed.load(Ordering::SeqCst));
}

// =============================================================================
// 2. Admin built-in & custom commands + wire dispatch tests
// =============================================================================

#[tokio::test]
async fn test_admin_commands_and_wire_dispatch() {
    let cfg = ServerConfig {
        app: "TestApp".into(),
        server: "DemoServer".into(),
        version: "1.4.5-rust".into(),
        log_level: "INFO".into(),
        local_ip: "127.0.0.1".into(),
        ..Default::default()
    };
    let admin = Arc::new(Admin::with_config(cfg));

    let shutdown_called = Arc::new(AtomicBool::new(false));
    let restart_called = Arc::new(AtomicBool::new(false));
    let log_levels = Arc::new(Mutex::new(Vec::<String>::new()));
    let notify_events = Arc::new(Mutex::new(Vec::<(NotifyLevel, String)>::new()));

    {
        let flag = Arc::clone(&shutdown_called);
        admin.set_shutdown_hook(Arc::new(move || flag.store(true, Ordering::SeqCst)));
    }
    {
        let flag = Arc::clone(&restart_called);
        admin.set_grace_restart_hook(Arc::new(move || {
            flag.store(true, Ordering::SeqCst);
            Ok(())
        }));
    }
    {
        let lvls = Arc::clone(&log_levels);
        admin.set_log_level_hook(Arc::new(move |lvl| {
            lvls.lock().push(lvl.to_string());
            Ok(())
        }));
    }
    admin.set_load_config_hook(Arc::new(|file| Ok(format!("loaded:{}", file))));
    {
        let evs = Arc::clone(&notify_events);
        admin.set_notify_hook(Arc::new(move |lvl, msg| {
            evs.lock().push((lvl, msg));
        }));
    }
    admin.register_admin(
        "custom.echo",
        Arc::new(|cmd| Ok(format!("custom_ok:{}", cmd))),
    );

    // Built-in commands
    assert_eq!(admin.notify("tars.viewversion").unwrap(), "1.4.5-rust");
    assert_eq!(
        admin.notify("tars.setloglevel DEBUG").unwrap(),
        "tars.setloglevel DEBUG succ"
    );
    assert_eq!(admin.log_level(), "DEBUG");
    assert_eq!(*log_levels.lock(), vec!["DEBUG".to_string()]);
    assert!(admin
        .notify("tars.setloglevel INVALID")
        .unwrap()
        .contains("unknown log level"));
    assert!(admin
        .notify("tars.setloglevel")
        .unwrap()
        .contains("missing loglevel"));

    assert_eq!(
        admin.notify("tars.loadconfig app.conf").unwrap(),
        "Getconfig Success!: app.conf"
    );
    assert_eq!(
        admin.notify("tars.dumpstack").unwrap(),
        "tars.dumpstack succ"
    );
    assert_eq!(
        admin.notify("tars.gracerestart").unwrap(),
        "restart gracefully!"
    );
    assert!(restart_called.load(Ordering::SeqCst));

    let status = admin.notify("tars.viewstatus").unwrap();
    assert!(status.contains("app=TestApp"));
    assert!(status.contains("server=DemoServer"));
    assert!(status.contains("loglevel=DEBUG"));

    // dyeUserManage subcommands
    assert!(admin
        .notify("dyeUserManage help")
        .unwrap()
        .contains("add dyeinguser"));
    assert_eq!(admin.notify("dyeUserManage add u1").unwrap(), "OK");
    assert_eq!(admin.notify("dyeUserManage adds u2,u3").unwrap(), "OK");
    assert!(admin.is_dyeing_user("u1"));
    assert!(admin.is_dyeing_user("u3"));
    assert_eq!(admin.notify("dyeUserManage getall").unwrap(), "u1,u2,u3");
    assert_eq!(admin.notify("dyeUserManage remove u2").unwrap(), "OK");
    assert_eq!(admin.notify("dyeUserManage getall").unwrap(), "u1,u3");
    assert_eq!(admin.notify("dyeUserManage removeall").unwrap(), "OK");
    assert_eq!(admin.notify("dyeUserManage getall").unwrap(), "");

    // Custom command & unknown command
    assert_eq!(
        admin.notify("custom.echo arg1").unwrap(),
        "custom_ok:custom.echo arg1"
    );
    assert_eq!(
        admin.notify("unknown.cmd").unwrap(),
        "unknown.cmd not support now!"
    );
    assert!(!notify_events.lock().is_empty());

    // Wire dispatch through TarsProtocol<Admin>
    let proto = TarsProtocol::from_arc(Arc::clone(&admin));
    let mut notify_req = RequestPacket::new();
    notify_req.i_request_id = 7;
    notify_req.s_func_name = ADMIN_NOTIFY.into();
    notify_req.s_buffer = encode_notify_req("tars.viewversion").unwrap().into();
    let mut ctx = Context::new();
    let raw = proto.invoke(&mut ctx, &notify_req.encode().unwrap()).await;
    let rsp = ResponsePacket::decode_framed(&raw).unwrap();
    assert_eq!(rsp.i_ret, 0);
    assert_eq!(decode_notify_rsp(&rsp.s_buffer).unwrap(), "1.4.5-rust");

    let mut shutdown_req = RequestPacket::new();
    shutdown_req.i_request_id = 8;
    shutdown_req.s_func_name = ADMIN_SHUTDOWN.into();
    let mut ctx = Context::new();
    let raw = proto.invoke(&mut ctx, &shutdown_req.encode().unwrap()).await;
    let rsp = ResponsePacket::decode_framed(&raw).unwrap();
    assert_eq!(rsp.i_ret, 0);
    assert!(admin.is_shutdown_requested());
    assert!(shutdown_called.load(Ordering::SeqCst));
}

// =============================================================================
// 3. PropertyReport policies & batch reporting tests
// =============================================================================

#[test]
fn test_property_report_all_policies() {
    let sum = Sum::new();
    sum.set(10);
    sum.set(25);
    assert_eq!(sum.get(), "35");
    assert_eq!(sum.get(), "0"); // reset after get

    let avg = Avg::new();
    avg.set(10);
    avg.set(20);
    avg.set(30);
    assert_eq!(avg.get(), "20");
    avg.set(1);
    avg.set(2);
    assert_eq!(avg.get(), "1.5");
    assert_eq!(avg.get(), "0");

    let max = Max::new();
    assert!(max.is_default(&max.get()));
    max.set(-5);
    max.set(100);
    max.set(42);
    assert_eq!(max.get(), "100");
    assert_eq!(max.get(), "-9999999");

    let min = Min::new();
    assert!(min.is_default(&min.get()));
    min.set(50);
    min.set(12);
    min.set(0); // 0 ignored once non-zero min recorded (matching TarsGo)
    min.set(30);
    assert_eq!(min.get(), "12");
    assert_eq!(min.get(), "0");

    let count = Count::new();
    count.set(999);
    count.set(-1);
    count.set(0);
    assert_eq!(count.get(), "3");
    assert_eq!(count.get(), "0");

    let distr = Distr::new(vec![100, 10, 50, 10]); // unsorted with dup
    assert_eq!(distr.ranges(), &[10, 50, 100]);
    distr.set(5); // <= 10
    distr.set(10); // <= 10
    distr.set(25); // <= 50
    distr.set(200); // > 100 -> last bucket
    assert_eq!(distr.get(), "10|2,50|1,100|1");
    assert_eq!(distr.get(), "10|0,50|0,100|0"); // reset

    // Multi-policy PropertyReport
    let report = PropertyReport::new(
        "latency_ms",
        vec![
            Arc::new(Sum::new()),
            Arc::new(Avg::new()),
            Arc::new(Max::new()),
            Arc::new(Min::new()),
            Arc::new(Count::new()),
            Arc::new(Distr::new(vec![10, 50, 100])),
        ],
    );
    report.report(20);
    report.report(40);
    let body = report.collect();
    let map: HashMap<String, String> = body
        .v_info
        .into_iter()
        .map(|i| (i.policy, i.value))
        .collect();
    assert_eq!(map.get("Sum").map(String::as_str), Some("60"));
    assert_eq!(map.get("Avg").map(String::as_str), Some("30"));
    assert_eq!(map.get("Max").map(String::as_str), Some("40"));
    assert_eq!(map.get("Min").map(String::as_str), Some("20"));
    assert_eq!(map.get("Count").map(String::as_str), Some("2"));
    assert_eq!(
        map.get("Distr").map(String::as_str),
        Some("10|0,50|2,100|0")
    );
}

struct MockPropertyServer {
    batches: Mutex<Vec<HashMap<StatPropMsgHead, StatPropMsgBody>>>,
}

impl TarsDispatch for MockPropertyServer {
    fn dispatch<'a>(&'a self, _ctx: &'a Context, req: &'a RequestPacket) -> DispatchFuture<'a> {
        Box::pin(async move {
            assert_eq!(req.s_func_name, PROPERTY_REPORT_PROP_MSG);
            let mut reader = Reader::new(&req.s_buffer);
            let map = decode_prop_map(&mut reader, 1, true)?;
            self.batches.lock().push(map);
            let mut out = Buffer::new();
            out.write_int32(0, 0)?;
            Ok(ResponsePacket::success(req.i_request_id, out.to_bytes()))
        })
    }
}

#[tokio::test]
async fn test_property_helper_batch_20_and_background_reporter() {
    let mock = Arc::new(MockPropertyServer {
        batches: Mutex::new(Vec::new()),
    });
    let (addr, server, srv_handle) =
        start_tars_server(TarsProtocol::from_arc(Arc::clone(&mock))).await;

    let comm = Arc::new(Communicator::new());
    let obj = format!("tars.tarsproperty.PropertyObj@tcp -h {} -p {}", addr.ip(), addr.port());
    let cfg = ServerConfig {
        app: "Shop".into(),
        server: "OrderServer".into(),
        local_ip: "10.0.0.8".into(),
        enable_set: true,
        set_division: "sz.a.1".into(),
        property_report_interval: 50,
        ..Default::default()
    };
    let helper = Arc::new(PropertyReportHelper::with_server_config(comm, obj, &cfg));

    // Register 45 distinct properties -> should split into batches of 20, 20, 5
    for i in 0..45 {
        helper.report_sum(&format!("metric_{}", i), (i + 1) as i64);
    }

    let sent_batches = helper.report_to_server().await.unwrap();
    assert_eq!(sent_batches, 3);

    {
        let received = mock.batches.lock();
        assert_eq!(received.len(), 3);
        let mut sizes: Vec<usize> = received.iter().map(|b| b.len()).collect();
        sizes.sort_unstable();
        assert_eq!(sizes, vec![5, PROPERTY_REPORT_BATCH_SIZE, PROPERTY_REPORT_BATCH_SIZE]);
        let sample_head = received[0].keys().next().unwrap();
        assert_eq!(sample_head.i_property_ver, 2);
        assert_eq!(sample_head.module_name, "Shop.OrderServer.sza1");
        assert_eq!(sample_head.set_name, "sz");
        assert_eq!(sample_head.set_area, "a");
        assert_eq!(sample_head.set_id, "1");
    }

    // Background periodic reporter flushes on interval and on shutdown
    mock.batches.lock().clear();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let bg = helper.spawn_background_reporter(shutdown_rx);
    helper.report_count("bg_hits", 1);
    tokio::time::sleep(Duration::from_millis(120)).await;
    let _ = shutdown_tx.send(true);
    bg.await.unwrap();
    assert!(!mock.batches.lock().is_empty());

    server.shutdown().await;
    let _ = srv_handle.await;
}

// =============================================================================
// 4. NodeF, NotifyF, RConf wire encoding & end-to-end tests
// =============================================================================

#[test]
fn test_platform_services_wire_encoding_roundtrips() {
    // NodeF keepAlive & reportVersion
    let si = ServerInfo {
        application: "App".into(),
        server_name: "Svr".into(),
        pid: 1234,
        adapter: "App.Svr.ObjAdapter".into(),
    };
    let ka_bytes = encode_keep_alive_req(&si).unwrap();
    let decoded_si = <ServerInfo as TarsDecode>::decode(&mut Reader::new(&ka_bytes), 1, true).unwrap();
    assert_eq!(decoded_si, si);

    let rv_bytes = encode_report_version_req("App", "Svr", "1.4.5").unwrap();
    let mut r = Reader::new(&rv_bytes);
    assert_eq!(r.read_string(1, true).unwrap(), "App");
    assert_eq!(r.read_string(2, true).unwrap(), "Svr");
    assert_eq!(r.read_string(3, true).unwrap(), "1.4.5");

    let mut out = Buffer::new();
    out.write_int32(0, 0).unwrap();
    assert_eq!(decode_keep_alive_rsp(out.as_bytes()).unwrap(), 0);
    assert_eq!(decode_report_version_rsp(out.as_bytes()).unwrap(), 0);

    // NotifyF reportNotifyInfo
    let ri = ReportInfo {
        s_app: "App".into(),
        s_server: "Svr".into(),
        s_message: "[restart]".into(),
        e_level: ProtoNotifyLevel::NotifyWarn,
        ..Default::default()
    };
    let notify_bytes = encode_report_notify_info_req(&ri).unwrap();
    let decoded_ri =
        <ReportInfo as TarsDecode>::decode(&mut Reader::new(&notify_bytes), 1, true).unwrap();
    assert_eq!(decoded_ri, ri);

    // RConf ListAllConfigByInfo & loadConfigByInfo
    let list_info = GetConfigListInfo {
        appname: "App".into(),
        servername: "Svr".into(),
        setdivision: "sz.a.1".into(),
        ..Default::default()
    };
    let list_req = encode_list_all_config_req(&list_info).unwrap();
    let mut lr = Reader::new(&list_req);
    assert_eq!(
        <GetConfigListInfo as TarsDecode>::decode(&mut lr, 1, true).unwrap(),
        list_info
    );
    assert_eq!(lr.read_list_begin(2, true).unwrap(), 0);

    let mut list_rsp_buf = Buffer::new();
    list_rsp_buf.write_int32(0, 0).unwrap();
    list_rsp_buf.write_list(2, 2).unwrap();
    list_rsp_buf.write_string("a.conf", 0).unwrap();
    list_rsp_buf.write_string("b.conf", 0).unwrap();
    let (ret, files) = decode_list_all_config_rsp(list_rsp_buf.as_bytes()).unwrap();
    assert_eq!(ret, 0);
    assert_eq!(files, vec!["a.conf".to_string(), "b.conf".to_string()]);

    let cfg_info = ConfigInfo {
        appname: "App".into(),
        servername: "Svr".into(),
        filename: "a.conf".into(),
        b_app_only: false,
        host: "127.0.0.1".into(),
        setdivision: "sz.a.1".into(),
    };
    let load_req = encode_load_config_req(&cfg_info).unwrap();
    let mut cr = Reader::new(&load_req);
    assert_eq!(
        <ConfigInfo as TarsDecode>::decode(&mut cr, 1, true).unwrap(),
        cfg_info
    );
    assert_eq!(cr.read_string(2, true).unwrap(), "");

    let mut load_rsp_buf = Buffer::new();
    load_rsp_buf.write_int32(0, 0).unwrap();
    load_rsp_buf.write_string("k=v", 2).unwrap();
    assert_eq!(
        decode_load_config_rsp(load_rsp_buf.as_bytes()).unwrap(),
        (0, "k=v".to_string())
    );

    // PropertyF encode/decode helper
    let mut props = HashMap::new();
    props.insert(
        StatPropMsgHead {
            module_name: "App.Svr".into(),
            ip: "127.0.0.1".into(),
            property_name: "p1".into(),
            ..Default::default()
        },
        StatPropMsgBody::default(),
    );
    let prop_req = encode_report_prop_msg_req(&props).unwrap();
    assert_eq!(
        decode_prop_map(&mut Reader::new(&prop_req), 1, true)
            .unwrap()
            .len(),
        1
    );
    assert_eq!(decode_report_prop_msg_rsp(out.as_bytes()).unwrap(), 0);
}

struct MockPlatformServer {
    keep_alives: Mutex<Vec<ServerInfo>>,
    versions: Mutex<Vec<(String, String, String)>>,
    notifications: Mutex<Vec<ReportInfo>>,
    config_requests: Mutex<Vec<ConfigInfo>>,
}

impl TarsDispatch for MockPlatformServer {
    fn dispatch<'a>(&'a self, _ctx: &'a Context, req: &'a RequestPacket) -> DispatchFuture<'a> {
        Box::pin(async move {
            match req.s_func_name.as_str() {
                NODE_KEEP_ALIVE => {
                    let info = <ServerInfo as TarsDecode>::decode(
                        &mut Reader::new(&req.s_buffer),
                        1,
                        true,
                    )?;
                    self.keep_alives.lock().push(info);
                    let mut buf = Buffer::new();
                    buf.write_int32(0, 0)?;
                    Ok(ResponsePacket::success(req.i_request_id, buf.to_bytes()))
                }
                NODE_REPORT_VERSION => {
                    let mut r = Reader::new(&req.s_buffer);
                    let app = r.read_string(1, true)?;
                    let svr = r.read_string(2, true)?;
                    let ver = r.read_string(3, true)?;
                    self.versions.lock().push((app, svr, ver));
                    let mut buf = Buffer::new();
                    buf.write_int32(0, 0)?;
                    Ok(ResponsePacket::success(req.i_request_id, buf.to_bytes()))
                }
                NOTIFY_REPORT_NOTIFY_INFO => {
                    let info = <ReportInfo as TarsDecode>::decode(
                        &mut Reader::new(&req.s_buffer),
                        1,
                        true,
                    )?;
                    self.notifications.lock().push(info);
                    Ok(ResponsePacket::success(req.i_request_id, Vec::new()))
                }
                CONFIG_LIST_ALL_CONFIG_BY_INFO => {
                    let _info = <GetConfigListInfo as TarsDecode>::decode(
                        &mut Reader::new(&req.s_buffer),
                        1,
                        true,
                    )?;
                    let mut buf = Buffer::new();
                    buf.write_int32(0, 0)?;
                    buf.write_list(2, 2)?;
                    buf.write_string("server.conf", 0)?;
                    buf.write_string("db.conf", 0)?;
                    Ok(ResponsePacket::success(req.i_request_id, buf.to_bytes()))
                }
                CONFIG_LOAD_CONFIG_BY_INFO => {
                    let info = <ConfigInfo as TarsDecode>::decode(
                        &mut Reader::new(&req.s_buffer),
                        1,
                        true,
                    )?;
                    let content = if info.servername.is_empty() {
                        format!("[app] file={} set={}", info.filename, info.setdivision)
                    } else {
                        format!(
                            "[server:{}] file={} set={}",
                            info.servername, info.filename, info.setdivision
                        )
                    };
                    self.config_requests.lock().push(info);
                    let mut buf = Buffer::new();
                    buf.write_int32(0, 0)?;
                    buf.write_string(&content, 2)?;
                    Ok(ResponsePacket::success(req.i_request_id, buf.to_bytes()))
                }
                other => Err(TarsError::server(
                    consts::TARS_SERVER_NO_FUNC_ERR,
                    format!("unexpected method {}", other),
                )),
            }
        })
    }
}

#[tokio::test]
async fn test_nodef_notifyf_rconfig_end_to_end() {
    let mock = Arc::new(MockPlatformServer {
        keep_alives: Mutex::new(Vec::new()),
        versions: Mutex::new(Vec::new()),
        notifications: Mutex::new(Vec::new()),
        config_requests: Mutex::new(Vec::new()),
    });
    let (addr, server, srv_handle) =
        start_tars_server(TarsProtocol::from_arc(Arc::clone(&mock))).await;

    let comm = Arc::new(Communicator::new());
    comm.set_property("setdivision", "sz.a.1");
    let ep_suffix = format!("@tcp -h {} -p {}", addr.ip(), addr.port());

    // NodeFHelper
    let nodef = NodeFHelper::new();
    nodef.set_node_info(
        Arc::clone(&comm),
        &format!("tars.tarsnode.ServerObj{}", ep_suffix),
        "DemoApp",
        "DemoServer",
        "pod-1",
    );
    assert_eq!(nodef.keep_alive("DemoApp.DemoServer.HelloAdapter").await.unwrap(), 0);
    assert_eq!(nodef.report_version("1.4.5").await.unwrap(), 0);
    assert_eq!(mock.keep_alives.lock().len(), 1);
    assert_eq!(
        mock.keep_alives.lock()[0].adapter,
        "DemoApp.DemoServer.HelloAdapter"
    );
    assert_eq!(
        mock.versions.lock()[0],
        ("DemoApp".into(), "DemoServer".into(), "1.4.5".into())
    );

    // NotifyHelper
    let notify = NotifyHelper::new();
    notify.set_notify_info(
        Arc::clone(&comm),
        &format!("tars.tarsnotify.NotifyObj{}", ep_suffix),
        "DemoApp",
        "DemoServer",
        "pod-1",
    );
    notify
        .report_notify_info(NotifyLevel::Error, "[overload]")
        .await
        .unwrap();
    {
        let notes = mock.notifications.lock();
        assert_eq!(notes.len(), 1);
        assert_eq!(notes[0].s_app, "DemoApp");
        assert_eq!(notes[0].s_set, "sz.a.1");
        assert_eq!(notes[0].e_level, ProtoNotifyLevel::NotifyError);
        assert_eq!(notes[0].s_message, "[overload]");
    }

    // RConf (writes fetched files into unique temp dir)
    let tmp_dir = std::env::temp_dir().join(format!(
        "tars_rconf_test_{}_{}",
        std::process::id(),
        now_unix_ms()
    ));
    let rconf = RConf::new(
        Arc::clone(&comm),
        format!("tars.tarsconfig.ConfigObj{}", ep_suffix),
        "DemoApp",
        "DemoServer",
        &tmp_dir,
    );

    let list = rconf.get_config_list().await.unwrap();
    assert_eq!(list, vec!["server.conf".to_string(), "db.conf".to_string()]);

    let svr_content = rconf.get_config("server.conf").await.unwrap();
    assert_eq!(svr_content, "[server:DemoServer] file=server.conf set=sz.a.1");
    assert_eq!(
        std::fs::read_to_string(tmp_dir.join("server.conf")).unwrap(),
        svr_content
    );

    let app_content = rconf.get_app_config("common.conf").await.unwrap();
    assert_eq!(app_content, "[app] file=common.conf set=sz.a.1");
    assert_eq!(
        std::fs::read_to_string(tmp_dir.join("common.conf")).unwrap(),
        app_content
    );

    let _ = std::fs::remove_dir_all(&tmp_dir);
    server.shutdown().await;
    let _ = srv_handle.await;
}

// =============================================================================
// 5. TarsHttpServer & TarsHttpMux end-to-end tests
// =============================================================================

#[tokio::test]
async fn test_tars_http_server_end_to_end_and_stat_hook() {
    let stats: Arc<Mutex<Vec<(StatMicMsgHead, StatMicMsgBody)>>> = Arc::new(Mutex::new(Vec::new()));
    let mux = Arc::new(TarsHttpMux::new());

    mux.handle_func("/hello", |req| {
        let body = format!(
            "method={} query={} ip={} body={}",
            req.method,
            req.query,
            req.real_ip(),
            String::from_utf8_lossy(&req.body)
        );
        HttpResponse::text(200, body).with_header("X-Custom", "tars")
    });
    mux.handle_func("/api/", |req| HttpResponse::json(200, format!("{{\"path\":\"{}\"}}", req.path)));
    mux.handle_func("/fail", |_req| HttpResponse::internal_error("boom"));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server = TarsHttpServer::new(addr.to_string(), mux);
    let stats_for_cb = Arc::clone(&stats);
    server.set_config(TarsHttpConf {
        app_name: "Web.Gateway".into(),
        ip: "127.0.0.1".into(),
        port: addr.port() as i32,
        version: "1.4.5".into(),
        set_id: "sz.a.1".into(),
        stat_callback: Some(Arc::new(move |h, b| {
            stats_for_cb.lock().push((h, b));
        })),
        ..Default::default()
    });

    let srv = Arc::clone(&server);
    let srv_handle = tokio::spawn(async move {
        let _ = srv.serve_listener(listener).await;
    });

    // 1. Keep-alive connection: GET /hello with X-Real-IP + POST /hello with body + GET /fail (500)
    let mut stream = TcpStream::connect(addr).await.unwrap();

    let req1 = concat!(
        "GET /hello?foo=bar HTTP/1.1\r\n",
        "Host: localhost\r\n",
        "X-Real-IP: 203.0.113.10\r\n",
        "X-Forwarded-For: 198.51.100.2\r\n",
        "\r\n"
    );
    stream.write_all(req1.as_bytes()).await.unwrap();

    let mut buf = vec![0u8; 4096];
    let n = stream.read(&mut buf).await.unwrap();
    let resp1 = String::from_utf8_lossy(&buf[..n]);
    assert!(resp1.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(resp1.contains("X-Custom: tars\r\n"));
    assert!(resp1.contains("method=GET query=foo=bar ip=203.0.113.10 body="));

    // Reuse same keep-alive socket for POST with body + X-Forwarded-For fallback
    let req2 = concat!(
        "POST /hello HTTP/1.1\r\n",
        "Host: localhost\r\n",
        "X-Forwarded-For: 198.51.100.7, 10.0.0.1\r\n",
        "Content-Length: 5\r\n",
        "Connection: close\r\n",
        "\r\n",
        "world"
    );
    stream.write_all(req2.as_bytes()).await.unwrap();
    let mut resp2_bytes = Vec::new();
    stream.read_to_end(&mut resp2_bytes).await.unwrap();
    let resp2 = String::from_utf8_lossy(&resp2_bytes);
    assert!(resp2.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(resp2.contains("method=POST query= ip=198.51.100.7 body=world"));

    // 2. Prefix route /api/v1/users & 500 error route /fail
    let mut s2 = TcpStream::connect(addr).await.unwrap();
    s2.write_all(b"GET /api/v1/users HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut r2 = Vec::new();
    s2.read_to_end(&mut r2).await.unwrap();
    assert!(String::from_utf8_lossy(&r2).contains("{\"path\":\"/api/v1/users\"}"));

    let mut s3 = TcpStream::connect(addr).await.unwrap();
    s3.write_all(b"GET /fail HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut r3 = Vec::new();
    s3.read_to_end(&mut r3).await.unwrap();
    assert!(String::from_utf8_lossy(&r3).starts_with("HTTP/1.1 500 Internal Server Error"));

    // 3. Chunked Transfer-Encoding POST body
    let mut s4 = TcpStream::connect(addr).await.unwrap();
    let chunked_req = concat!(
        "POST /hello HTTP/1.1\r\n",
        "Host: localhost\r\n",
        "Transfer-Encoding: chunked\r\n",
        "Connection: close\r\n",
        "\r\n",
        "4\r\ntars\r\n",
        "5\r\n-rust\r\n",
        "0\r\n\r\n"
    );
    s4.write_all(chunked_req.as_bytes()).await.unwrap();
    let mut r4 = Vec::new();
    s4.read_to_end(&mut r4).await.unwrap();
    assert!(String::from_utf8_lossy(&r4).contains("body=tars-rust"));

    // 4. OPTIONS * -> 400 Bad Request (matching TarsGo httpserver.go:64-70)
    let mut s5 = TcpStream::connect(addr).await.unwrap();
    s5.write_all(b"OPTIONS * HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut r5 = Vec::new();
    s5.read_to_end(&mut r5).await.unwrap();
    assert!(String::from_utf8_lossy(&r5).starts_with("HTTP/1.1 400 Bad Request"));

    // Verify StatF hook captured all 5 routed requests with master_name = "http_client"
    let recorded = stats.lock().clone();
    assert_eq!(recorded.len(), 5);
    assert_eq!(recorded[0].0.master_name, "http_client");
    assert_eq!(recorded[0].0.master_ip, "203.0.113.10");
    assert_eq!(recorded[0].0.slave_name, "Web.Gateway.sza1");
    assert_eq!(recorded[0].0.interface_name, "/hello");
    assert_eq!(recorded[0].1.count, 1);
    assert_eq!(recorded[0].1.exec_count, 0);

    assert_eq!(recorded[1].0.master_ip, "198.51.100.7");
    assert_eq!(recorded[2].0.interface_name, "/api/");
    assert_eq!(recorded[3].0.interface_name, "/fail");
    assert_eq!(recorded[3].1.exec_count, 1);
    assert_eq!(recorded[3].1.count, 0);

    server.shutdown().await;
    let _ = srv_handle.await;
}

// =============================================================================
// 6. PushServer & PushClient end-to-end tests
// =============================================================================

struct EchoPushHandler {
    connected_tx: mpsc::UnboundedSender<u64>,
    closed_tx: mpsc::UnboundedSender<u64>,
}

impl PushServerHandler for EchoPushHandler {
    fn on_connect<'a>(&'a self, ctx: &'a Context, req: &'a [u8]) -> PushFuture<'a> {
        let conn_id = ctx.raw_conn_id().expect("raw_conn_id must be set");
        let _ = self.connected_tx.send(conn_id);
        let mut resp = b"welcome:".to_vec();
        resp.extend_from_slice(req);
        Box::pin(async move { resp })
    }

    fn on_request<'a>(&'a self, _ctx: &'a Context, req: &'a [u8]) -> PushFuture<'a> {
        let mut resp = b"ack:".to_vec();
        resp.extend_from_slice(req);
        Box::pin(async move { resp })
    }

    fn on_close(&self, ctx: &Context) {
        if let Some(id) = ctx.raw_conn_id() {
            let _ = self.closed_tx.send(id);
        }
    }
}

#[tokio::test]
async fn test_push_server_and_client_end_to_end() {
    let (conn_tx, mut conn_rx) = mpsc::unbounded_channel::<u64>();
    let (close_tx, mut close_rx) = mpsc::unbounded_channel::<u64>();

    let handler = Arc::new(EchoPushHandler {
        connected_tx: conn_tx,
        closed_tx: close_tx,
    });

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let push_server = PushServer::new(addr.to_string(), handler);
    let srv = Arc::clone(&push_server);
    let srv_handle = tokio::spawn(async move {
        let _ = srv.serve_listener(listener).await;
    });

    let (pushed_tx, mut pushed_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let push_client = PushClient::new(
        &addr.to_string(),
        TarsClientConfig::tcp(),
        Arc::new(move |data| {
            let _ = pushed_tx.send(data);
        }),
    );

    // 1. Client connects & exchanges initial handshake
    let handshake_rsp = push_client.connect(b"sub:news".to_vec()).await.unwrap();
    assert_eq!(handshake_rsp, b"welcome:sub:news");

    let conn_id = tokio::time::timeout(Duration::from_secs(2), conn_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(push_server.connection_count(), 1);
    assert_eq!(push_server.connected_ids(), vec![conn_id]);

    // 2. Server pushes message directly to conn_id
    push_server.send(conn_id, b"breaking:item1").unwrap();
    let msg1 = tokio::time::timeout(Duration::from_secs(2), pushed_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(msg1, b"breaking:item1");

    // 3. Server broadcasts message to all connected clients
    assert_eq!(push_server.broadcast(b"broadcast:item2").unwrap(), 1);
    let msg2 = tokio::time::timeout(Duration::from_secs(2), pushed_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(msg2, b"broadcast:item2");

    // 4. Subsequent request routed to on_request + keepalive ping
    let req_rsp = push_client.request("custom", b"hello".to_vec()).await.unwrap();
    assert_eq!(req_rsp, b"ack:hello");
    push_client.ping().await.unwrap();

    let ka_handle = push_client.start_auto_keepalive(Duration::from_millis(40));
    tokio::time::sleep(Duration::from_millis(90)).await;

    // 5. Client disconnect triggers server on_close
    push_client.close();
    let _ = tokio::time::timeout(Duration::from_secs(2), ka_handle).await;

    let closed_id = tokio::time::timeout(Duration::from_secs(2), close_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(closed_id, conn_id);
    assert_eq!(push_server.connection_count(), 0);

    push_server.shutdown().await;
    let _ = srv_handle.await;
}
