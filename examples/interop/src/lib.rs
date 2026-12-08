#[allow(
    dead_code,
    unused_imports,
    unused_mut,
    unused_variables,
    non_snake_case,
    non_camel_case_types,
    clippy::all
)]
pub mod interop {
    include!(concat!(env!("OUT_DIR"), "/interop_inc.rs"));
}

use std::collections::HashMap;
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use interop::interop_app::{
    Color, ComplexPayload, InteropService, InteropServiceProxy, NestedItem,
};
use tars_core::{Context, Result, TarsError};
use tars_rpc::Communicator;

pub const SERVANT_OBJ: &str = "InteropApp.InteropServer.InteropObj";

#[derive(Default)]
pub struct InteropServiceImpl {
    oneway_count: AtomicI32,
}

#[async_trait]
impl InteropService for InteropServiceImpl {
    async fn echo_payload(
        &self,
        _ctx: &Context,
        req: ComplexPayload,
    ) -> Result<(i32, ComplexPayload)> {
        Ok((0, req))
    }

    async fn compute_and_split(
        &self,
        _ctx: &Context,
        a: i32,
        b: i64,
        prefix: String,
    ) -> Result<(String, i64, String, NestedItem)> {
        let sum = (a as i64) + b;
        let combined = format!("{}:{}", prefix, sum);
        let ret = format!("{}={}", prefix, sum);
        let item = NestedItem {
            id: a,
            label: prefix,
            payload: vec![0x00, 0x01, 0x7f, 0x80, 0xff],
            color: Color::COLOR_BLUE,
        };
        Ok((ret, sum, combined, item))
    }

    async fn echo_containers(
        &self,
        _ctx: &Context,
        data: Vec<u8>,
        nums: Vec<i32>,
        words: Vec<String>,
        kv: HashMap<String, String>,
        item_map: HashMap<i32, NestedItem>,
    ) -> Result<(
        i32,
        Vec<u8>,
        Vec<i32>,
        Vec<String>,
        HashMap<String, String>,
        HashMap<i32, NestedItem>,
    )> {
        let total = (data.len() + nums.len() + words.len() + kv.len() + item_map.len()) as i32;
        Ok((total, data, nums, words, kv, item_map))
    }

    async fn check_optional_defaults(
        &self,
        _ctx: &Context,
        partial: ComplexPayload,
    ) -> Result<(i32, i32, String, Color)> {
        Ok((partial.i_val, partial.opt_int, partial.opt_str, partial.color))
    }

    async fn return_error_code(
        &self,
        _ctx: &Context,
        code: i32,
        msg: String,
    ) -> Result<(i32, String)> {
        Ok((code, format!("err:{}", msg)))
    }

    async fn notify_oneway(&self, _ctx: &Context, _seq: i32, _note: String) -> Result<()> {
        self.oneway_count.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    async fn get_oneway_count(&self, _ctx: &Context) -> Result<i32> {
        Ok(self.oneway_count.load(Ordering::SeqCst))
    }
}

fn build_sample_payload() -> ComplexPayload {
    let mut meta = HashMap::new();
    meta.insert("env".to_string(), "interop".to_string());
    meta.insert("lang".to_string(), "tri".to_string());
    meta.insert("empty".to_string(), "".to_string());

    let mut items = HashMap::new();
    items.insert(
        1,
        NestedItem {
            id: 1,
            label: "one".to_string(),
            payload: vec![10, 20],
            color: Color::COLOR_RED,
        },
    );
    items.insert(
        2,
        NestedItem {
            id: 2,
            label: "two".to_string(),
            payload: vec![0xff, 0x00],
            color: Color::COLOR_GREEN,
        },
    );

    ComplexPayload {
        flag: true,
        b_val: -42,
        s_val: -12345,
        i_val: 987654321,
        l_val: -9000000000123,
        f_val: 3.25,
        d_val: -123456.7890125,
        str_val: "hello-tars-跨语言-🚀".to_string(),
        opt_int: 777,
        opt_str: "custom-opt".to_string(),
        color: Color::COLOR_BLUE,
        nested: NestedItem {
            id: 101,
            label: "inner-node".to_string(),
            payload: vec![0x00, 0x01, 0x02, 0x7f, 0x80, 0xff],
            color: Color::COLOR_RED,
        },
        raw_bytes: vec![0x00, 0x01, 0x02, 0x7f, 0x80, 0xfe, 0xff],
        numbers: vec![-10, 0, 42, 100000],
        tags: vec!["alpha".to_string(), "".to_string(), "gamma-中文".to_string()],
        meta,
        items,
    }
}

/// Runs the complete cross-language verification suite as a Rust client against `host_port`
/// (e.g. `"127.0.0.1:18080"`).
pub async fn run_rust_client_suite(host_port: &str) -> Result<()> {
    let (host, port) = host_port
        .rsplit_once(':')
        .ok_or_else(|| TarsError::Config(format!("invalid host:port '{}'", host_port)))?;
    let obj_name = format!("{}@tcp -h {} -p {} -t 10000", SERVANT_OBJ, host, port);

    let comm = Communicator::new();
    let proxy = comm.string_to_proxy(&obj_name)?;
    let client = InteropServiceProxy::new(proxy);

    // 1. tars_ping
    let ping_resp = client
        .proxy()
        .invoke(
            Context::new(),
            "tars_ping",
            Vec::new(),
            HashMap::new(),
            HashMap::new(),
        )
        .await?;
    assert_eq!(ping_resp.i_ret, 0, "tars_ping returned non-zero");

    // 2. echoPayload (rich struct roundtrip)
    let req = build_sample_payload();
    let (ret, rsp) = client.echo_payload(Context::new(), req.clone()).await?;
    assert_eq!(ret, 0, "echoPayload ret mismatch");
    assert_eq!(rsp, req, "echoPayload struct mismatch");

    // 3. computeAndSplit (in + out + return)
    let (ret_str, sum, combined, item) = client
        .compute_and_split(Context::new(), 17, 5_000_000_000, "calc".to_string())
        .await?;
    assert_eq!(ret_str, "calc=5000000017");
    assert_eq!(sum, 5_000_000_017);
    assert_eq!(combined, "calc:5000000017");
    assert_eq!(item.id, 17);
    assert_eq!(item.label, "calc");
    assert_eq!(item.payload, vec![0x00, 0x01, 0x7f, 0x80, 0xff]);
    assert_eq!(item.color, Color::COLOR_BLUE);

    // 4. echoContainers
    let in_data = vec![0x00, 0x11, 0x7f, 0x80, 0xfe, 0xff];
    let in_nums = vec![-100, 0, 1, 99999];
    let in_words = vec!["one".to_string(), "".to_string(), "三".to_string()];
    let mut in_kv = HashMap::new();
    in_kv.insert("k1".to_string(), "v1".to_string());
    in_kv.insert("k2".to_string(), "值2".to_string());
    let mut in_items = HashMap::new();
    in_items.insert(
        10,
        NestedItem {
            id: 10,
            label: "ten".to_string(),
            payload: vec![1, 2, 3],
            color: Color::COLOR_RED,
        },
    );
    in_items.insert(
        20,
        NestedItem {
            id: 20,
            label: "twenty".to_string(),
            payload: vec![0xaa, 0xbb],
            color: Color::COLOR_GREEN,
        },
    );

    let expected_total =
        (in_data.len() + in_nums.len() + in_words.len() + in_kv.len() + in_items.len()) as i32;
    let (total, out_data, out_nums, out_words, out_kv, out_items) = client
        .echo_containers(
            Context::new(),
            in_data.clone(),
            in_nums.clone(),
            in_words.clone(),
            in_kv.clone(),
            in_items.clone(),
        )
        .await?;
    assert_eq!(total, expected_total);
    assert_eq!(out_data, in_data);
    assert_eq!(out_nums, in_nums);
    assert_eq!(out_words, in_words);
    assert_eq!(out_kv, in_kv);
    assert_eq!(out_items, in_items);

    // 5a. checkOptionalDefaults (defaults omitted on wire)
    let mut partial = ComplexPayload::default();
    partial.flag = false;
    partial.b_val = 1;
    partial.s_val = 2;
    partial.i_val = 303;
    partial.l_val = 4;
    partial.f_val = 0.5;
    partial.d_val = 1.5;
    partial.str_val = "req-only".to_string();
    let (seen_ival, seen_opt_int, seen_opt_str, seen_color) = client
        .check_optional_defaults(Context::new(), partial.clone())
        .await?;
    assert_eq!(seen_ival, 303);
    assert_eq!(seen_opt_int, 42);
    assert_eq!(seen_opt_str, "tars-default");
    assert_eq!(seen_color, Color::COLOR_GREEN);

    // 5b. checkOptionalDefaults (explicit zero values overriding non-zero defaults)
    partial.opt_int = 0;
    partial.opt_str = String::new();
    partial.color = Color::COLOR_RED;
    let (seen_ival2, seen_opt_int2, seen_opt_str2, seen_color2) = client
        .check_optional_defaults(Context::new(), partial)
        .await?;
    assert_eq!(seen_ival2, 303);
    assert_eq!(seen_opt_int2, 0);
    assert_eq!(seen_opt_str2, "");
    assert_eq!(seen_color2, Color::COLOR_RED);

    // 6. returnErrorCode
    let (err_code, detail) = client
        .return_error_code(Context::new(), -1007, "bad_input".to_string())
        .await?;
    assert_eq!(err_code, -1007);
    assert_eq!(detail, "err:bad_input");

    // 7. notifyOneway + getOnewayCount
    let before = client.get_oneway_count(Context::new()).await?;
    client
        .notify_oneway_oneway(Context::new(), 1, "rust-oneway".to_string())
        .await?;
    let mut observed = before;
    for _ in 0..100 {
        observed = client.get_oneway_count(Context::new()).await?;
        if observed >= before + 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        observed >= before + 1,
        "oneway call was not observed by server: before={}, after={}",
        before,
        observed
    );

    Ok(())
}
