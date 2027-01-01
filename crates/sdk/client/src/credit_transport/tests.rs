use super::*;
use crate::credits::{CREDIT_PRESENT_KIND_CASHU, RESP_CREDIT_OK};
use std::sync::Mutex;

const INFO: &str = r#"{"role":"primary","gas":{"unit":"cpu_ms_pir1","params":{"credit_sat":10,"gas_per_credit":72000,"base_gas_per_frame":20,"egress_gas_per_mb":1000},"databases":{"0":{"onion_register_keys":200,"onion_index_query":84050,"onion_chunk_query":214774,"onion_tree_tops":5},"1":{"oram_lookup":1380}}},"credits":{"enabled":true,"required":true}}"#;

struct FakeServer {
    script: Mutex<VecDeque<Vec<u8>>>,
    sent: Mutex<Vec<Vec<u8>>>,
    balance: Mutex<i64>,
    info: &'static str,
    best_effort_busy: Mutex<Option<bool>>,
}

fn error_frame(message: &str) -> Vec<u8> {
    let mut out = vec![RESP_ERROR];
    out.extend_from_slice(&(message.len() as u32).to_le_bytes());
    out.extend_from_slice(message.as_bytes());
    out
}

impl FakeServer {
    fn new(info: &'static str) -> Self {
        Self {
            script: Mutex::new(VecDeque::new()),
            sent: Mutex::new(Vec::new()),
            balance: Mutex::new(0),
            info,
            best_effort_busy: Mutex::new(None),
        }
    }

    fn answer(&self, request: &[u8]) -> Vec<u8> {
        self.sent.lock().unwrap().push(request.to_vec());
        let variant = request[4];
        if variant == REQ_GET_INFO_JSON {
            let mut out = vec![RESP_GET_INFO_JSON];
            out.extend_from_slice(self.info.as_bytes());
            return out;
        }
        if variant == REQ_CREDIT_PRESENT {
            let credits = u64::from(request[10]);
            let mut balance = self.balance.lock().unwrap();
            *balance += (credits * 72_000) as i64;
            let mut out = vec![RESP_CREDIT_OK];
            out.extend_from_slice(&(credits * 72_000).to_le_bytes());
            out.extend_from_slice(&balance.to_le_bytes());
            return out;
        }
        let card = ServerGasCard::from_info_json(self.info).unwrap().unwrap();
        if let Some((op, db_id)) = classify_frame(request) {
            if let Some(gas) = card.frame_gas(db_id, op) {
                let mut balance = self.balance.lock().unwrap();
                if *balance < gas as i64 {
                    if let Some(busy) = *self.best_effort_busy.lock().unwrap() {
                        if busy {
                            return error_frame(
                                "free capacity busy: oram serves 2 free frame(s) at a time and none was free within 10s; present credits for priority or retry later",
                            );
                        }
                        return self
                            .script
                            .lock()
                            .unwrap()
                            .pop_front()
                            .unwrap_or_else(|| vec![0x61; 100]);
                    }
                    let message = format!(
                        "insufficient gas: this frame needs {gas} and the connection has {}; present credits with REQ_CREDIT_PRESENT",
                        *balance
                    );
                    let mut out = vec![RESP_ERROR];
                    out.extend_from_slice(&(message.len() as u32).to_le_bytes());
                    out.extend_from_slice(message.as_bytes());
                    return out;
                }
                *balance -= gas as i64;
                let response = self
                    .script
                    .lock()
                    .unwrap()
                    .pop_front()
                    .unwrap_or_else(|| vec![0x61; 100]);
                *balance -= card.params.egress_gas(response.len() as u64 + 4) as i64;
                return response;
            }
        }
        self.script
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| vec![0x01, 0])
    }
}

struct FakeTransport {
    server: Arc<FakeServer>,
    inbox: VecDeque<Vec<u8>>,
}

#[async_trait]
impl PirTransport for FakeTransport {
    async fn send(&mut self, data: Vec<u8>) -> PirResult<()> {
        let answer = self.server.answer(&data);
        let mut framed = (answer.len() as u32).to_le_bytes().to_vec();
        framed.extend_from_slice(&answer);
        self.inbox.push_back(framed);
        Ok(())
    }
    async fn recv(&mut self) -> PirResult<Vec<u8>> {
        self.inbox
            .pop_front()
            .ok_or_else(|| PirError::Protocol("nothing to receive".into()))
    }
    async fn roundtrip(&mut self, request: &[u8]) -> PirResult<Vec<u8>> {
        Ok(self.server.answer(request))
    }
    async fn close(&mut self) -> PirResult<()> {
        Ok(())
    }
    fn url(&self) -> &str {
        "mock://credited"
    }
}

struct Wallet {
    credits_left: Mutex<u64>,
    calls: Mutex<Vec<u64>>,
}

impl CreditProvider for Wallet {
    fn present(&self, credits: u64) -> PirResult<Option<Presentation>> {
        self.calls.lock().unwrap().push(credits);
        let mut left = self.credits_left.lock().unwrap();
        if *left == 0 {
            return Ok(None);
        }
        let give = credits.min(*left).min(255);
        *left -= give;
        Ok(Some(Presentation {
            kind: CREDIT_PRESENT_KIND_CASHU,
            payload: vec![give as u8],
            credits: give,
        }))
    }
}

fn setup(
    info: &'static str,
    credits: u64,
) -> (Arc<FakeServer>, Arc<Wallet>, Box<dyn PirTransport>) {
    let server = Arc::new(FakeServer::new(info));
    let wallet = Arc::new(Wallet {
        credits_left: Mutex::new(credits),
        calls: Mutex::new(Vec::new()),
    });
    let transport = Box::new(FakeTransport {
        server: Arc::clone(&server),
        inbox: VecDeque::new(),
    });
    (server, wallet, transport)
}

fn oram_lookup(db_id: u8) -> Vec<u8> {
    let mut body = vec![db_id, 1, 0];
    body.extend_from_slice(&[7u8; 32]);
    encode_request(0x61, &body)
}

fn onion_tree_tops() -> Vec<u8> {
    encode_request(0x54, &[])
}

const INFO_BEST_EFFORT: &str = r#"{"role":"primary","gas":{"unit":"cpu_ms_pir1","params":{"credit_sat":10,"gas_per_credit":72000,"base_gas_per_frame":20,"egress_gas_per_mb":1000},"databases":{"0":{"onion_tree_tops":5},"1":{"oram_lookup":1380}}},"credits":{"enabled":true,"required":true,"access":{"onion":{"mode":"paid"},"oram":{"mode":"best-effort","free_concurrency":2}},"free_queue_wait_ms":10000}}"#;

#[tokio::test]
async fn the_status_describes_the_callers_backend_on_this_server() {
    for (backend, expected) in [
        (Backend::Oram, CreditStatus::BestEffort),
        (Backend::Onion, CreditStatus::Required),
    ] {
        let (_, wallet, transport) = setup(INFO_BEST_EFFORT, 5);
        let (_, status) = enable_credits(transport, wallet, backend).await;
        assert_eq!(status.unwrap(), expected, "{backend}");
    }
    let (_, wallet, transport) = setup(
        r#"{"role":"primary","gas":{"unit":"x","params":{"credit_sat":10,"gas_per_credit":72000,"base_gas_per_frame":20,"egress_gas_per_mb":1000},"databases":{}},"credits":{"enabled":false,"required":false,"access":{"onion":{"mode":"free"},"oram":{"mode":"best-effort","free_concurrency":1}}}}"#,
        5,
    );
    let (_, status) = enable_credits(transport, wallet, Backend::Oram).await;
    assert_eq!(status.unwrap(), CreditStatus::BestEffort);
}

#[tokio::test]
async fn best_effort_frames_go_out_unpaid_and_are_served_free() {
    let (server, wallet, transport) = setup(INFO_BEST_EFFORT, 10);
    *server.best_effort_busy.lock().unwrap() = Some(false);
    let (mut conn, _) = enable_credits(transport, wallet.clone(), Backend::Oram).await;
    let response = conn.roundtrip(&oram_lookup(1)).await.unwrap();
    assert_eq!(response[0], 0x61);
    assert!(wallet.calls.lock().unwrap().is_empty(), "nothing was paid");
    assert_eq!(*server.balance.lock().unwrap(), 0);
}

#[tokio::test]
async fn a_busy_free_lane_is_paid_for_when_the_wallet_can() {
    let (server, wallet, transport) = setup(INFO_BEST_EFFORT, 10);
    *server.best_effort_busy.lock().unwrap() = Some(true);
    let (mut conn, _) = enable_credits(transport, wallet.clone(), Backend::Oram).await;
    let response = conn.roundtrip(&oram_lookup(1)).await.unwrap();
    assert_eq!(response[0], 0x61, "served after paying");
    assert_eq!(wallet.calls.lock().unwrap().as_slice(), &[1]);
    let variants: Vec<u8> = server.sent.lock().unwrap().iter().map(|f| f[4]).collect();
    assert_eq!(variants, vec![0x03, 0x61, REQ_CREDIT_PRESENT, 0x61]);
    assert_eq!(*server.balance.lock().unwrap(), 72_000 - 1_400);
    conn.roundtrip(&oram_lookup(1)).await.unwrap();
    assert_eq!(wallet.calls.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn a_busy_refusal_of_a_frame_the_mirror_thought_covered_is_paid_for() {
    let (server, wallet, transport) = setup(INFO_BEST_EFFORT, 10);
    *server.best_effort_busy.lock().unwrap() = Some(true);
    let (mut conn, _) = enable_credits(transport, wallet.clone(), Backend::Oram).await;
    conn.roundtrip(&oram_lookup(1)).await.unwrap();
    *server.balance.lock().unwrap() = 1_399;
    let response = conn.roundtrip(&oram_lookup(1)).await.unwrap();
    assert_eq!(response[0], 0x61, "served after paying");
    assert_eq!(wallet.calls.lock().unwrap().as_slice(), &[1, 1]);
    let variants: Vec<u8> = server.sent.lock().unwrap().iter().map(|f| f[4]).collect();
    let present = REQ_CREDIT_PRESENT;
    assert_eq!(
        variants,
        vec![0x03, 0x61, present, 0x61, 0x61, present, 0x61]
    );
    assert_eq!(*server.balance.lock().unwrap(), 1_399 + 72_000 - 1_400);
}

#[tokio::test]
async fn a_busy_frame_alone_in_flight_is_paid_for_on_the_pipelined_path() {
    let (server, wallet, transport) = setup(INFO_BEST_EFFORT, 10);
    *server.best_effort_busy.lock().unwrap() = Some(true);
    let (mut conn, _) = enable_credits(transport, wallet.clone(), Backend::Oram).await;
    conn.send(oram_lookup(1)).await.unwrap();
    let frame = conn.recv().await.unwrap();
    assert_eq!(frame[4], 0x61, "served after paying");
    assert_eq!(wallet.calls.lock().unwrap().as_slice(), &[1]);
    let variants: Vec<u8> = server.sent.lock().unwrap().iter().map(|f| f[4]).collect();
    assert_eq!(variants, vec![0x03, 0x61, REQ_CREDIT_PRESENT, 0x61]);
    assert_eq!(*server.balance.lock().unwrap(), 72_000 - 1_400);
}

#[tokio::test]
async fn a_busy_frame_behind_another_in_flight_is_handed_back() {
    let (server, wallet, transport) = setup(INFO_BEST_EFFORT, 10);
    *server.best_effort_busy.lock().unwrap() = Some(true);
    let (mut conn, _) = enable_credits(transport, wallet.clone(), Backend::Oram).await;
    conn.send(oram_lookup(1)).await.unwrap();
    conn.send(oram_lookup(1)).await.unwrap();
    for _ in 0..2 {
        let frame = conn.recv().await.unwrap();
        assert_eq!(frame[4], RESP_ERROR);
        assert!(pir_credit::is_free_lane_busy(&decode_error_message(
            &frame[4..]
        )));
    }
    assert!(wallet.calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_busy_free_lane_without_credits_hands_the_refusal_back() {
    let (server, wallet, transport) = setup(INFO_BEST_EFFORT, 0);
    *server.best_effort_busy.lock().unwrap() = Some(true);
    let (mut conn, _) = enable_credits(transport, wallet.clone(), Backend::Oram).await;
    let response = conn.roundtrip(&oram_lookup(1)).await.unwrap();
    assert_eq!(response[0], RESP_ERROR);
    assert!(pir_credit::is_free_lane_busy(&decode_error_message(
        &response
    )));
    assert_eq!(wallet.calls.lock().unwrap().as_slice(), &[1]);
    let variants: Vec<u8> = server.sent.lock().unwrap().iter().map(|f| f[4]).collect();
    assert_eq!(variants, vec![0x03, 0x61]);
}

#[tokio::test]
async fn a_free_backend_is_not_wrapped_and_never_pays() {
    let (server, wallet, transport) = setup(
        r#"{"role":"primary","gas":{"unit":"x","params":{"credit_sat":10,"gas_per_credit":72000,"base_gas_per_frame":20,"egress_gas_per_mb":1000},"databases":{"1":{"oram_lookup":1380}}},"credits":{"enabled":true,"required":true,"access":{"onion":{"mode":"paid"},"oram":{"mode":"free"}}}}"#,
        5,
    );
    let (mut conn, status) = enable_credits(transport, wallet.clone(), Backend::Oram).await;
    assert_eq!(status.unwrap(), CreditStatus::NotRequired);
    *server.best_effort_busy.lock().unwrap() = Some(false);
    conn.roundtrip(&oram_lookup(1)).await.unwrap();
    assert!(wallet.calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn servers_without_credits_are_left_alone() {
    let (_, wallet, transport) = setup(r#"{"role":"primary"}"#, 5);
    let (_, status) = enable_credits(transport, wallet.clone(), Backend::Oram).await;
    assert_eq!(status.unwrap(), CreditStatus::NotEnabled);
    let (_, wallet, transport) = setup(
        r#"{"role":"primary","gas":{"unit":"x","params":{"credit_sat":10,"gas_per_credit":72000,"base_gas_per_frame":20,"egress_gas_per_mb":1000},"databases":{}},"credits":{"enabled":true,"required":false}}"#,
        5,
    );
    let (_, status) = enable_credits(transport, wallet.clone(), Backend::Oram).await;
    assert_eq!(status.unwrap(), CreditStatus::NotRequired);
    assert!(wallet.calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn metered_frames_are_funded_before_they_go_out() {
    let (server, wallet, transport) = setup(INFO, 10);
    let (mut conn, status) = enable_credits(transport, wallet.clone(), Backend::Onion).await;
    assert_eq!(status.unwrap(), CreditStatus::Required);
    conn.roundtrip(&encode_request(0x01, &[])).await.unwrap();
    assert!(wallet.calls.lock().unwrap().is_empty());
    let response = conn.roundtrip(&oram_lookup(1)).await.unwrap();
    assert_eq!(response[0], 0x61);
    assert_eq!(wallet.calls.lock().unwrap().as_slice(), &[1]);
    let variants: Vec<u8> = server.sent.lock().unwrap().iter().map(|f| f[4]).collect();
    assert_eq!(variants, vec![0x03, 0x01, REQ_CREDIT_PRESENT, 0x61]);
    assert_eq!(*server.balance.lock().unwrap(), 72_000 - 1_400);
    server
        .script
        .lock()
        .unwrap()
        .push_back(vec![0x54; 1_000_000]);
    conn.roundtrip(&onion_tree_tops()).await.unwrap();
    assert_eq!(wallet.calls.lock().unwrap().len(), 1);
    assert_eq!(*server.balance.lock().unwrap(), 72_000 - 1_400 - 25 - 1_000);
    for _ in 0..60 {
        conn.roundtrip(&oram_lookup(1)).await.unwrap();
    }
    let top_ups = server
        .sent
        .lock()
        .unwrap()
        .iter()
        .filter(|f| f[4] == REQ_CREDIT_PRESENT)
        .count();
    assert!(top_ups >= 2);
    assert!(*server.balance.lock().unwrap() >= 0);
}

#[tokio::test]
async fn pipelined_sends_are_funded_in_order_and_responses_attributed() {
    let (server, wallet, transport) = setup(INFO, 10);
    let (mut conn, _) = enable_credits(transport, wallet.clone(), Backend::Oram).await;
    conn.send(oram_lookup(1)).await.unwrap();
    conn.send(oram_lookup(1)).await.unwrap();
    let a = conn.recv().await.unwrap();
    let b = conn.recv().await.unwrap();
    assert_eq!(a[4], 0x61);
    assert_eq!(b[4], 0x61);
    assert_eq!(wallet.calls.lock().unwrap().as_slice(), &[1]);
    assert_eq!(*server.balance.lock().unwrap(), 72_000 - 2 * 1_400);
}

#[tokio::test]
async fn a_refusal_on_the_round_trip_path_is_retried_once_with_the_servers_numbers() {
    let (server, wallet, transport) = setup(INFO, 10);
    let (mut conn, _) = enable_credits(transport, wallet.clone(), Backend::Oram).await;
    conn.roundtrip(&oram_lookup(1)).await.unwrap();
    *server.balance.lock().unwrap() = 100;
    let response = conn.roundtrip(&oram_lookup(1)).await.unwrap();
    assert_eq!(response[0], 0x61, "retried after topping up");
    assert_eq!(wallet.calls.lock().unwrap().len(), 2);
    assert_eq!(*server.balance.lock().unwrap(), 100 + 72_000 - 1_400);
}

#[tokio::test]
async fn an_empty_wallet_fails_the_frame_with_a_clear_message() {
    let (_, wallet, transport) = setup(INFO, 0);
    let (mut conn, _) = enable_credits(transport, wallet.clone(), Backend::Oram).await;
    let error = conn.roundtrip(&oram_lookup(1)).await.unwrap_err();
    assert!(matches!(error, PirError::ServerError(m) if m.contains("credits required")));
}

#[tokio::test]
async fn unserved_backends_are_not_funded() {
    let (server, wallet, transport) = setup(INFO, 10);
    let (mut conn, _) = enable_credits(transport, wallet.clone(), Backend::Oram).await;
    server
        .script
        .lock()
        .unwrap()
        .push_back(vec![RESP_ERROR, 0, 0, 0, 0]);
    let _ = conn.roundtrip(&oram_lookup(0)).await.unwrap();
    assert!(wallet.calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn overloaded_refusal_never_charges_or_retries_in_paid_or_best_effort() {
    let overloaded = error_frame("server overloaded: host memory pressure; retry later");

    struct FixedTransport(Vec<u8>);
    #[async_trait::async_trait]
    impl PirTransport for FixedTransport {
        async fn send(&mut self, _: Vec<u8>) -> PirResult<()> {
            Ok(())
        }
        async fn recv(&mut self) -> PirResult<Vec<u8>> {
            let mut framed = (self.0.len() as u32).to_le_bytes().to_vec();
            framed.extend_from_slice(&self.0);
            Ok(framed)
        }
        async fn roundtrip(&mut self, _: &[u8]) -> PirResult<Vec<u8>> {
            Ok(self.0.clone())
        }
        async fn close(&mut self) -> PirResult<()> {
            Ok(())
        }
        fn url(&self) -> &str {
            "ws://test"
        }
    }
    let card = ServerGasCard::from_info_json(INFO).unwrap().unwrap();
    let w_be = Arc::new(Wallet {
        credits_left: Mutex::new(10),
        calls: Mutex::new(Vec::new()),
    });
    let mut be = CreditedTransport::with_policy(
        Box::new(FixedTransport(overloaded.clone())),
        card.clone(),
        w_be.clone(),
        AccessPolicy::uniform(Access::BestEffort {
            free_concurrency: 1,
            free_gas_per_hour: None,
        }),
        true,
    );
    let resp = be.roundtrip(&oram_lookup(1)).await.unwrap();
    assert!(pir_credit::is_server_overloaded(&decode_error_message(
        &resp
    )));
    assert!(w_be.calls.lock().unwrap().is_empty());
    assert_eq!(be.balance(), 0);

    let w_paid = Arc::new(Wallet {
        credits_left: Mutex::new(10),
        calls: Mutex::new(Vec::new()),
    });
    let mut paid =
        CreditedTransport::new(Box::new(FixedTransport(overloaded)), card, w_paid.clone());
    paid.balance = 72_000;
    let resp = paid.roundtrip(&oram_lookup(1)).await.unwrap();
    assert!(pir_credit::is_server_overloaded(&decode_error_message(
        &resp
    )));
    assert_eq!(paid.balance(), 72_000);
    assert!(w_paid.calls.lock().unwrap().is_empty());

    // Also verify recv() refunds admission gas without charging egress.
    let mut paid_recv = CreditedTransport::new(
        Box::new(FixedTransport(error_frame(
            "server overloaded: host memory pressure; retry later",
        ))),
        ServerGasCard::from_info_json(INFO).unwrap().unwrap(),
        w_paid,
    );
    paid_recv.balance = 72_000;
    paid_recv.send(oram_lookup(1)).await.unwrap();
    let frame = paid_recv.recv().await.unwrap();
    assert!(pir_credit::is_server_overloaded(&decode_error_message(
        &frame[4..]
    )));
    assert_eq!(paid_recv.balance(), 72_000);
}
