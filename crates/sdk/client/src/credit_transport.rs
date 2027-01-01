//! The credited transport (docs/CREDITS.md "Metering on the server"): a
//! [`PirTransport`] wrapper that keeps one connection's gas balance funded.
//!
//! Before a metered frame goes out it is priced like the server prices it
//! (work from the server's gas card, the base fee, plus an estimate of the
//! response bytes the server charges afterwards); when the balance would
//! not cover that, credits are obtained from the [`CreditProvider`] and
//! presented on the same connection first. Responses are attributed to the
//! frames that caused them so egress is charged as the server charges it,
//! every receipt resynchronises the balance with the server's own figure,
//! and a refusal that names its numbers resynchronises too and is retried
//! once on the round-trip path.
//!
//! Frames the server does not meter and servers that do not charge never
//! touch a provider: [`enable_credits`] reads the server's info JSON and
//! wraps only where the server says it charges.
//!
//! Each server publishes an access policy per backend (docs/CREDITS.md
//! "Access policy"): free, paid, or best-effort. A best-effort frame goes
//! out unpaid first unless credits already on the connection cover it; if
//! the server answers that its free lane is busy, the frame is paid for and
//! sent again when the provider has credits, and the busy refusal is handed
//! back otherwise. That retry happens whenever the frame was the only one in
//! flight on its connection (every round trip, and a send followed by its
//! receive); a frame refused behind another pipelined frame ends its
//! request.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

use async_trait::async_trait;
use pir_credit::gas::MeteredOp;
use pir_credit::{GasParams, PublishedAccess};
use pir_sdk::{PirError, PirMetrics, PirResult};
use serde::Deserialize;

use crate::credit_frames::{classify_frame, expected_response_bytes, op_family};
use crate::credits::{
    encode_credit_present_body, parse_credit_response, parse_insufficient_gas, CreditReceipt,
    ServerGasCard, REQ_CREDIT_PRESENT,
};
use crate::protocol::encode_request;
use crate::transport::PirTransport;

/// The access-policy types: [`enable_credits`] resolves the server's policy
/// for a [`Backend`], and [`CreditedTransport::with_policy`] follows it.
pub use pir_credit::{Access, AccessPolicy, Backend};

/// Mirrors `REQ_GET_INFO_JSON` / `RESP_GET_INFO_JSON` (`0x03`).
const REQ_GET_INFO_JSON: u8 = 0x03;
const RESP_GET_INFO_JSON: u8 = 0x03;
const RESP_ERROR: u8 = 0xff;

/// Credits a provider hands over for one presentation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Presentation {
    /// `CREDIT_PRESENT_KIND_CASHU`.
    pub kind: u8,
    pub payload: Vec<u8>,
    /// Credits the payload is worth (the balance the server will add is
    /// `credits × gas_per_credit`).
    pub credits: u64,
}

/// Source of presentations: a Cashu token store, or anything else that can
/// produce `credits` credits on demand.
/// Shared by every connection of one client, so it takes `&self`.
pub trait CreditProvider: Send + Sync {
    /// A presentation worth at least `credits` credits, `None` when the
    /// provider has nothing left. A presentation worth more than asked is
    /// fine (the connection keeps the change until it closes); one worth
    /// less is presented and followed by another request.
    fn present(&self, credits: u64) -> PirResult<Option<Presentation>>;
}

/// What a server's info JSON means for one backend's frames.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CreditStatus {
    /// The server takes no credits and serves this backend free (it predates
    /// credits or has no issuer): nothing to present.
    NotEnabled,
    /// The server takes credits but serves this backend free: presenting
    /// would only spend credits.
    NotRequired,
    /// This backend's metered frames must be paid: the connection is now
    /// credited.
    Required,
    /// This backend's metered frames are served free on a best-effort lane
    /// while the server has room; the connection pays only when the lane is
    /// busy and the provider has credits.
    BestEffort,
}

#[derive(Deserialize)]
struct CreditFlags {
    #[serde(default)]
    enabled: bool,
    #[serde(default)]
    required: bool,
    #[serde(default)]
    access: Option<PublishedAccess>,
}

#[derive(Deserialize)]
struct InfoEnvelope {
    gas: Option<ServerGasCard>,
    credits: Option<CreditFlags>,
}

/// Read the server's info JSON over `conn` and, unless the server serves
/// everything `backend`'s client sends for free, wrap `conn` so its metered
/// frames follow the server's access policy: paid frames are funded from
/// `provider` before they go out, best-effort frames go out unpaid and are
/// paid for only when the server's free lane is busy. Call after the
/// secure-channel upgrade: presentations are bearer material. The transport
/// comes back in every case; the status describes `backend` on this server.
pub async fn enable_credits(
    mut conn: Box<dyn PirTransport>,
    provider: Arc<dyn CreditProvider>,
    backend: Backend,
) -> (Box<dyn PirTransport>, PirResult<CreditStatus>) {
    let info = match read_info(conn.as_mut()).await {
        Ok(info) => info,
        Err(error) => return (conn, Err(error)),
    };
    let (enabled, policy) = match &info.credits {
        Some(flags) => (
            flags.enabled,
            PublishedAccess::resolve(flags.access.as_ref(), flags.enabled && flags.required),
        ),
        None => (false, AccessPolicy::uniform(Access::Free)),
    };
    let status = match policy.get(backend) {
        Access::Free if enabled => CreditStatus::NotRequired,
        Access::Free => CreditStatus::NotEnabled,
        Access::Paid => CreditStatus::Required,
        Access::BestEffort { .. } => CreditStatus::BestEffort,
    };
    if policy.get(backend).is_free() {
        return (conn, Ok(status));
    }
    let Some(card) = info.gas else {
        return (
            conn,
            Err(PirError::Protocol(
                "server meters frames but publishes no gas card".into(),
            )),
        );
    };
    (
        Box::new(CreditedTransport::with_policy(
            conn, card, provider, policy, enabled,
        )),
        Ok(status),
    )
}

async fn read_info(conn: &mut dyn PirTransport) -> PirResult<InfoEnvelope> {
    let response = conn
        .roundtrip(&encode_request(REQ_GET_INFO_JSON, &[]))
        .await?;
    match response.first() {
        Some(&RESP_GET_INFO_JSON) => {}
        Some(&RESP_ERROR) => {
            return Err(PirError::ServerError(decode_error_message(&response)));
        }
        _ => return Err(PirError::Protocol("expected the JSON info response".into())),
    }
    serde_json::from_slice(&response[1..])
        .map_err(|e| PirError::Protocol(format!("server info JSON: {e}")))
}

/// One frame the server has not answered yet, as the wrapper priced it.
#[derive(Clone, Copy, Debug)]
enum Outstanding {
    /// A metered frame, with its kind and pre-charged admission gas.
    Metered {
        op: MeteredOp,
        admission: u64,
        frames_seen: u32,
    },
    /// A best-effort frame sent unpaid: served free, or refused as busy.
    FreeLane { frames_seen: u32 },
    /// A frame the server does not charge.
    Free { frames_seen: u32 },
}

impl Outstanding {
    fn frames_seen(&self) -> u32 {
        match self {
            Outstanding::Metered { frames_seen, .. }
            | Outstanding::FreeLane { frames_seen, .. }
            | Outstanding::Free { frames_seen } => *frames_seen,
        }
    }

    fn note_frame(&mut self) {
        match self {
            Outstanding::Metered { frames_seen, .. }
            | Outstanding::FreeLane { frames_seen, .. }
            | Outstanding::Free { frames_seen } => {
                *frames_seen += 1;
            }
        }
    }
}

/// [`PirTransport`] wrapper keeping the connection's balance funded.
pub struct CreditedTransport {
    inner: Box<dyn PirTransport>,
    card: ServerGasCard,
    provider: Arc<dyn CreditProvider>,
    /// The client's view of the server's balance for this connection.
    balance: i64,
    /// Sent frames whose responses are still to come, in order.
    outstanding: VecDeque<Outstanding>,
    /// Largest response seen per request family, replacing the built-in
    /// estimates once known.
    observed: HashMap<u32, u64>,
    /// Credits presented on this connection so far.
    presented_credits: u64,
    /// What the server charges, per backend.
    policy: AccessPolicy,
    /// Whether the server takes presentations at all (it has an issuer).
    can_pay: bool,
    /// The best-effort frame in flight, while it is the only one: a busy
    /// refusal of it can be paid for and sent again from `recv`.
    busy_retry: Option<BusyRetry>,
}

/// A best-effort frame kept for a paid resend, with the balance before it.
struct BusyRetry {
    request: Vec<u8>,
    balance_before: i64,
}

impl CreditedTransport {
    /// A transport for a server that charges every metered frame.
    pub fn new(
        inner: Box<dyn PirTransport>,
        card: ServerGasCard,
        provider: Arc<dyn CreditProvider>,
    ) -> Self {
        Self::with_policy(
            inner,
            card,
            provider,
            AccessPolicy::uniform(Access::Paid),
            true,
        )
    }

    /// A transport following the server's published access policy.
    pub fn with_policy(
        inner: Box<dyn PirTransport>,
        card: ServerGasCard,
        provider: Arc<dyn CreditProvider>,
        policy: AccessPolicy,
        can_pay: bool,
    ) -> Self {
        Self {
            inner,
            card,
            provider,
            balance: 0,
            outstanding: VecDeque::new(),
            observed: HashMap::new(),
            presented_credits: 0,
            policy,
            can_pay,
            busy_retry: None,
        }
    }

    pub fn card(&self) -> &ServerGasCard {
        &self.card
    }

    fn params(&self) -> &GasParams {
        &self.card.params
    }

    /// The client's current view of the connection's balance.
    pub fn balance(&self) -> i64 {
        self.balance
    }

    /// Credits presented on this connection so far.
    pub fn presented_credits(&self) -> u64 {
        self.presented_credits
    }

    fn admission_gas(&self, op: MeteredOp, db_id: u8) -> Option<u64> {
        self.card.frame_gas(db_id, op)
    }

    fn egress_reserve(&self, op: MeteredOp) -> u64 {
        let bytes = self
            .observed
            .get(&op_family(op))
            .copied()
            .map_or(expected_response_bytes(op), |seen| {
                seen.max(seen / 8 + seen)
            });
        self.params().egress_gas(bytes)
    }

    /// Present credits until the balance covers `needed` gas.
    async fn top_up(&mut self, needed: i128) -> PirResult<()> {
        if self.top_up_if_possible(needed).await? {
            return Ok(());
        }
        let shortfall = u64::try_from(needed - i128::from(self.balance)).unwrap_or(u64::MAX);
        let credits = self.params().credits_to_cover(shortfall).max(1);
        Err(PirError::ServerError(format!(
            "credits required: this frame needs {credits} more credit(s) and the wallet has none"
        )))
    }

    /// Present credits until the balance covers `needed` gas; `Ok(false)`
    /// when the provider runs out first.
    async fn top_up_if_possible(&mut self, needed: i128) -> PirResult<bool> {
        let mut attempts = 0;
        while i128::from(self.balance) < needed {
            attempts += 1;
            if attempts > 4 {
                return Err(PirError::Protocol(
                    "credits: the balance did not reach the frame's price after four presentations"
                        .into(),
                ));
            }
            let shortfall = u64::try_from(needed - i128::from(self.balance)).unwrap_or(u64::MAX);
            let credits = self.params().credits_to_cover(shortfall).max(1);
            let Some(presentation) = self.provider.present(credits)? else {
                return Ok(false);
            };
            let body = encode_credit_present_body(presentation.kind, &presentation.payload)?;
            let response = self
                .inner
                .roundtrip(&encode_request(REQ_CREDIT_PRESENT, &body))
                .await?;
            let receipt = parse_credit_response(&response)?;
            self.presented_credits += presentation.credits;
            self.apply_receipt(receipt);
        }
        Ok(true)
    }

    /// Adopt the server's balance from a receipt.
    fn apply_receipt(&mut self, receipt: CreditReceipt) {
        // A presentation is a round trip of its own, sent before the frame
        // it funds, so nothing metered is in flight when the receipt
        // arrives and the server's figure is exact.
        self.balance = receipt.gas_balance;
    }

    /// Price and, if needed, fund a frame before it goes out.
    async fn before_send(&mut self, frame: &[u8]) -> PirResult<Outstanding> {
        let Some((op, db_id)) = classify_frame(frame) else {
            return Ok(Outstanding::Free { frames_seen: 0 });
        };
        let Some(admission) = self.admission_gas(op, db_id) else {
            // The server does not serve this backend for that database: it
            // will refuse the frame for free.
            return Ok(Outstanding::Free { frames_seen: 0 });
        };
        let admission_signed = i64::try_from(admission).unwrap_or(i64::MAX);
        match self.policy.for_op(op).1 {
            Access::Free => Ok(Outstanding::Free { frames_seen: 0 }),
            Access::BestEffort { .. } if self.balance < admission_signed => {
                // Mirrors the server: an uncovered frame goes to the free
                // lane and leaves the balance alone.
                Ok(Outstanding::FreeLane { frames_seen: 0 })
            }
            Access::BestEffort { .. } => {
                // Credits already on the connection cover it: the server
                // charges it and serves it first.
                self.balance -= admission_signed;
                Ok(Outstanding::Metered {
                    op,
                    admission,
                    frames_seen: 0,
                })
            }
            Access::Paid => {
                let needed = i128::from(admission) + i128::from(self.egress_reserve(op));
                if i128::from(self.balance) < needed {
                    self.top_up(needed).await?;
                }
                self.balance -= admission_signed;
                Ok(Outstanding::Metered {
                    op,
                    admission,
                    frames_seen: 0,
                })
            }
        }
    }

    /// Book a refused `request` as sent again, now funded: `admission` is
    /// what the server charges before dispatch. The refusal answered the
    /// previous entry, so the next response is attributed to `entry`.
    fn book_resend(&mut self, entry: Outstanding, admission: u64) {
        self.balance -= i64::try_from(admission).unwrap_or(i64::MAX);
        self.close_answered_head();
        self.outstanding.push_back(entry);
    }

    /// A best-effort lane answered `request` busy and charged nothing: the
    /// server's balance did not cover it, whatever this mirror expected (it
    /// counts egress a little behind the server). When the provider can,
    /// fund it for priority and book the resend; `false` leaves the refusal
    /// standing. `entry` is how the frame went out, `balance_before` the
    /// balance before it did.
    async fn fund_after_busy(
        &mut self,
        request: &[u8],
        entry: Outstanding,
        balance_before: i64,
    ) -> PirResult<bool> {
        self.balance = balance_before;
        let Some((op, db_id)) = classify_frame(request) else {
            return Ok(false);
        };
        let admission = self.admission_gas(op, db_id).unwrap_or(0);
        let mut needed = i128::from(admission) + i128::from(self.egress_reserve(op));
        if let Outstanding::Metered { .. } = entry {
            // The mirror thought the balance covered the frame: present at
            // least once so the receipt resynchronises it.
            needed = needed.max(i128::from(self.balance) + 1);
        }
        if !self.can_pay || !self.top_up_if_possible(needed).await? {
            return Ok(false);
        }
        self.book_resend(
            Outstanding::Metered {
                op,
                admission,
                frames_seen: 0,
            },
            admission,
        );
        Ok(true)
    }

    /// Whether `entry` went out under a best-effort access mode.
    fn is_best_effort(&self, entry: &Outstanding) -> bool {
        match entry {
            Outstanding::FreeLane { .. } => true,
            Outstanding::Metered { op, .. } => {
                matches!(self.policy.for_op(*op).1, Access::BestEffort { .. })
            }
            Outstanding::Free { .. } => false,
        }
    }

    /// Whether `response` is a best-effort lane refusal.
    fn is_busy(response: &[u8]) -> bool {
        response.first() == Some(&RESP_ERROR)
            && pir_credit::is_free_lane_busy(&decode_error_message(response))
    }

    /// Whether `response` is a host-overload refusal (nothing charged, do not pay).
    fn is_overloaded(response: &[u8]) -> bool {
        response.first() == Some(&RESP_ERROR)
            && pir_credit::is_server_overloaded(&decode_error_message(response))
    }

    fn refund_entry(&mut self, entry: Option<Outstanding>) {
        if let Some(Outstanding::Metered { admission, .. }) = entry {
            self.balance += i64::try_from(admission).unwrap_or(i64::MAX);
        }
    }

    /// Attribute a received frame to the oldest unanswered request.
    fn after_recv(&mut self, response_len: u64) -> Option<&'static str> {
        let head = self.outstanding.front_mut()?;
        head.note_frame();
        if let Outstanding::Metered {
            op, frames_seen, ..
        } = *head
        {
            let egress = self.params().egress_gas(response_len);
            self.balance -= i64::try_from(egress).unwrap_or(i64::MAX);
            let family = op_family(op);
            let entry = self.observed.entry(family).or_insert(0);
            // Multi-frame responses count every frame of one response.
            if frames_seen <= 1 {
                *entry = (*entry).max(response_len);
            } else {
                *entry = entry.saturating_add(response_len);
            }
        }
        // A later request exists: this response finished the head.
        if self.outstanding.len() > 1 {
            self.outstanding.pop_front();
        }
        None
    }

    /// Before a new request goes out, the previous single-response request
    /// is over once it has been answered at all.
    fn close_answered_head(&mut self) {
        if self.outstanding.len() == 1 && self.outstanding[0].frames_seen() > 0 {
            self.outstanding.pop_front();
        }
    }

    /// A refusal naming the server's numbers: resynchronise and report the
    /// gas the frame needs.
    fn note_refusal(&mut self, response: &[u8]) -> Option<u64> {
        if response.first() != Some(&RESP_ERROR) {
            return None;
        }
        let message = decode_error_message(response);
        let (needed, balance) = parse_insufficient_gas(&message)?;
        self.balance = balance;
        Some(needed)
    }
}

fn decode_error_message(response: &[u8]) -> String {
    if response.len() >= 5 {
        let len = u32::from_le_bytes(response[1..5].try_into().expect("four bytes")) as usize;
        if 5 + len <= response.len() {
            return String::from_utf8_lossy(&response[5..5 + len]).into_owned();
        }
    }
    String::from_utf8_lossy(response.get(1..).unwrap_or_default()).into_owned()
}

#[async_trait]
impl PirTransport for CreditedTransport {
    async fn send(&mut self, data: Vec<u8>) -> PirResult<()> {
        self.close_answered_head();
        let balance_before = self.balance;
        let entry = self.before_send(&data).await?;
        // A best-effort frame alone in flight can be paid for and sent again
        // if the lane answers busy. Behind or ahead of another frame the
        // caller owns the ordering, and a refusal ends its request.
        self.busy_retry =
            (self.outstanding.is_empty() && self.is_best_effort(&entry)).then(|| BusyRetry {
                request: data.clone(),
                balance_before,
            });
        self.inner.send(data).await?;
        self.outstanding.push_back(entry);
        Ok(())
    }

    async fn recv(&mut self) -> PirResult<Vec<u8>> {
        let frame = self.inner.recv().await?;
        if frame.len() > 4 && Self::is_overloaded(&frame[4..]) {
            self.busy_retry = None;
            let entry = self.outstanding.pop_front();
            self.refund_entry(entry);
            return Ok(frame);
        }
        self.after_recv(frame.len() as u64);
        let busy = frame.len() > 4 && Self::is_busy(&frame[4..]);
        let retry = self.busy_retry.take();
        let head = self.outstanding.front().copied();
        if let (Some(retry), Some(entry), true) = (retry, head, busy) {
            if self
                .fund_after_busy(&retry.request, entry, retry.balance_before)
                .await?
            {
                self.inner.send(retry.request).await?;
                let frame = self.inner.recv().await?;
                self.after_recv(frame.len() as u64);
                return Ok(frame);
            }
            return Ok(frame);
        }
        // Any other refusal on the pipelined path cannot be retried here
        // (the caller owns the ordering); resynchronise so the next frame
        // pays.
        if frame.len() > 4 {
            self.note_refusal(&frame[4..]);
        }
        Ok(frame)
    }

    async fn roundtrip(&mut self, request: &[u8]) -> PirResult<Vec<u8>> {
        self.close_answered_head();
        self.busy_retry = None;
        let balance_before = self.balance;
        let entry = self.before_send(request).await?;
        self.outstanding.push_back(entry);
        let response = self.inner.roundtrip(request).await?;
        if Self::is_overloaded(&response) {
            let entry = self.outstanding.pop_back();
            self.refund_entry(entry);
            return Ok(response);
        }
        self.after_recv(response.len() as u64 + 4);
        if Self::is_busy(&response) {
            // Pay for priority if the provider can, otherwise the refusal
            // stands.
            if !self.fund_after_busy(request, entry, balance_before).await? {
                return Ok(response);
            }
        } else if let Some(needed) = self.note_refusal(&response) {
            // The server's own numbers: fund exactly that and send once more.
            let reserve = match entry {
                Outstanding::Metered { op, .. } => self.egress_reserve(op),
                Outstanding::FreeLane { .. } | Outstanding::Free { .. } => 0,
            };
            self.top_up(i128::from(needed) + i128::from(reserve))
                .await?;
            let resend_entry = match entry {
                Outstanding::Metered { op, .. } => Outstanding::Metered {
                    op,
                    admission: needed,
                    frames_seen: 0,
                },
                other => other,
            };
            self.book_resend(resend_entry, needed);
        } else {
            return Ok(response);
        }
        let response = self.inner.roundtrip(request).await?;
        if Self::is_overloaded(&response) {
            let entry = self.outstanding.pop_back();
            self.refund_entry(entry);
            return Ok(response);
        }
        self.after_recv(response.len() as u64 + 4);
        Ok(response)
    }

    async fn close(&mut self) -> PirResult<()> {
        self.inner.close().await
    }

    fn url(&self) -> &str {
        self.inner.url()
    }

    fn set_metrics_recorder(
        &mut self,
        recorder: Option<Arc<dyn PirMetrics>>,
        backend: &'static str,
    ) {
        self.inner.set_metrics_recorder(recorder, backend);
    }
}

#[cfg(test)]
mod tests;
