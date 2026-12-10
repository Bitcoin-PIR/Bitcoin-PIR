//! Gas metering (docs/CREDITS.md): the gas table this server derives from
//! the databases it loaded, the classifier that reduces a request frame to
//! a `MeteredOp`, the hourly per-opcode report, and the process-CPU clock
//! behind it.
//!
//! Nothing here charges anyone yet. Without an issuer the table is
//! informational (`GET_INFO_JSON` "gas") and the hourly line is the
//! observability that checks the calibration against production; charging
//! a per-connection balance arrives with the issuer client.

use std::collections::BTreeMap;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use futures_util::Sink;
use pir_credit::gas::{
    dpf_sibling_round, CuckooGeometry, DatabaseGeometry, GasTable, MeteredOp, OnionGeometry,
    OramGeometry, SubTableGeometry, TableKind, GAS_UNIT,
};
use pir_credit::{Calibration, GasParams, MeterSample, MeterWindow};
use pir_runtime_core::onionpir::{
    OnionPirBatchQuery, RegisterKeysMsg, REQ_ONIONPIR_CHUNK_QUERY, REQ_ONIONPIR_INDEX_QUERY,
    REQ_ONIONPIR_MERKLE_DATA_SIBLING, REQ_ONIONPIR_MERKLE_DATA_TREE_TOP,
    REQ_ONIONPIR_MERKLE_INDEX_SIBLING, REQ_ONIONPIR_MERKLE_INDEX_TREE_TOP, REQ_REGISTER_KEYS,
};
use pir_runtime_core::protocol::*;
use pir_runtime_core::table::{MappedDatabase, MappedSubTable, ServerState};
use tokio_tungstenite::tungstenite::Message;

/// How often the aggregate report is printed.
pub const METER_REPORT_INTERVAL: Duration = Duration::from_secs(3600);

fn sub_table_geometry(table: &MappedSubTable) -> SubTableGeometry {
    let groups = table.params.k as u64;
    SubTableGeometry {
        bins_per_group: table.bins_per_table as u64,
        groups,
        bytes: (table.table_byte_size as u64).saturating_mul(groups),
    }
}

/// The cuckoo tables DPF rounds scan and HarmonyPIR hint sets cover.
pub fn cuckoo_geometry(db: &MappedDatabase) -> CuckooGeometry {
    CuckooGeometry {
        index: sub_table_geometry(&db.index),
        chunk: sub_table_geometry(&db.chunk),
        index_siblings: db
            .bucket_merkle_index_siblings
            .iter()
            .map(sub_table_geometry)
            .collect(),
        chunk_siblings: db
            .bucket_merkle_chunk_siblings
            .iter()
            .map(sub_table_geometry)
            .collect(),
    }
}

/// Geometry of every loaded database: cuckoo tables from the server state,
/// OnionPIR NTT sizes per database (`onion[db_id]`, `None` where a database
/// has no OnionPIR data), ORAM slots per lookup from the direct ORAM tables
/// (`db_id → padded slots`).
pub fn database_geometries(
    state: &ServerState,
    onion: &[Option<OnionGeometry>],
    oram_slots: &BTreeMap<u8, u64>,
    oram_only: bool,
) -> BTreeMap<u8, DatabaseGeometry> {
    let mut out = BTreeMap::new();
    for (index, db) in state.databases.iter().enumerate() {
        let db_id = index as u8;
        let onion = onion.get(index).copied().flatten();
        let oram = oram_slots.get(&db_id).map(|slots| OramGeometry {
            slots_per_lookup: *slots,
        });
        out.insert(
            db_id,
            DatabaseGeometry {
                // An ORAM-only server prices no DPF or HarmonyPIR work.
                cuckoo: (!oram_only).then(|| cuckoo_geometry(db)),
                onion,
                oram,
            },
        );
    }
    out
}

/// Reduce a request frame (`payload[0]` is the variant) to what its price
/// depends on, plus the database it addresses. `None` for unmetered
/// variants and for frames the decoder rejects (dispatch answers those
/// with the decode error).
pub fn metered_op_for_frame(variant: u8, payload: &[u8]) -> Option<(MeteredOp, u8)> {
    match variant {
        REQ_INDEX_BATCH
        | REQ_CHUNK_BATCH
        | REQ_BUCKET_MERKLE_SIB_BATCH
        | REQ_HARMONY_HINTS
        | REQ_HARMONY_HINTS_V2
        | REQ_HARMONY_HINTS_V2_HALF
        | REQ_HARMONY_HINTS_V3
        | REQ_HARMONY_HINTS_V3_HALF
        | REQ_HARMONY_HINTS_256
        | REQ_HARMONY_BATCH_QUERY
        | REQ_ORAM_LOOKUP
        | REQ_ORAM_LOOKUP_V2 => match Request::decode(payload).ok()? {
            Request::IndexBatch(q) => Some((MeteredOp::DpfIndexRound, q.db_id)),
            Request::ChunkBatch(q) => Some((MeteredOp::DpfChunkRound, q.db_id)),
            Request::BucketMerkleSibBatch(q) => {
                let (table, level) = dpf_sibling_round(q.round_id)?;
                Some((MeteredOp::DpfSiblingPass { table, level }, q.db_id))
            }
            Request::HarmonyHints(h) => {
                Some((MeteredOp::HarmonyHintSet { level: h.level }, h.db_id))
            }
            Request::HarmonyHints256(h) => {
                Some((MeteredOp::HarmonyHintSet { level: h.level }, h.db_id))
            }
            Request::HarmonyHintsV2(h) => Some((MeteredOp::HarmonyPoolEntry, h.db_id)),
            Request::HarmonyHintsV3(h) => Some((MeteredOp::HarmonyPoolEntry, h.db_id)),
            Request::HarmonyHintsV2Half(h) => Some((MeteredOp::HarmonyContinuation, h.db_id)),
            Request::HarmonyHintsV3Half(h) => Some((MeteredOp::HarmonyContinuation, h.db_id)),
            Request::HarmonyBatchQuery(q) => Some((
                MeteredOp::HarmonyQuery {
                    level: q.level,
                    sub_queries: u32::from(q.sub_queries_per_group),
                },
                q.db_id,
            )),
            Request::OramLookup(q) => Some((MeteredOp::OramLookup, q.db_id)),
            Request::OramLookupV3(q) => Some((MeteredOp::OramLookup, q.db_id)),
            _ => None,
        },
        // Tree-top blobs carry an optional db_id byte after the variant.
        REQ_BUCKET_MERKLE_TREE_TOPS => {
            Some((MeteredOp::TreeTops, payload.get(1).copied().unwrap_or(0)))
        }
        REQ_ONIONPIR_MERKLE_INDEX_TREE_TOP | REQ_ONIONPIR_MERKLE_DATA_TREE_TOP => Some((
            MeteredOp::OnionTreeTops,
            payload.get(1).copied().unwrap_or(0),
        )),
        REQ_REGISTER_KEYS => {
            let msg = RegisterKeysMsg::decode(payload.get(1..)?).ok()?;
            Some((MeteredOp::OnionRegisterKeys, msg.db_id))
        }
        REQ_ONIONPIR_INDEX_QUERY => {
            let q = OnionPirBatchQuery::decode(payload.get(1..)?).ok()?;
            Some((MeteredOp::OnionIndexQuery, q.db_id))
        }
        REQ_ONIONPIR_CHUNK_QUERY => {
            let q = OnionPirBatchQuery::decode(payload.get(1..)?).ok()?;
            Some((MeteredOp::OnionChunkQuery, q.db_id))
        }
        REQ_ONIONPIR_MERKLE_INDEX_SIBLING | REQ_ONIONPIR_MERKLE_DATA_SIBLING => {
            let q = OnionPirBatchQuery::decode(payload.get(1..)?).ok()?;
            let table = if variant == REQ_ONIONPIR_MERKLE_INDEX_SIBLING {
                TableKind::Index
            } else {
                TableKind::Chunk
            };
            Some((MeteredOp::OnionSiblingQuery { table }, q.db_id))
        }
        _ => None,
    }
}

/// Process CPU time (all threads) from the OS clock; zero where the clock
/// is unavailable so the meter degrades to wall time only.
#[cfg(unix)]
pub fn process_cpu_time() -> Duration {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `clock_gettime` only writes the provided timespec.
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, &mut ts) };
    if rc != 0 {
        return Duration::ZERO;
    }
    Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32)
}

#[cfg(not(unix))]
pub fn process_cpu_time() -> Duration {
    Duration::ZERO
}

/// A request in flight: what [`CreditMeterV1::begin`] captured.
pub struct InFlightRequest {
    started: Instant,
    cpu_at_start: Duration,
    in_flight: usize,
}

/// The server's gas table, parameters, and hourly meter.
pub struct CreditMeterV1 {
    params: GasParams,
    table: GasTable,
    window: Mutex<MeterWindow>,
    in_flight: AtomicUsize,
}

impl CreditMeterV1 {
    pub fn new(params: GasParams, databases: BTreeMap<u8, DatabaseGeometry>) -> Self {
        Self {
            params,
            table: GasTable::new(Calibration::PIR1_2026_12, databases),
            window: Mutex::new(MeterWindow::new(METER_REPORT_INTERVAL, Instant::now())),
            in_flight: AtomicUsize::new(0),
        }
    }

    pub fn from_loaded(
        params: GasParams,
        state: &ServerState,
        onion: &[Option<OnionGeometry>],
        oram_slots: &BTreeMap<u8, u64>,
        oram_only: bool,
    ) -> Self {
        Self::new(
            params,
            database_geometries(state, onion, oram_slots, oram_only),
        )
    }

    #[cfg(test)]
    pub fn table(&self) -> &GasTable {
        &self.table
    }

    /// Gas a metered frame must cover before dispatch (work plus base fee);
    /// `None` for unmetered frames and backends this database does not
    /// serve, which the gate lets through.
    pub fn admission_gas(&self, op: Option<(MeteredOp, u8)>) -> Option<u64> {
        let (op, db_id) = op?;
        let work = self.table.work_gas(db_id, op)?;
        Some(self.params.frame_gas(work))
    }

    /// Gas `response_bytes` of egress cost under the current parameters.
    pub fn egress_gas(&self, response_bytes: u64) -> u64 {
        self.params.egress_gas(response_bytes)
    }

    /// Gas a frame is priced at: work plus base fee plus egress, or 0 for
    /// unmetered frames and backends this database does not serve.
    pub fn frame_gas(&self, op: Option<(MeteredOp, u8)>, egress_bytes: u64) -> u64 {
        let Some((op, db_id)) = op else { return 0 };
        let Some(work) = self.table.work_gas(db_id, op) else {
            return 0;
        };
        self.params
            .frame_gas(work)
            .saturating_add(self.params.egress_gas(egress_bytes))
    }

    pub fn begin(&self) -> InFlightRequest {
        let in_flight = self.in_flight.fetch_add(1, Ordering::Relaxed) + 1;
        InFlightRequest {
            started: Instant::now(),
            cpu_at_start: process_cpu_time(),
            in_flight,
        }
    }

    pub fn finish(
        &self,
        request: InFlightRequest,
        variant: u8,
        op: Option<(MeteredOp, u8)>,
        egress_bytes: u64,
    ) {
        self.in_flight.fetch_sub(1, Ordering::Relaxed);
        let sample = MeterSample {
            variant,
            db_id: op.map(|(_, db_id)| db_id).unwrap_or(0),
            gas: self.frame_gas(op, egress_bytes),
            cpu: process_cpu_time().saturating_sub(request.cpu_at_start),
            wall: request.started.elapsed(),
            egress_bytes,
            in_flight: request.in_flight,
        };
        self.window.lock().unwrap().record(sample);
    }

    pub fn due_lines(&self, now: Instant) -> Option<Vec<String>> {
        self.window.lock().unwrap().due(now)
    }

    fn per_database_entries(&self, db_id: u8) -> Vec<(&'static str, String)> {
        let gas = |op| self.table.work_gas(db_id, op);
        let list = |values: Vec<Option<u64>>| -> Option<String> {
            let values: Option<Vec<u64>> = values.into_iter().collect();
            values.map(|v| {
                format!(
                    "[{}]",
                    v.iter()
                        .map(|g| g.to_string())
                        .collect::<Vec<_>>()
                        .join(",")
                )
            })
        };
        let cuckoo = self.table.geometry(db_id).and_then(|g| g.cuckoo.as_ref());
        let index_levels = cuckoo.map(|c| c.index_siblings.len()).unwrap_or(0);
        let chunk_levels = cuckoo.map(|c| c.chunk_siblings.len()).unwrap_or(0);
        let mut entries: Vec<(&'static str, Option<String>)> = vec![
            (
                "dpf_index_round",
                gas(MeteredOp::DpfIndexRound).map(|g| g.to_string()),
            ),
            (
                "dpf_chunk_round",
                gas(MeteredOp::DpfChunkRound).map(|g| g.to_string()),
            ),
            (
                "dpf_index_sibling_pass",
                list(
                    (0..index_levels)
                        .map(|level| {
                            gas(MeteredOp::DpfSiblingPass {
                                table: TableKind::Index,
                                level: level as u8,
                            })
                        })
                        .collect(),
                ),
            ),
            (
                "dpf_chunk_sibling_pass",
                list(
                    (0..chunk_levels)
                        .map(|level| {
                            gas(MeteredOp::DpfSiblingPass {
                                table: TableKind::Chunk,
                                level: level as u8,
                            })
                        })
                        .collect(),
                ),
            ),
            ("tree_tops", gas(MeteredOp::TreeTops).map(|g| g.to_string())),
            (
                "onion_register_keys",
                gas(MeteredOp::OnionRegisterKeys).map(|g| g.to_string()),
            ),
            (
                "onion_index_query",
                gas(MeteredOp::OnionIndexQuery).map(|g| g.to_string()),
            ),
            (
                "onion_chunk_query",
                gas(MeteredOp::OnionChunkQuery).map(|g| g.to_string()),
            ),
            (
                "onion_sibling_query",
                gas(MeteredOp::OnionSiblingQuery {
                    table: TableKind::Index,
                })
                .map(|g| g.to_string()),
            ),
            (
                "harmony_pool_entry",
                gas(MeteredOp::HarmonyPoolEntry).map(|g| g.to_string()),
            ),
            (
                "harmony_index_sibling_set",
                list(
                    (0..index_levels)
                        .map(|level| {
                            gas(MeteredOp::HarmonyHintSet {
                                level: 10 + level as u8,
                            })
                        })
                        .collect(),
                ),
            ),
            (
                "harmony_chunk_sibling_set",
                list(
                    (0..chunk_levels)
                        .map(|level| {
                            gas(MeteredOp::HarmonyHintSet {
                                level: 20 + level as u8,
                            })
                        })
                        .collect(),
                ),
            ),
            (
                "harmony_query_index",
                gas(MeteredOp::HarmonyQuery {
                    level: 0,
                    sub_queries: 1,
                })
                .map(|g| g.to_string()),
            ),
            (
                "harmony_query_chunk",
                gas(MeteredOp::HarmonyQuery {
                    level: 1,
                    sub_queries: 1,
                })
                .map(|g| g.to_string()),
            ),
            (
                "oram_lookup",
                gas(MeteredOp::OramLookup).map(|g| g.to_string()),
            ),
        ];
        entries
            .drain(..)
            .filter_map(|(name, value)| value.map(|v| (name, v)))
            .collect()
    }

    /// Startup log lines: the parameters, then one line per database.
    pub fn startup_lines(&self) -> Vec<String> {
        let p = &self.params;
        let mut lines = vec![format!(
            "Gas meter: unit={GAS_UNIT} credit_sat={} gas_per_credit={} base_gas_per_frame={} egress_gas_per_mb={} (report every {}s)",
            p.credit_sat,
            p.gas_per_credit,
            p.base_gas_per_frame,
            p.egress_gas_per_mb,
            METER_REPORT_INTERVAL.as_secs()
        )];
        for db_id in self.table.databases().keys() {
            let entries = self
                .per_database_entries(*db_id)
                .into_iter()
                .map(|(name, value)| format!("{name}={value}"))
                .collect::<Vec<_>>()
                .join(" ");
            lines.push(format!("[gas db={db_id}] {entries}"));
        }
        lines
    }

    /// `,"gas":{...}` for `GET_INFO_JSON`: unit, parameters, and the work gas
    /// of every metered request kind per database (all public geometry).
    pub fn info_json_fragment(&self) -> String {
        let p = &self.params;
        let mut json = format!(
            r#","gas":{{"unit":"{GAS_UNIT}","params":{{"credit_sat":{},"gas_per_credit":{},"base_gas_per_frame":{},"egress_gas_per_mb":{}}},"databases":{{"#,
            p.credit_sat, p.gas_per_credit, p.base_gas_per_frame, p.egress_gas_per_mb
        );
        for (i, db_id) in self.table.databases().keys().enumerate() {
            if i > 0 {
                json.push(',');
            }
            json.push_str(&format!(r#""{db_id}":{{"#));
            for (j, (name, value)) in self.per_database_entries(*db_id).into_iter().enumerate() {
                if j > 0 {
                    json.push(',');
                }
                json.push_str(&format!(r#""{name}":{value}"#));
            }
            json.push('}');
        }
        json.push_str("}}");
        json
    }
}

/// Counts the bytes of every WebSocket message written through it, so the
/// meter can attribute egress to the request being served.
pub struct CountingSink<S> {
    inner: S,
    bytes: Arc<AtomicU64>,
}

impl<S> CountingSink<S> {
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            bytes: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn bytes_sent(&self) -> u64 {
        self.bytes.load(Ordering::Relaxed)
    }
}

impl<S> Sink<Message> for CountingSink<S>
where
    S: Sink<Message> + Unpin,
{
    type Error = S::Error;

    fn poll_ready(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut self.inner).poll_ready(cx)
    }

    fn start_send(mut self: Pin<&mut Self>, item: Message) -> Result<(), Self::Error> {
        self.bytes.fetch_add(item.len() as u64, Ordering::Relaxed);
        Pin::new(&mut self.inner).start_send(item)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut self.inner).poll_close(cx)
    }
}

#[cfg(test)]
mod tests;
