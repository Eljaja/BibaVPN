//! Optional byte-credit extension and bounded, independent duplex stream pumps.
use super::*;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Mutex as StdMutex;

use anyhow::{bail, Context};
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, Notify, OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;
use tokio_tungstenite::tungstenite::Message;

use crate::frame::read_padded_frame_bytes;
use crate::frame::AdaptivePadState;
use crate::frame::PreparedFrame;
#[cfg(test)]
use crate::read_padded_frame_into;
use crate::retry::{maybe_server_ack_and_rtt_mask, maybe_ws_send_jitter, ws_ping_period_duration};

// Bytes -> Vec returns the complete allocation capacity, normalizing a sliced
// prefix with a memmove when uniquely owned. Shared/static inputs copy instead.
// Unlike try_into_mut().capacity(), Vec capacity includes any hidden prefix.
fn own_received_frame(blob: Bytes) -> Vec<u8> {
    blob.into()
}

const OPEN_CREDIT: u8 = 0x20;
// Set on a credit OPEN to request confirmation. Alone, it acknowledges TCP connect.
const OPEN_CONFIRM: u8 = 0x40;
const MAX_STREAMS: usize = 256;
// Before OPEN the client reserves the larger of the two advertised windows.
// Growth is client-initiated so it cannot consume unaccounted server capacity.
// Each received slice retains at most twice its logical size (see compaction below),
// so backing is bounded by twice the receive budget, plus queue metadata. A dequeue
// does not return credit: both its Flow reservation and bytes live through write_all.
const RECEIVE_BUDGET: usize = 64 * 1024 * 1024;
// A client can finish both halves while the exit still drains writes to a slow
// destination. Allow two maximum-size flows of overlap without unbounded admission.
const SERVER_RECEIVE_BUDGET: usize = RECEIVE_BUDGET + 2 * MAX_ADAPTIVE_WINDOW as usize;
const BUSY: &[u8] = b"BUSY";
const RECEIVE_BACKING_FACTOR: usize = 2;

/// `backing_capacity` is captured from the owned Vec before any prefix slicing.
/// Never clone the returned DATA outside its Flow: the window reservation covers
/// the queue and active write, and is released only after their bytes are dropped.
fn compact_received_payload(payload: Bytes, backing_capacity: usize) -> Bytes {
    if payload.is_empty() {
        Bytes::new()
    } else if backing_capacity > payload.len().saturating_mul(RECEIVE_BACKING_FACTOR) {
        Bytes::copy_from_slice(&payload)
    } else {
        payload
    }
}
const OUTPUT_BUDGET: usize = 8 * 1024 * 1024;
const MAX_QUEUED_RECORDS: usize = 8192;
const NEGOTIATION_WAIT: Duration = Duration::from_millis(300);
const MAX_PEER_WINDOW: u32 = 16 * 1024 * 1024;
const CAP_MAGIC: &[u8; 4] = b"BFC1";
// Advertise before the ordinary kind-2 ACK. Older clients ignore unknown kinds.
const CAP_CONNECT: u8 = 3;
// These ACKs also imply connect confirmation. A fixed server can still accept a
// larger client receive window. Only a client that saw one of these may send GROW.
const CAP_GROW_FIXED: u8 = 4;
const CAP_GROW_ADAPTIVE: u8 = 5;
// Optional client advertisement. Older clients reject an explicit growth denial.
const CAP_GROW_STATUS: u8 = 6;
const GROW: u8 = 0x80;
const CLIENT_RX: u8 = 1;
const SERVER_RX: u8 = 2;
const GROW_INTERVAL: Duration = Duration::from_millis(500);

fn capability(kind: u8, local_window: u32) -> Vec<u8> {
    let mut bytes = CAP_MAGIC.to_vec();
    bytes.push(kind);
    bytes.extend_from_slice(&local_window.to_be_bytes());
    bytes
}

fn parse_capability(payload: &[u8], kind: u8) -> Option<u32> {
    if payload.len() != 9 || &payload[..4] != CAP_MAGIC || payload[4] != kind {
        return None;
    }
    let window = u32::from_be_bytes(payload[5..9].try_into().ok()?);
    (window > 0 && window <= MAX_PEER_WINDOW).then_some(window)
}

#[derive(Clone, Copy)]
enum Negotiation {
    Pending,
    Legacy,
    Credit(u32),
    ConfirmedCredit(u32),
    Grow { window: u32, adaptive: bool },
}

impl Negotiation {
    fn window(self) -> Option<u32> {
        match self {
            Self::Credit(window) | Self::ConfirmedCredit(window) | Self::Grow { window, .. } => {
                Some(window)
            }
            Self::Pending | Self::Legacy => None,
        }
    }
}

enum Growth {
    Disabled,
    Measuring { since: Instant, bytes: u32, mask: u8 },
    AwaitingGrant,
    Server,
}

struct SendState {
    limit: u32,
    available: u32,
}

struct ReceiveState {
    queue: VecDeque<Bytes>,
    bytes: usize,
    credit: u32,
    limit: u32,
    growth: Growth,
    // Held through pending connect, both pumps and queued output, including growth.
    reservation: OwnedSemaphorePermit,
    awaiting_confirmation: bool,
    busy: bool,
    fin: bool,
}

impl ReceiveState {
    fn reserve_growth(&mut self, budget: &Arc<Semaphore>, grow_local: bool) -> bool {
        let extra = (MAX_ADAPTIVE_WINDOW as usize).saturating_sub(self.reservation.num_permits());
        if extra != 0 {
            let Ok(permit) = budget.clone().try_acquire_many_owned(extra as u32) else {
                return false;
            };
            self.reservation.merge(permit);
        }
        if grow_local {
            self.credit += MAX_ADAPTIVE_WINDOW - self.limit;
            self.limit = MAX_ADAPTIVE_WINDOW;
        }
        true
    }
}

struct Flow {
    epoch: u64,
    negotiated: bool,
    send: StdMutex<SendState>,
    send_ready: Notify,
    queued_credit: AtomicU32,
    receive: StdMutex<ReceiveState>,
    receive_ready: Notify,
    cancelled: watch::Sender<bool>,
    output_valid: AtomicBool,
}

impl Flow {
    fn new(
        epoch: u64,
        peer_window: Option<u32>,
        local_window: u32,
        reservation: OwnedSemaphorePermit,
        growth: Growth,
    ) -> Arc<Self> {
        let limit = peer_window.unwrap_or(0);
        Arc::new(Self {
            epoch,
            negotiated: peer_window.is_some(),
            send: StdMutex::new(SendState {
                limit,
                available: limit,
            }),
            send_ready: Notify::new(),
            queued_credit: AtomicU32::new(0),
            receive: StdMutex::new(ReceiveState {
                queue: VecDeque::new(),
                bytes: 0,
                credit: local_window,
                limit: local_window,
                growth,
                reservation,
                awaiting_confirmation: false,
                busy: false,
                fin: false,
            }),
            receive_ready: Notify::new(),
            cancelled: watch::channel(false).0,
            output_valid: AtomicBool::new(true),
        })
    }

    fn cancel(&self, preserve_output: bool) {
        if !preserve_output {
            self.output_valid.store(false, Ordering::Release);
        }
        self.cancelled.send_replace(true);
        let mut state = self.receive.lock().unwrap();
        state.queue.clear();
        self.receive_ready.notify_one();
    }

    fn confirm(&self) -> anyhow::Result<()> {
        let mut state = self.receive.lock().unwrap();
        if !std::mem::take(&mut state.awaiting_confirmation) {
            bail!("unexpected mux connect confirmation");
        }
        self.receive_ready.notify_one();
        Ok(())
    }

    // The bridge only starts after confirmation, so it never competes for this notify.
    async fn wait_for_confirmation(&self) -> anyhow::Result<()> {
        loop {
            let ready = self.receive_ready.notified();
            if *self.cancelled.borrow() {
                if self.receive.lock().unwrap().busy {
                    return Err(MuxSessionFull.into());
                }
                bail!("mux stream reset before connect confirmation");
            }
            if !self.receive.lock().unwrap().awaiting_confirmation {
                return Ok(());
            }
            ready.await;
        }
    }

    fn enqueue(&self, payload: impl Into<Bytes>, fin: bool) -> anyhow::Result<()> {
        let payload = payload.into();
        let mut state = self.receive.lock().unwrap();
        if state.awaiting_confirmation {
            bail!("mux DATA or FIN before connect confirmation");
        }
        if state.fin || *self.cancelled.borrow() {
            bail!("DATA after stream FIN/reset");
        }
        if !payload.is_empty() {
            if payload.len() > state.credit as usize
                || state.bytes.saturating_add(payload.len()) > state.limit as usize
                || state.queue.len() >= MAX_QUEUED_RECORDS
            {
                bail!("mux receive window exceeded");
            }
            state.credit -= payload.len() as u32;
            state.bytes += payload.len();
            state.queue.push_back(payload);
        }
        state.fin = fin;
        drop(state);
        self.receive_ready.notify_one();
        Ok(())
    }

    async fn receive(&self) -> Option<Bytes> {
        loop {
            let ready = self.receive_ready.notified();
            {
                let mut state = self.receive.lock().unwrap();
                if let Some(data) = state.queue.pop_front() {
                    // Count bytes until write_all completes, not merely until dequeued.
                    return Some(data);
                }
                if state.fin {
                    return None;
                }
            }
            ready.await;
        }
    }

    fn consumed(&self, bytes: usize) {
        let mut state = self.receive.lock().unwrap();
        state.bytes -= bytes;
        if !self.negotiated {
            state.credit += bytes as u32;
        }
    }

    fn publish_credit(
        &self,
        amount: u32,
        publish: impl FnOnce() -> anyhow::Result<()>,
    ) -> anyhow::Result<()> {
        {
            let mut receive = self.receive.lock().unwrap();
            receive.credit = receive
                .credit
                .checked_add(amount)
                .filter(|credit| *credit <= receive.limit)
                .context("mux receive credit overflow")?;
        }
        // Publication can be consumed immediately on another worker. Its allowance
        // must already exist. Failure aborts this stream instead of rolling back
        // credit that a concurrent reader may have consumed.
        if let Err(error) = publish() {
            self.cancel(false);
            return Err(error);
        }
        Ok(())
    }

    fn add_credit(&self, payload: &[u8]) -> anyhow::Result<u32> {
        if !self.negotiated {
            return Ok(0);
        }
        if payload.len() != 4 {
            bail!("malformed mux credit");
        }
        let amount = u32::from_be_bytes(payload.try_into().unwrap());
        let mut send = self.send.lock().unwrap();
        if amount == 0 || amount > send.limit - send.available {
            bail!("invalid mux credit increment");
        }
        send.available += amount;
        drop(send);
        self.send_ready.notify_one();
        Ok(amount)
    }

    async fn take_credit(&self, requested: usize) -> usize {
        if !self.negotiated {
            return requested;
        }
        loop {
            let ready = self.send_ready.notified();
            {
                let mut send = self.send.lock().unwrap();
                if send.available > 0 {
                    let amount = requested.min(send.available as usize);
                    send.available -= amount as u32;
                    return amount;
                }
            }
            ready.await;
        }
    }
}

struct Record {
    sid: u32,
    flags: u8,
    payload: Vec<u8>,
    flow: Option<Arc<Flow>>,
    _bytes: Option<OwnedSemaphorePermit>,
}

enum Output {
    Record(Record),
    Pong(Bytes),
}

pub(super) struct Endpoint {
    client: bool,
    cfg: MuxClientConfig,
    timing: ServerWsOutTiming,
    streams: StdMutex<HashMap<u32, Arc<Flow>>>,
    receive_budget: Arc<Semaphore>,
    output_budget: Arc<Semaphore>,
    output: mpsc::Sender<Output>,
    control: mpsc::Sender<Output>,
    output_rx: StdMutex<Option<mpsc::Receiver<Output>>>,
    control_rx: StdMutex<Option<mpsc::Receiver<Output>>>,
    next_sid: AtomicU32,
    next_epoch: AtomicU64,
    closed: AtomicBool,
    negotiation: watch::Sender<Negotiation>,
    negotiation_logged: AtomicBool,
    growth_status: AtomicBool,
    negotiation_deadline: Instant,
    session_stop: watch::Sender<bool>,
}

/// Own admission until the bridge task has taken over, including cancellation of
/// an OPEN waiting on output capacity, remote confirmation or the local reply.
struct OpenAdmissionGuard<'a> {
    endpoint: &'a Endpoint,
    sid: u32,
    flow: Option<Arc<Flow>>,
    sent: bool,
}

impl Drop for OpenAdmissionGuard<'_> {
    fn drop(&mut self) {
        if let Some(flow) = self.flow.take() {
            if self.endpoint.remove(self.sid, flow.epoch)
                && self.sent
                && self
                    .endpoint
                    .control(self.sid, MUX_FLAG_RST, Vec::new(), Some(flow))
                    .is_err()
            {
                self.endpoint.shutdown();
            }
        }
    }
}

struct SessionGuard<'a>(&'a Endpoint);

impl Drop for SessionGuard<'_> {
    fn drop(&mut self) {
        self.0.shutdown();
    }
}

impl Endpoint {
    pub(super) fn new(client: bool, cfg: MuxClientConfig, timing: ServerWsOutTiming) -> Arc<Self> {
        let (output, output_rx) = mpsc::channel(512);
        let (control, control_rx) = mpsc::channel(512);
        Arc::new(Self {
            client,
            cfg,
            timing,
            streams: StdMutex::new(HashMap::new()),
            receive_budget: Arc::new(Semaphore::new(if client {
                RECEIVE_BUDGET
            } else {
                SERVER_RECEIVE_BUDGET
            })),
            output_budget: Arc::new(Semaphore::new(OUTPUT_BUDGET)),
            output,
            control,
            output_rx: StdMutex::new(Some(output_rx)),
            control_rx: StdMutex::new(Some(control_rx)),
            next_sid: AtomicU32::new(1),
            next_epoch: AtomicU64::new(1),
            closed: AtomicBool::new(false),
            negotiation: watch::channel(Negotiation::Pending).0,
            negotiation_logged: AtomicBool::new(false),
            growth_status: AtomicBool::new(false),
            negotiation_deadline: Instant::now() + NEGOTIATION_WAIT,
            session_stop: watch::channel(false).0,
        })
    }

    fn on_negotiation_settled(&self, state: Negotiation) {
        if self.negotiation_logged.swap(true, Ordering::AcqRel) {
            return;
        }
        let local = self.cfg.mux_window_mib.bytes();
        match state {
            Negotiation::Credit(peer)
            | Negotiation::ConfirmedCredit(peer)
            | Negotiation::Grow { window: peer, .. } => {
                tracing::info!(
                    target: "bibavpn_mux",
                    credit_negotiated = true,
                    local_receive_window_bytes = local,
                    peer_window_bytes = peer,
                    "mux credit negotiation settled"
                );
            }
            Negotiation::Legacy => {
                tracing::info!(
                    target: "bibavpn_mux",
                    credit_negotiated = false,
                    local_receive_window_bytes = local,
                    peer_window_bytes = 0u32,
                    "mux credit negotiation settled (legacy fallback)"
                );
            }
            Negotiation::Pending => {}
        }
    }

    fn settle_negotiation_if_pending(&self, new_state: Negotiation) -> bool {
        let changed = self.negotiation.send_if_modified(|state| {
            if matches!(state, Negotiation::Pending) {
                *state = new_state;
                true
            } else {
                false
            }
        });
        if changed {
            self.on_negotiation_settled(new_state);
        }
        changed
    }

    fn admission_bytes(&self, peer: Option<u32>) -> u32 {
        let local = self.cfg.mux_window_mib.bytes();
        if self.client {
            local.max(peer.unwrap_or_default())
        } else {
            local
        }
    }

    // Measure bytes written to the local socket or acknowledged by the peer. The
    // client alone initiates growth and charges the larger prospective window
    // before notifying the server, just as it does for concurrent OPENs.
    fn record_progress(&self, sid: u32, flow: &Arc<Flow>, amount: u32) -> anyhow::Result<()> {
        if !self.client || amount == 0 {
            return Ok(());
        }
        let mut state = flow.receive.lock().unwrap();
        let Growth::Measuring { since, bytes, mask } = &mut state.growth else {
            return Ok(());
        };
        let now = Instant::now();
        if now.duration_since(*since) > GROW_INTERVAL {
            *since = now;
            *bytes = 0;
        }
        *bytes += amount;
        if *bytes < MUX_INITIAL_WINDOW {
            return Ok(());
        }
        *bytes = 0;
        *since = now;
        let mask = *mask;
        if !state.reserve_growth(&self.receive_budget, mask & CLIENT_RX != 0) {
            return Ok(());
        }
        state.growth = if mask & SERVER_RX != 0 {
            Growth::AwaitingGrant
        } else {
            Growth::Disabled
        };
        drop(state);
        self.control(sid, GROW, vec![mask], Some(flow.clone()))
    }

    // CLIENT_RX grants credit immediately. SERVER_RX requests a grant, usable
    // only after the server reserves its own memory and echoes that bit alone.
    fn handle_growth(&self, sid: u32, flow: &Arc<Flow>, mask: u8) -> anyhow::Result<()> {
        let mut state = flow.receive.lock().unwrap();
        let grant = match state.growth {
            Growth::AwaitingGrant if mask == 0 => {
                // Preserve any increase we already advertised for our own receiver.
                let keep = state.limit.max(MUX_INITIAL_WINDOW) as usize;
                let excess = state.reservation.num_permits().saturating_sub(keep);
                if excess > 0 {
                    drop(state.reservation.split(excess).expect("reserved growth"));
                }
                state.growth = Growth::Disabled;
                return Ok(());
            }
            Growth::AwaitingGrant if mask == SERVER_RX => false,
            Growth::Server if mask != 0 && mask & !(CLIENT_RX | SERVER_RX) == 0 => {
                if mask & SERVER_RX != 0 && !self.cfg.mux_window_mib.adaptive {
                    bail!("cannot grow a fixed mux window");
                }
                mask & SERVER_RX != 0 && state.reserve_growth(&self.receive_budget, true)
            }
            _ => bail!("unexpected mux growth"),
        };
        state.growth = Growth::Disabled;
        drop(state);
        if self.client || mask & CLIENT_RX != 0 {
            let mut send = flow.send.lock().unwrap();
            if send.limit != MUX_INITIAL_WINDOW {
                bail!("invalid initial mux window for growth");
            }
            send.available += MAX_ADAPTIVE_WINDOW - MUX_INITIAL_WINDOW;
            send.limit = MAX_ADAPTIVE_WINDOW;
            drop(send);
            flow.send_ready.notify_one();
        }
        if grant {
            self.control(sid, GROW, vec![SERVER_RX], Some(flow.clone()))?;
        } else if !self.client && mask & SERVER_RX != 0 && self.growth_status.load(Ordering::Acquire) {
            self.control(sid, GROW, vec![0], Some(flow.clone()))?;
        }
        Ok(())
    }

    /// Cheap, advisory admission/load snapshot. Reservations include retired flows
    /// still retained by queued output, so they count until their memory is released.
    pub(super) fn load(&self) -> Option<(bool, usize, usize)> {
        if self.closed.load(Ordering::Acquire) || self.output.is_closed() {
            return None;
        }
        let window = self.admission_bytes(self.negotiation.borrow().window()) as usize;
        let available = self.receive_budget.available_permits();
        let budget = if self.client { RECEIVE_BUDGET } else { SERVER_RECEIVE_BUDGET };
        let reserved = (budget - available).div_ceil(window);
        let full = available < window || self.streams.lock().unwrap().len() >= MAX_STREAMS;
        let backlog = OUTPUT_BUDGET - self.output_budget.available_permits()
            + self.output.max_capacity() - self.output.capacity()
            + self.control.max_capacity() - self.control.capacity();
        Some((full, reserved, backlog))
    }

    fn allocate(&self, sid: u32, peer_window: Option<u32>) -> anyhow::Result<Arc<Flow>> {
        let mut streams = self.streams.lock().unwrap();
        if self.closed.load(Ordering::Acquire) {
            return Err(anyhow::Error::new(MuxWriterStopped));
        }
        if sid == 0 || streams.contains_key(&sid) {
            bail!("mux stream unavailable");
        }
        if streams.len() >= MAX_STREAMS {
            return Err(anyhow::Error::new(MuxSessionFull));
        }
        let reservation = self
            .receive_budget
            .clone()
            .try_acquire_many_owned(self.admission_bytes(peer_window))
            .map_err(|_| anyhow::Error::new(MuxSessionFull))?;
        let growth = match (self.client, peer_window, *self.negotiation.borrow()) {
            (true, Some(_), Negotiation::Grow { adaptive, .. })
                if adaptive || self.cfg.mux_window_mib.adaptive =>
            {
                Growth::Measuring {
                    since: Instant::now(),
                    bytes: 0,
                    mask: (u8::from(self.cfg.mux_window_mib.adaptive) * CLIENT_RX)
                        | (u8::from(adaptive) * SERVER_RX),
                }
            }
            (false, Some(_), Negotiation::Credit(_)) => Growth::Server,
            _ => Growth::Disabled,
        };
        let flow = Flow::new(
            self.next_epoch.fetch_add(1, Ordering::Relaxed),
            peer_window,
            self.cfg.mux_window_mib.bytes(),
            reservation,
            growth,
        );
        streams.insert(sid, flow.clone());
        Ok(flow)
    }

    fn get(&self, sid: u32) -> Option<Arc<Flow>> {
        self.streams.lock().unwrap().get(&sid).cloned()
    }

    fn remove(&self, sid: u32, epoch: u64) -> bool {
        self.finish(sid, epoch, false)
    }

    fn finish(&self, sid: u32, epoch: u64, preserve_output: bool) -> bool {
        let mut streams = self.streams.lock().unwrap();
        if streams.get(&sid).is_some_and(|flow| flow.epoch == epoch) {
            let flow = streams.remove(&sid).unwrap();
            flow.cancel(preserve_output);
            true
        } else {
            false
        }
    }

    fn shutdown(&self) {
        self.closed.store(true, Ordering::Release);
        self.session_stop.send_replace(true);
        self.output_budget.close();
        let mut streams = self.streams.lock().unwrap();
        for (_, flow) in streams.drain() {
            flow.cancel(false);
        }
        self.settle_negotiation_if_pending(Negotiation::Legacy);
    }

    fn control(
        &self,
        sid: u32,
        flags: u8,
        payload: Vec<u8>,
        flow: Option<Arc<Flow>>,
    ) -> anyhow::Result<()> {
        // Never wait on the shared reader. Saturated control output terminates the session.
        self.control
            .try_send(Output::Record(Record {
                sid,
                flags,
                payload,
                flow,
                _bytes: None,
            }))
            .map_err(|_| anyhow::anyhow!("mux control queue exhausted or closed"))
    }

    async fn send(
        &self,
        sid: u32,
        flags: u8,
        payload: Vec<u8>,
        flow: Arc<Flow>,
    ) -> anyhow::Result<()> {
        let bytes = self
            .output_budget
            .clone()
            .acquire_many_owned((payload.len() + 9) as u32)
            .await
            .map_err(|_| anyhow::Error::new(MuxWriterStopped))?;
        self.output
            .send(Output::Record(Record {
                sid,
                flags,
                payload,
                flow: Some(flow),
                _bytes: Some(bytes),
            }))
            .await
            .map_err(|_| anyhow::Error::new(MuxWriterStopped))
    }

    async fn peer_window(&self, confirm_deadline: Option<Instant>) -> Option<u32> {
        let mut state = self.negotiation.subscribe();
        loop {
            match *state.borrow_and_update() {
                Negotiation::Credit(window)
                | Negotiation::ConfirmedCredit(window)
                | Negotiation::Grow { window, .. } => {
                    return Some(window);
                }
                Negotiation::Legacy => return None,
                Negotiation::Pending => {}
            }
            tokio::select! {
                _ = state.changed() => {},
                _ = tokio::time::sleep_until(confirm_deadline.unwrap_or(self.negotiation_deadline)) => {
                    // A slow peer can still advertise confirmation for later streams.
                    if confirm_deadline.is_some() {
                        return None;
                    }
                    self.settle_negotiation_if_pending(Negotiation::Legacy);
                }
            }
        }
    }

    // At most one outstanding WIN per flow. The writer takes the accumulated
    // delta atomically, so a concurrent increment either joins it or queues anew.
    fn queue_credit(&self, sid: u32, flow: &Arc<Flow>, amount: u32) -> anyhow::Result<()> {
        flow.publish_credit(amount, || {
            if flow.queued_credit.fetch_add(amount, Ordering::AcqRel) == 0 {
                self.control(sid, MUX_FLAG_WIN, Vec::new(), Some(flow.clone()))?;
            }
            Ok(())
        })
    }

    pub(super) async fn open_stream<S>(
        self: &Arc<Self>,
        mut local: S,
        host: &str,
        port: u16,
        prefix: &mut Vec<u8>,
        confirmation: Option<(crate::local_client::ConnectReply, Duration)>,
    ) -> Result<(), MuxOpenStreamDropped<S>>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let confirmation = confirmation.map(|(reply, wait)| (reply, Instant::now() + wait));
        let window = self.peer_window(confirmation.map(|(_, deadline)| deadline)).await;
        let sid = self.next_sid.fetch_add(1, Ordering::Relaxed);
        let prepare = || -> anyhow::Result<_> {
            if self.closed.load(Ordering::Acquire) || self.output.is_closed() {
                return Err(MuxWriterStopped.into());
            }
            if confirmation.is_some()
                && (window.is_none()
                    || !matches!(
                        *self.negotiation.borrow(),
                        Negotiation::ConfirmedCredit(_) | Negotiation::Grow { .. }
                    ))
            {
                return Err(MuxConfirmationUnsupported.into());
            }
            if prefix.len() > self.cfg.mux_window_mib.bytes() as usize {
                bail!("mux uplink prefix too large");
            }
            let payload = encode_mux_open_target(host, port)?;
            let flow = self.allocate(sid, window)?;
            Ok((payload, flow))
        };
        let (payload, flow) = match prepare() {
            Ok(value) => value,
            Err(err) => return Err(MuxOpenStreamDropped { local, err }),
        };
        let mut admission = OpenAdmissionGuard {
            endpoint: self,
            sid,
            flow: Some(flow.clone()),
            sent: false,
        };
        let mut flags = MUX_FLAG_OPEN | if window.is_some() { OPEN_CREDIT } else { 0 };
        if confirmation.is_some() {
            flags |= OPEN_CONFIRM;
            flow.receive.lock().unwrap().awaiting_confirmation = true;
        }
        let open = async {
            self.send(sid, flags, payload, flow.clone()).await?;
            admission.sent = true;
            if confirmation.is_some() {
                flow.wait_for_confirmation().await?;
            }
            Ok(())
        };
        let result = if let Some((reply, deadline)) = confirmation {
            match tokio::time::timeout_at(deadline, open).await {
                Ok(Ok(())) => reply.success(&mut local).await,
                Ok(Err(err)) => Err(err),
                Err(_) => Err(anyhow::anyhow!("mux connect confirmation timed out")),
            }
        } else {
            open.await
        };
        if let Err(err) = result {
            return Err(MuxOpenStreamDropped { local, err });
        }
        let endpoint = self.clone();
        let prefix = std::mem::take(prefix);
        tokio::spawn(async move {
            endpoint.bridge(local, sid, flow, prefix).await;
        });
        admission.flow = None;
        Ok(())
    }

    async fn bridge<S>(self: &Arc<Self>, socket: S, sid: u32, flow: Arc<Flow>, prefix: Vec<u8>)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
    {
        let (mut read, mut write) = tokio::io::split(socket);
        let max_chunk = crate::frame::max_tcp_payload_per_ws_message(
            self.cfg.transport_v2,
            self.cfg.decoy_max,
            self.cfg.max_pad,
            self.cfg.max_ws_binary,
        )
        .saturating_sub(9)
        .clamp(1, 64 * 1024);
        let mut cancelled = flow.cancelled.subscribe();
        let uplink = async {
            let mut buffer = vec![0; max_chunk];
            let mut prefix = std::io::Cursor::new(prefix);
            loop {
                // Read independently of a blocked local write; at most one chunk buffered per stream.
                let n = if prefix.position() < prefix.get_ref().len() as u64 {
                    let n = std::io::Read::read(&mut prefix, &mut buffer)?;
                    if prefix.position() == prefix.get_ref().len() as u64 {
                        prefix = std::io::Cursor::new(Vec::new());
                    }
                    n
                } else {
                    read.read(&mut buffer).await?
                };
                if n == 0 {
                    self.send(sid, MUX_FLAG_CLOSE, Vec::new(), flow.clone())
                        .await?;
                    return Ok::<_, anyhow::Error>(());
                }
                let mut offset = 0;
                while offset < n {
                    let take = flow.take_credit(n - offset).await;
                    self.send(
                        sid,
                        MUX_FLAG_DATA,
                        buffer[offset..offset + take].to_vec(),
                        flow.clone(),
                    )
                    .await?;
                    offset += take;
                }
            }
        };
        let downlink = async {
            let mut pending_credit = 0u32;
            while let Some(data) = flow.receive().await {
                write.write_all(&data).await?;
                let len = data.len();
                drop(data);
                flow.consumed(len);
                if flow.negotiated {
                    pending_credit += len as u32;
                    let publish = {
                        let state = flow.receive.lock().unwrap();
                        pending_credit >= state.limit / 8 || state.queue.is_empty()
                    };
                    if publish {
                        self.queue_credit(sid, &flow, pending_credit)?;
                        self.record_progress(sid, &flow, pending_credit)?;
                        pending_credit = 0;
                    }
                }
            }
            write.shutdown().await?;
            Ok::<_, anyhow::Error>(())
        };
        let result = tokio::select! {
            result = async {
                // Negotiated CLOSE is directional FIN; legacy CLOSE still closes both halves.
                if flow.negotiated {
                    tokio::try_join!(uplink, downlink).map(|_| ())
                } else {
                    tokio::select! { result = uplink => result, result = downlink => result }
                }
            } => result,
            _ = cancelled.wait_for(|closed| *closed) => Ok(()),
        };
        if self.finish(sid, flow.epoch, result.is_ok()) && result.is_err() {
            tracing::debug!(target: "bibavpn_mux", stream_id = sid, "mux stream I/O failed: {result:?}");
            if self
                .control(sid, MUX_FLAG_RST, Vec::new(), Some(flow.clone()))
                .is_err()
            {
                self.shutdown();
            }
        }
    }

    async fn dispatch(
        self: &Arc<Self>,
        sid: u32,
        flags: u8,
        payload: impl Into<Bytes>,
        connect_timeout: Duration,
    ) -> anyhow::Result<()> {
        let payload = payload.into();
        if flags == MUX_FLAG_WIN && sid == 0 {
            if self.client {
                if let Some(window) = parse_capability(&payload, CAP_GROW_ADAPTIVE)
                    .filter(|window| *window == MUX_INITIAL_WINDOW)
                {
                    self.settle_negotiation_if_pending(Negotiation::Grow {
                        window,
                        adaptive: true,
                    });
                } else if let Some(window) = parse_capability(&payload, CAP_GROW_FIXED) {
                    self.settle_negotiation_if_pending(Negotiation::Grow {
                        window,
                        adaptive: false,
                    });
                } else if let Some(window) = parse_capability(&payload, CAP_CONNECT) {
                    self.settle_negotiation_if_pending(Negotiation::ConfirmedCredit(window));
                } else if let Some(window) = parse_capability(&payload, 2) {
                    self.settle_negotiation_if_pending(Negotiation::Credit(window));
                }
            } else if parse_capability(&payload, CAP_GROW_STATUS).is_some() {
                self.growth_status.store(true, Ordering::Release);
            } else if let Some(window) = parse_capability(&payload, 1) {
                if !self.settle_negotiation_if_pending(Negotiation::Credit(window)) {
                    return Ok(());
                }
                let growth = if self.cfg.mux_window_mib.adaptive {
                    CAP_GROW_ADAPTIVE
                } else {
                    CAP_GROW_FIXED
                };
                for kind in [growth, CAP_CONNECT, 2] {
                    self.control(
                        0,
                        MUX_FLAG_WIN,
                        capability(kind, self.cfg.mux_window_mib.bytes()),
                        None,
                    )?;
                }
            }
            return Ok(());
        }
        if flags & MUX_FLAG_OPEN != 0 && !self.client {
            let confirm = flags & OPEN_CONFIRM != 0;
            if flags & GROW != 0 || (confirm && flags != (MUX_FLAG_OPEN | OPEN_CREDIT | OPEN_CONFIRM)) {
                self.control(sid, MUX_FLAG_RST, Vec::new(), self.get(sid))?;
                return Ok(());
            }
            let window = if flags & OPEN_CREDIT != 0 {
                match *self.negotiation.borrow() {
                    Negotiation::Credit(window) => Some(window),
                    _ => {
                        self.control(sid, MUX_FLAG_RST, Vec::new(), self.get(sid))?;
                        return Ok(());
                    }
                }
            } else {
                None
            };
            let target = decode_mux_open_target(&payload);
            let flow = if target.is_ok() {
                self.allocate(sid, window)
            } else {
                Err(anyhow::anyhow!("invalid target"))
            };
            let flow = match flow {
                Ok(flow) => flow,
                // Only this rejection guarantees that no outbound connect was attempted.
                // Legacy clients treat the payload as an ordinary reset.
                Err(error) if confirm && error.is::<MuxSessionFull>() => {
                    self.control(sid, MUX_FLAG_RST, BUSY.to_vec(), None)?;
                    return Ok(());
                }
                Err(_) => {
                    self.control(sid, MUX_FLAG_RST, Vec::new(), self.get(sid))?;
                    return Ok(());
                }
            };
            let (host, port) = target.unwrap();
            let endpoint = self.clone();
            tokio::spawn(async move {
                let mut cancelled = flow.cancelled.subscribe();
                let connect = tokio::select! {
                    result = tokio::time::timeout(connect_timeout, TcpStream::connect((host.as_str(), port))) => result,
                    _ = cancelled.wait_for(|closed| *closed) => return,
                };
                match connect {
                    Ok(Ok(socket)) => {
                        let _ = socket.set_nodelay(true);
                        if confirm {
                            // Bypass the bulk backlog. Start neither pump until the
                            // single writer owns CONFIRM, including server-first TCP.
                            flow.receive.lock().unwrap().awaiting_confirmation = true;
                            let ack = Output::Record(Record {
                                sid,
                                flags: OPEN_CONFIRM,
                                payload: Vec::new(),
                                flow: Some(flow.clone()),
                                _bytes: None,
                            });
                            tokio::select! {
                                result = endpoint.control.send(ack) => {
                                    if result.is_err() {
                                        endpoint.remove(sid, flow.epoch);
                                        return;
                                    }
                                }
                                _ = cancelled.wait_for(|closed| *closed) => return,
                            }
                            if flow.wait_for_confirmation().await.is_err() {
                                return;
                            }
                        }
                        endpoint.bridge(socket, sid, flow, Vec::new()).await;
                    }
                    _ => {
                        if endpoint.remove(sid, flow.epoch)
                            && endpoint
                                .control(sid, MUX_FLAG_RST, Vec::new(), Some(flow.clone()))
                                .is_err()
                        {
                            endpoint.shutdown();
                        }
                    }
                }
            });
            return Ok(());
        }
        const KNOWN: u8 = MUX_FLAG_OPEN
            | MUX_FLAG_DATA
            | MUX_FLAG_CLOSE
            | MUX_FLAG_RST
            | MUX_FLAG_WIN
            | OPEN_CREDIT
            | OPEN_CONFIRM
            | GROW;
        static FLAGS_LOG: crate::log_ratelimit::LogEvery =
            crate::log_ratelimit::LogEvery::new(8, 64);
        if (flags == 0 || flags & !KNOWN != 0) && FLAGS_LOG.should_emit() {
            tracing::warn!(target: "bibavpn_mux", stream_id = sid, flags, "mux unknown flags");
        }
        let Some(flow) = self.get(sid) else {
            if flags & MUX_FLAG_DATA != 0 && !payload.is_empty() && !self.client {
                self.control(sid, MUX_FLAG_RST, Vec::new(), None)?;
            }
            return Ok(());
        };
        // RST aborts immediately. DATA|FIN retains ordering through the receive queue.
        if flags & MUX_FLAG_RST != 0 {
            if self.client && flags == MUX_FLAG_RST && payload.as_ref() == BUSY {
                let mut state = flow.receive.lock().unwrap();
                state.busy = state.awaiting_confirmation;
            }
            self.remove(sid, flow.epoch);
            return Ok(());
        }
        let result = if flags & GROW != 0 {
            if flags == GROW && payload.len() == 1 {
                self.handle_growth(sid, &flow, payload[0])
            } else {
                Err(anyhow::anyhow!("malformed mux growth"))
            }
        } else if flags & OPEN_CONFIRM != 0 {
            if self.client && flags == OPEN_CONFIRM && payload.is_empty() {
                flow.confirm()
            } else {
                Err(anyhow::anyhow!("invalid mux connect confirmation"))
            }
        } else if flow.negotiated && flags & MUX_FLAG_WIN != 0 && flags != MUX_FLAG_WIN {
            Err(anyhow::anyhow!("mixed mux WIN flags"))
        } else if flags == MUX_FLAG_WIN {
            flow.add_credit(&payload)
                .and_then(|amount| self.record_progress(sid, &flow, amount))
        } else if flags & MUX_FLAG_DATA != 0 || flags & MUX_FLAG_CLOSE != 0 {
            let data = if flags & MUX_FLAG_DATA != 0 {
                payload
            } else {
                Bytes::new()
            };
            flow.enqueue(data, flags & MUX_FLAG_CLOSE != 0)
        } else {
            Ok(())
        };
        if result.is_err() && self.remove(sid, flow.epoch) {
            self.control(sid, MUX_FLAG_RST, Vec::new(), Some(flow))?;
        }
        Ok(())
    }

    pub(super) async fn run<S>(
        self: &Arc<Self>,
        ws: WebSocketStream<S>,
        crypto: Option<SharedCrypto>,
        shutdown: Option<watch::Receiver<bool>>,
        connect_timeout: Duration,
    ) -> anyhow::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let _session_guard = SessionGuard(self);
        let (mut sink, mut reader) = ws.split();
        let mut output = self
            .output_rx
            .lock()
            .unwrap()
            .take()
            .expect("one session writer");
        let mut control = self
            .control_rx
            .lock()
            .unwrap()
            .take()
            .expect("one control writer");
        if self.client {
            self.control(0, MUX_FLAG_WIN, capability(1, self.cfg.mux_window_mib.bytes()), None)?;
            self.control(0, MUX_FLAG_WIN, capability(CAP_GROW_STATUS, self.cfg.mux_window_mib.bytes()), None)?;
        }
        let writer = async {
            let mut adaptive = AdaptivePadState::default();
            let mut ping_at = Instant::now() + self.ping_period();
            let mut dummy_at = Instant::now() + self.dummy_period();
            loop {
                let command = tokio::select! {
                    command = control.recv() => command,
                    command = output.recv() => command,
                    _ = tokio::time::sleep_until(ping_at), if self.cfg.ws_ping_secs > 0 => {
                        sink.send(Message::Ping(Bytes::new())).await?;
                        ping_at = Instant::now() + self.ping_period();
                        continue;
                    }
                    _ = tokio::time::sleep_until(dummy_at), if self.cfg.dummy_interval_secs > 0 => {
                        if self.client {
                            // Preserve the producer and writer jitter of client dummy frames.
                            maybe_ws_send_jitter(self.cfg.send_jitter()).await;
                        } else {
                            maybe_server_ack_and_rtt_mask(self.timing).await;
                        }
                        maybe_ws_send_jitter(self.cfg.send_jitter()).await;
                        let blob = self.serialize(&[], &crypto, &mut adaptive)?;
                        if blob.len() <= self.cfg.max_ws_binary { sink.send(Message::Binary(blob)).await?; }
                        dummy_at = Instant::now() + self.dummy_period();
                        continue;
                    }
                };
                let Some(command) = command else {
                    break;
                };
                let mut next = Some(command);
                // Bounded batches ensure flush and timers run even under continuous producers.
                for _ in 0..64 {
                    let command = match next.take() {
                        Some(command) => command,
                        None => match control.try_recv().or_else(|_| output.try_recv()) {
                            Ok(command) => command,
                            Err(_) => break,
                        },
                    };
                    match command {
                        Output::Pong(payload) => sink.feed(Message::Pong(payload)).await?,
                        Output::Record(command) => {
                            if !matches!(command.flags, MUX_FLAG_DATA | MUX_FLAG_WIN | GROW) {
                                if !self.client {
                                    maybe_server_ack_and_rtt_mask(self.timing).await;
                                }
                                maybe_ws_send_jitter(self.cfg.send_jitter()).await;
                            }
                            let current = self.get(command.sid);
                            if command.flags == MUX_FLAG_RST {
                                // A reset scopes to the old epoch, or to absence of a
                                // stream when rejecting DATA/OPEN for an unknown id.
                                if current.as_ref().is_some_and(|current| {
                                    command
                                        .flow
                                        .as_ref()
                                        .is_none_or(|old| old.epoch != current.epoch)
                                }) {
                                    continue;
                                }
                            } else if let Some(flow) = &command.flow {
                                if !flow.output_valid.load(Ordering::Acquire)
                                    || current.is_some_and(|current| current.epoch != flow.epoch)
                                {
                                    continue;
                                }
                                if command.flags == OPEN_CONFIRM {
                                    flow.confirm()?;
                                }
                            }
                            let credit;
                            let payload = if command.flags == MUX_FLAG_WIN && command.sid != 0 && command.payload.is_empty() {
                                let flow = command.flow.as_ref().context("missing WIN flow")?;
                                credit = flow.queued_credit.swap(0, Ordering::AcqRel).to_be_bytes();
                                credit.as_slice()
                            } else {
                                command.payload.as_slice()
                            };
                            // Normal FIN completion retains its queued DATA and CLOSE.
                            let mut header = [0u8; 9];
                            header[..4].copy_from_slice(&command.sid.to_be_bytes());
                            header[4] = command.flags;
                            header[5..]
                                .copy_from_slice(&(payload.len() as u32).to_be_bytes());
                            let blob = self.serialize(
                                &[&header, payload],
                                &crypto,
                                &mut adaptive,
                            )?;
                            if blob.len() > self.cfg.max_ws_binary {
                                bail!("mux ws binary cap");
                            }
                            if let Some(activity) = &self.cfg.activity {
                                activity.touch();
                            }
                            sink.feed(Message::Binary(blob)).await?;
                        }
                    }
                }
                sink.flush().await?;
            }
            Ok::<_, anyhow::Error>(())
        };
        let receiver = async {
            // Any inbound frame proves the peer can still reach us, including
            // Pong on an idle link. The reader also bounds a stalled writer.
            let silence = Duration::from_secs(self.cfg.ws_ping_secs.saturating_mul(3).max(5));
            loop {
                let message = if self.cfg.ws_ping_secs == 0 {
                    reader.next().await
                } else {
                    tokio::time::timeout(silence, reader.next())
                        .await
                        .context("mux peer stopped responding")?
                };
                let Some(message) = message else { break };
                match message? {
                    Message::Binary(blob) => {
                        if blob.len() > self.cfg.max_ws_binary.saturating_mul(4) {
                            bail!("oversized mux binary");
                        }
                        // Recover the full backing allocation when unique; otherwise copy.
                        // Account its actual capacity before decrypting/slicing/compacting.
                        let owned = own_received_frame(blob);
                        let backing_capacity = owned.capacity();
                        let raw = match &crypto {
                            Some(crypto) if self.client => {
                                crypto.open_server_to_client_owned(owned)?
                            }
                            Some(crypto) => crypto.open_client_to_server_owned(owned)?,
                            None => Bytes::from(owned),
                        };
                        let inner = read_padded_frame_bytes(raw)?;
                        if inner.is_empty() {
                            continue;
                        }
                        let (sid, flags, payload) = decode_mux_record_bytes(inner)?;
                        let payload = compact_received_payload(payload, backing_capacity);
                        if let Some(activity) = &self.cfg.activity {
                            activity.touch();
                        }
                        self.dispatch(sid, flags, payload, connect_timeout).await?;
                    }
                    Message::Ping(payload) => {
                        self.control
                            .try_send(Output::Pong(payload))
                            .map_err(|_| anyhow::anyhow!("mux pong queue exhausted"))?;
                    }
                    Message::Close(_) => break,
                    _ => {}
                }
            }
            Ok::<_, anyhow::Error>(())
        };
        let stop = async {
            if let Some(mut shutdown) = shutdown {
                let _ = shutdown.wait_for(|closed| *closed).await;
            } else {
                std::future::pending::<()>().await;
            }
        };
        let mut session_stop = self.session_stop.subscribe();
        let result = tokio::select! {
            result = writer => result, result = receiver => result, _ = stop => Ok(()),
            _ = session_stop.wait_for(|closed| *closed) => Err(anyhow::anyhow!("mux session stopped")),
        };
        self.shutdown();
        result
    }

    fn serialize(
        &self,
        parts: &[&[u8]],
        crypto: &Option<SharedCrypto>,
        adaptive: &mut AdaptivePadState,
    ) -> anyhow::Result<Bytes> {
        let frame = PreparedFrame::new(parts, self.cfg.max_pad, self.cfg.pad_mode, Some(adaptive))?;
        let wire = match crypto {
            Some(crypto) => crypto.seal_frame(self.client, &frame)?,
            None => {
                let mut wire = Vec::with_capacity(frame.wire_len());
                frame.append_to(&mut wire);
                wire
            }
        };
        Ok(Bytes::from(wire))
    }

    fn ping_period(&self) -> Duration {
        ws_ping_period_duration(
            self.cfg.ws_ping_secs.max(1),
            self.cfg.ws_ping_jitter_percent,
        )
    }

    fn dummy_period(&self) -> Duration {
        use rand::Rng;
        let base = self.cfg.dummy_interval_secs.max(1);
        Duration::from_secs(
            rand::thread_rng().gen_range((base / 2).max(1)..=base.saturating_mul(3) / 2),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::local_client::ConnectReply;
    use futures_util::FutureExt;
    use tokio::io::DuplexStream;
    use tokio::net::TcpListener;
    use tokio::time::timeout;
    use tokio_tungstenite::tungstenite::protocol::Role;

    fn config() -> MuxClientConfig {
        MuxClientConfig {
            mux_window_mib: MuxWindow::default(),
            max_pad: 0,
            decoy_max: 0,
            max_ws_binary: 65536,
            ws_ping_secs: 0,
            ws_ping_jitter_percent: 0,
            ws_binary_send_jitter_ms: 0,
            ws_jitter_min_ms: 0,
            ws_jitter_max_ms: 0,
            transport_v2: false,
            pad_mode: PadMode::Random,
            dummy_interval_secs: 0,
            activity: None,
        }
    }

    fn endpoint(client: bool) -> Arc<Endpoint> {
        Endpoint::new(client, config(), ServerWsOutTiming::default())
    }

    fn multi_window_transfer_timeout() -> Duration {
        if cfg!(debug_assertions) {
            Duration::from_secs(60)
        } else {
            Duration::from_secs(10)
        }
    }

    #[tokio::test]
    async fn silent_peer_is_removed_even_when_the_writer_is_blocked() {
        let mut cfg = config();
        cfg.ws_ping_secs = 1;
        let client = Endpoint::new(true, cfg, ServerWsOutTiming::default());
        let pool = TcpMuxSessionPool::from_sessions(vec![(
            1,
            TcpMuxClientHandle { endpoint: client.clone() },
        )]);
        let (stream, _silent) = tokio::io::duplex(1);
        let ws = WebSocketStream::from_raw_socket(stream, Role::Client, None).await;
        assert!(pool.pick().await.is_some());
        let error = timeout(Duration::from_secs(8), client.run(ws, None, None, Duration::ZERO))
            .await
            .expect("blocked session outlived its receive deadline")
            .unwrap_err();
        assert!(error.is::<tokio::time::error::Elapsed>());
        assert!(pool.pick().await.is_none());
    }

    #[tokio::test]
    async fn pool_pick_prefers_admissible_least_loaded_and_rotates_ties() {
        let busy = endpoint(true);
        let idle = endpoint(true);
        let pool = super::super::TcpMuxSessionPool::from_sessions(vec![
            (1, super::super::TcpMuxClientHandle { endpoint: busy.clone() }),
            (2, super::super::TcpMuxClientHandle { endpoint: idle.clone() }),
        ]);
        let held = busy.allocate(1, Some(MUX_INITIAL_WINDOW)).unwrap();
        assert!(Arc::ptr_eq(&pool.pick().await.unwrap().endpoint, &idle));
        busy.remove(1, held.epoch);
        // A removed flow still owns its reservation until retained output drops.
        assert!(Arc::ptr_eq(&pool.pick().await.unwrap().endpoint, &idle));
        drop(held);
        let first = pool.pick().await.unwrap();
        let second = pool.pick().await.unwrap();
        assert!(!Arc::ptr_eq(&first.endpoint, &second.endpoint));
        // Queue pressure breaks ties between otherwise idle endpoints.
        busy.control(0, MUX_FLAG_WIN, vec![], None).unwrap();
        for _ in 0..3 {
            assert!(Arc::ptr_eq(&pool.pick().await.unwrap().endpoint, &idle));
        }
        let reservation = idle.receive_budget.clone().try_acquire_many_owned(RECEIVE_BUDGET as u32).unwrap();
        assert!(Arc::ptr_eq(&pool.pick().await.unwrap().endpoint, &busy));
        busy.shutdown();
        // A full but healthy session is still preferable to a stopped writer.
        assert!(Arc::ptr_eq(&pool.pick().await.unwrap().endpoint, &idle));
        idle.shutdown();
        assert!(pool.pick().await.is_none());
        drop(reservation);
    }

    #[tokio::test]
    async fn asymmetric_admission_reserves_larger_window_without_changing_credit() {
        for (local_mib, peer_bytes, admitted) in [
            (1, 4194304, 16),
            (2, 1048576, 32),
            (3, 4194304, 16),
            (4, 1048576, 16),
        ] {
            let mut cfg = config();
            cfg.mux_window_mib = MuxWindow::try_from(local_mib).unwrap();
            let endpoint = Endpoint::new(true, cfg, ServerWsOutTiming::default());
            let flow = endpoint.allocate(1, Some(peer_bytes)).unwrap();
            let local_bytes = usize::from(local_mib) * 1048576;
            assert_eq!(flow.take_credit(8 * 1048576).await, peer_bytes as usize);
            assert!(flow.add_credit(&(peer_bytes + 1).to_be_bytes()).is_err());
            flow.add_credit(&peer_bytes.to_be_bytes()).unwrap();
            assert!(flow.add_credit(&1u32.to_be_bytes()).is_err());
            flow.enqueue(vec![7; local_bytes], false).unwrap();
            assert!(flow.enqueue(vec![0], false).is_err());
            let data = flow.receive().await.unwrap();
            flow.consumed(data.len());
            assert!(flow
                .publish_credit(local_bytes as u32 + 1, || Ok(()))
                .is_err());
            flow.publish_credit(local_bytes as u32, || Ok(())).unwrap();
            for sid in 2..=admitted {
                endpoint.allocate(sid, Some(peer_bytes)).unwrap();
            }
            assert!(endpoint.allocate(1000, Some(peer_bytes)).is_err());
            assert!(endpoint.remove(1, flow.epoch));
            assert!(
                endpoint.allocate(1000, Some(peer_bytes)).is_err(),
                "active write still owns reservation"
            );
            drop(data);
            drop(flow);
            assert!(endpoint.allocate(1000, Some(peer_bytes)).is_ok());
        }
    }

    #[tokio::test]
    async fn seventeenth_asymmetric_socks_stream_falls_back_before_open() {
        for kind in [CAP_CONNECT, CAP_GROW_FIXED] {
            let mut cfg = config();
            cfg.mux_window_mib = MuxWindow::try_from(1).unwrap();
            let client = Endpoint::new(true, cfg, ServerWsOutTiming::default());
            client
                .dispatch(0, MUX_FLAG_WIN, capability(kind, 4 * MIB), Duration::ZERO)
                .await
                .unwrap();
            let mut output = client.output_rx.lock().unwrap().take().unwrap();
            let mut held = Vec::new();
            for sid in 1..=16 {
                let (app, local) = tokio::io::duplex(64);
                let mut prefix = Vec::new();
                let open = client.open_stream(
                    local,
                    "example.test",
                    80,
                    &mut prefix,
                    Some((ConnectReply::Socks5, Duration::from_secs(1))),
                );
                tokio::pin!(open);
                assert!(open.as_mut().now_or_never().is_none());
                let Output::Record(record) = output.try_recv().unwrap() else {
                    panic!("expected OPEN");
                };
                assert_eq!(record.sid, sid);
                assert_eq!(record.flags, MUX_FLAG_OPEN | OPEN_CREDIT | OPEN_CONFIRM);
                client.dispatch(sid, OPEN_CONFIRM, vec![], Duration::ZERO).await.unwrap();
                open.await.map_err(|failure| failure.err).unwrap();
                held.push(app);
            }
            assert!(client.load().unwrap().0);
            let (mut app, local) = tokio::io::duplex(64);
            let mut prefix = b"untouched".to_vec();
            let mut failure = client
                .open_stream(
                    local,
                    "example.test",
                    80,
                    &mut prefix,
                    Some((ConnectReply::Socks5, Duration::from_secs(1))),
                )
                .await
                .unwrap_err();
            assert!(failure.err.is::<MuxSessionFull>());
            assert!(output.try_recv().is_err());
            assert_eq!(prefix, b"untouched");
            failure.local.write_all(b"fallback").await.unwrap();
            let mut received = [0; 8];
            app.read_exact(&mut received).await.unwrap();
            assert_eq!(&received, b"fallback");
            client.shutdown();
        }
    }

    #[tokio::test]
    async fn fast_flow_grows_only_negotiated_directions_and_preserves_credit_debt() {
        let fixed = MuxWindow::try_from(2).unwrap();
        let auto = MuxWindow::default();
        for (local, remote, mask) in [
            (auto, auto, CLIENT_RX | SERVER_RX),
            (auto, fixed, CLIENT_RX),
            (fixed, auto, SERVER_RX),
            (fixed, fixed, 0),
        ] {
            let mut cfg = config();
            cfg.mux_window_mib = local;
            let client = Endpoint::new(true, cfg.clone(), ServerWsOutTiming::default());
            cfg.mux_window_mib = remote;
            let server = Endpoint::new(false, cfg, ServerWsOutTiming::default());
            let mut requests = client.control_rx.lock().unwrap().take().unwrap();
            let mut replies = server.control_rx.lock().unwrap().take().unwrap();
            server
                .dispatch(0, MUX_FLAG_WIN, capability(1, local.bytes()), Duration::ZERO)
                .await
                .unwrap();
            while let Ok(Output::Record(ack)) = replies.try_recv() {
                client.dispatch(0, ack.flags, ack.payload, Duration::ZERO).await.unwrap();
            }
            let c = client.allocate(1, client.peer_window(None).await).unwrap();
            let s = server.allocate(1, Some(local.bytes())).unwrap();
            assert_eq!(c.take_credit(2 * MIB as usize).await, 2 * MIB as usize);
            assert_eq!(s.take_credit(13).await, 13);
            c.enqueue(vec![0; 13], false).unwrap();
            client
                .dispatch(1, MUX_FLAG_WIN, MUX_INITIAL_WINDOW.to_be_bytes().to_vec(), Duration::ZERO)
                .await
                .unwrap();
            if mask == 0 {
                assert!(requests.try_recv().is_err());
                continue;
            }
            let Output::Record(request) = requests.try_recv().unwrap() else {
                panic!("expected growth request");
            };
            assert_eq!((request.flags, request.payload.as_slice()), (GROW, &[mask][..]));
            assert_eq!(c.send.lock().unwrap().limit, MUX_INITIAL_WINDOW);
            assert_eq!(client.receive_budget.available_permits(), RECEIVE_BUDGET - 4 * MIB as usize);
            server.dispatch(1, request.flags, request.payload, Duration::ZERO).await.unwrap();
            if remote.adaptive {
                let Output::Record(grant) = replies.try_recv().unwrap() else {
                    panic!("expected growth grant");
                };
                assert_eq!((grant.flags, grant.payload.as_slice()), (GROW, &[SERVER_RX][..]));
                client.dispatch(1, grant.flags, grant.payload, Duration::ZERO).await.unwrap();
            }
            assert!(replies.try_recv().is_err());
            let client_limit = if local.adaptive { 4 * MIB } else { 2 * MIB };
            let server_limit = if remote.adaptive { 4 * MIB } else { 2 * MIB };
            assert_eq!(c.receive.lock().unwrap().credit, client_limit - 13);
            assert_eq!(s.send.lock().unwrap().available, client_limit - 13);
            assert_eq!(s.receive.lock().unwrap().credit, server_limit);
            assert_eq!(c.send.lock().unwrap().available, server_limit);
            assert!(c.add_credit(&1u32.to_be_bytes()).is_err());
            assert!(client.handle_growth(1, &c, SERVER_RX).is_err());
            assert!(server.handle_growth(1, &s, mask).is_err());
            assert_eq!(server.receive_budget.available_permits(), SERVER_RECEIVE_BUDGET - server_limit as usize);
            drop(request.flow);
            client.shutdown();
            server.shutdown();
            drop((c, s));
            assert_eq!(client.receive_budget.available_permits(), RECEIVE_BUDGET);
            assert_eq!(server.receive_budget.available_permits(), SERVER_RECEIVE_BUDGET);
        }
    }

    #[tokio::test]
    async fn growth_requires_fast_progress_spare_capacity_and_new_peer() {
        for kind in [CAP_CONNECT, CAP_GROW_ADAPTIVE] {
            let client = endpoint(true);
            let mut requests = client.control_rx.lock().unwrap().take().unwrap();
            client
                .dispatch(0, MUX_FLAG_WIN, capability(kind, MUX_INITIAL_WINDOW), Duration::ZERO)
                .await
                .unwrap();
            let flow = client.allocate(1, Some(MUX_INITIAL_WINDOW)).unwrap();
            client.record_progress(1, &flow, MIB).unwrap();
            if let Growth::Measuring { since, .. } = &mut flow.receive.lock().unwrap().growth {
                *since -= GROW_INTERVAL + Duration::from_secs(1);
            }
            client.record_progress(1, &flow, MIB).unwrap();
            assert!(requests.try_recv().is_err());
            for sid in 2..=32 {
                client.allocate(sid, Some(MUX_INITIAL_WINDOW)).unwrap();
            }
            client.record_progress(1, &flow, MUX_INITIAL_WINDOW).unwrap();
            assert!(requests.try_recv().is_err());
            assert_eq!(flow.receive.lock().unwrap().limit, MUX_INITIAL_WINDOW);
            assert!(client.remove(32, client.get(32).unwrap().epoch));
            client.record_progress(1, &flow, MUX_INITIAL_WINDOW).unwrap();
            assert_eq!(requests.try_recv().is_ok(), kind == CAP_GROW_ADAPTIVE);
            assert_eq!(client.load().unwrap().0, kind == CAP_GROW_ADAPTIVE);
            client.shutdown();
        }
    }

    #[tokio::test]
    async fn legacy_peer_keeps_unlimited_send_with_configured_receive_bound() {
        let mut cfg = config();
        cfg.mux_window_mib = MuxWindow::try_from(4).unwrap();
        let endpoint = Endpoint::new(true, cfg, ServerWsOutTiming::default());
        let flow = endpoint.allocate(1, None).unwrap();
        assert_eq!(flow.take_credit(8 * 1048576).await, 8 * 1048576);
        flow.add_credit(b"old WIN").unwrap();
        flow.enqueue(vec![0; 4 * 1048576], false).unwrap();
        assert!(flow.enqueue(vec![0], false).is_err());
        let data = flow.receive().await.unwrap();
        flow.consumed(data.len());
        flow.enqueue(vec![0; 4 * 1048576], false).unwrap();
    }
    async fn read_test_payload(socket: &mut TcpStream, output: &mut Vec<u8>, stage: &str) {
        let mut buffer = [0; 65536];
        loop {
            let n = timeout(Duration::from_secs(10), socket.read(&mut buffer))
                .await
                .unwrap_or_else(|_| {
                    panic!("{stage}: no progress for 10s after {} bytes", output.len())
                })
                .unwrap();
            if n == 0 {
                break;
            }
            output.extend_from_slice(&buffer[..n]);
        }
    }

    async fn write_test_payload(socket: &mut TcpStream, byte: u8, len: usize) {
        socket.set_nodelay(true).unwrap();
        let buffer = [byte; 65536];
        let mut written = 0;
        while written < len {
            let chunk = &buffer[..buffer.len().min(len - written)];
            let n = timeout(Duration::from_secs(10), socket.write(chunk))
                .await
                .unwrap_or_else(|_| {
                    panic!("payload write: no progress for 10s after {written}/{len} bytes")
                })
                .unwrap();
            assert!(n > 0, "payload write closed after {written}/{len} bytes");
            written += n;
        }
    }

    async fn ws_pair() -> (WebSocketStream<DuplexStream>, WebSocketStream<DuplexStream>) {
        let (a, b) = tokio::io::duplex(256 * 1024);
        tokio::join!(
            WebSocketStream::from_raw_socket(a, Role::Client, None),
            WebSocketStream::from_raw_socket(b, Role::Server, None),
        )
    }

    async fn send_record(
        ws: &mut WebSocketStream<DuplexStream>,
        sid: u32,
        flags: u8,
        payload: &[u8],
    ) {
        let record = encode_mux_record(sid, flags, payload);
        let mut wire = Vec::new();
        crate::write_padded_frame_with_mode(&mut wire, &record, 0, PadMode::Random).unwrap();
        ws.send(Message::Binary(wire.into())).await.unwrap();
    }

    async fn recv_record(ws: &mut WebSocketStream<DuplexStream>) -> (u32, u8, Vec<u8>) {
        loop {
            if let Message::Binary(blob) = timeout(Duration::from_secs(2), ws.next())
                .await
                .unwrap()
                .unwrap()
                .unwrap()
            {
                return decode_mux_record(&read_padded_frame_into(blob.to_vec()).unwrap()).unwrap();
            }
        }
    }

    #[tokio::test]
    async fn retained_padding_is_compacted_and_dequeued_bytes_remain_reserved() {
        let endpoint = endpoint(true);
        let flow = endpoint.allocate(1, None).unwrap();
        // Capacity, not visible wire length: simulate an oversized reused input.
        let mut allocation = Vec::with_capacity(8192);
        allocation.extend_from_slice(b"paddingx");
        let capacity = allocation.capacity();
        let bytes = Bytes::from(allocation).slice(7..);
        let old = bytes.as_ptr();
        let compact = compact_received_payload(bytes, capacity);
        assert_eq!(compact.as_ref(), b"x");
        assert_ne!(
            compact.as_ptr(),
            old,
            "tiny slice must release oversized backing"
        );
        flow.enqueue(compact, false).unwrap();
        let data = flow.receive().await.unwrap();
        assert_eq!(flow.receive.lock().unwrap().bytes, 1);
        endpoint.remove(1, flow.epoch);
        assert_eq!(
            endpoint.receive_budget.available_permits(),
            RECEIVE_BUDGET - MUX_INITIAL_WINDOW as usize
        );
        // A dequeued socket write owns both data and its Flow until it completes.
        drop(data);
        flow.consumed(1);
        drop(flow);
        assert_eq!(endpoint.receive_budget.available_permits(), RECEIVE_BUDGET);
    }

    #[test]
    fn incoming_ownership_reuses_unique_and_accounts_hidden_prefix() {
        let mut allocation = Vec::with_capacity(1024 * 1024);
        allocation.extend_from_slice(b"paddingpayload");
        let pointer = allocation.as_ptr();
        let capacity = allocation.capacity();
        let owned = own_received_frame(Bytes::from(allocation));
        assert_eq!(owned.as_ptr(), pointer);
        assert_eq!(owned.capacity(), capacity);
        let sliced = Bytes::from(owned).slice(7..);
        let owned = own_received_frame(sliced);
        assert_eq!(owned.as_slice(), b"payload");
        assert_eq!(owned.as_ptr(), pointer);
        assert_eq!(
            owned.capacity(),
            capacity,
            "must include hidden sliced prefix"
        );
        let blob = Bytes::from(owned);
        let shared = blob.clone();
        let copied = own_received_frame(blob);
        assert_ne!(copied.as_ptr(), shared.as_ptr());
        assert_eq!(copied.as_slice(), shared.as_ref());
        assert_eq!(copied.capacity(), copied.len());
        assert_eq!(own_received_frame(Bytes::from_static(b"static")), b"static");
        let mut mutable = bytes::BytesMut::with_capacity(1024 * 1024);
        mutable.extend_from_slice(b"prefixdata");
        let pointer = mutable.as_ptr();
        let capacity = mutable.capacity();
        let frozen = mutable.freeze();
        let slice = frozen.slice(6..);
        drop(frozen);
        let owned = own_received_frame(slice);
        assert_eq!(owned.as_slice(), b"data");
        assert_eq!(owned.as_ptr(), pointer);
        assert_eq!(owned.capacity(), capacity);
        let compacted = compact_received_payload(Bytes::from(owned), capacity);
        assert_ne!(compacted.as_ptr(), pointer);
        assert_eq!(compacted.as_ref(), b"data");
    }

    #[test]
    fn useful_payload_keeps_its_backing_without_copying() {
        let allocation = vec![7; 65536];
        let capacity = allocation.capacity();
        let bytes = Bytes::from(allocation).slice(553..);
        let start = bytes.as_ptr();
        let retained = compact_received_payload(bytes, capacity);
        assert_eq!(retained.as_ptr(), start);
        assert!(capacity <= retained.len() * RECEIVE_BACKING_FACTOR);
        assert!(
            compact_received_payload(Bytes::from(vec![0; 8192]).slice(8192..), 8192).is_empty()
        );
    }

    #[tokio::test]
    async fn blocked_local_downlink_does_not_block_upload() {
        // Same regression as the original TCP test, now using a deterministic64-byte socket buffer.
        let endpoint = endpoint(true);
        let flow = endpoint.allocate(1, None).unwrap();
        let mut output = endpoint.output_rx.lock().unwrap().take().unwrap();
        let (mut app, local) = tokio::io::duplex(64);
        let running = endpoint.clone();
        let stream = flow.clone();
        let task = tokio::spawn(async move {
            running.bridge(local, 1, stream, Vec::new()).await;
        });
        flow.enqueue(vec![7; 4096], false).unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(
            flow.receive.lock().unwrap().bytes,
            4096,
            "in-progress write stays charged"
        );
        app.write_all(b"upload survives").await.unwrap();
        let command = timeout(Duration::from_secs(1), output.recv())
            .await
            .expect("blocked TCP write must not suspend the independent upload pump")
            .unwrap();
        assert!(
            matches!(command, Output::Record(Record { flags: MUX_FLAG_DATA, payload, .. }) if payload == b"upload survives")
        );
        endpoint.shutdown();
        timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn credit_exhaustion_replenishment_and_malformed_updates() {
        let endpoint = endpoint(true);
        let flow = endpoint.allocate(1, Some(32)).unwrap();
        assert_eq!(flow.take_credit(64).await, 32);
        assert!(timeout(Duration::from_millis(20), flow.take_credit(1))
            .await
            .is_err());
        for bad in [
            vec![],
            vec![1; 3],
            0u32.to_be_bytes().to_vec(),
            33u32.to_be_bytes().to_vec(),
            u32::MAX.to_be_bytes().to_vec(),
        ] {
            assert!(flow.add_credit(&bad).is_err());
        }
        flow.add_credit(&16u32.to_be_bytes()).unwrap();
        assert_eq!(flow.take_credit(32).await, 16);
        flow.add_credit(&32u32.to_be_bytes()).unwrap();
        assert!(
            flow.add_credit(&1u32.to_be_bytes()).is_err(),
            "cannot grow beyond initial window"
        );
    }

    #[tokio::test]
    async fn legacy_never_waits_for_or_validates_credit() {
        let endpoint = endpoint(true);
        let flow = endpoint.allocate(1, None).unwrap();
        flow.add_credit(b"ignored old WIN").unwrap();
        assert_eq!(
            flow.take_credit(2 * MUX_INITIAL_WINDOW as usize).await,
            2 * MUX_INITIAL_WINDOW as usize
        );
    }

    #[tokio::test]
    async fn pending_open_budget_is_reserved_and_reclaimed() {
        let endpoint = endpoint(false);
        let count = SERVER_RECEIVE_BUDGET / MUX_INITIAL_WINDOW as usize;
        for sid in 1..=count as u32 {
            endpoint.allocate(sid, Some(MUX_INITIAL_WINDOW)).unwrap();
        }
        assert!(endpoint.allocate(1000, Some(MUX_INITIAL_WINDOW)).is_err());
        let flow = endpoint.get(1).unwrap();
        assert!(flow
            .enqueue(vec![0; MUX_INITIAL_WINDOW as usize], false)
            .is_ok());
        assert!(flow.enqueue(vec![0], false).is_err());
        assert!(endpoint.remove(1, flow.epoch));
        drop(flow);
        assert!(endpoint.allocate(1000, Some(MUX_INITIAL_WINDOW)).is_ok());
        endpoint.shutdown();
        assert_eq!(endpoint.receive_budget.available_permits(), SERVER_RECEIVE_BUDGET);
    }

    #[tokio::test]
    async fn stale_cleanup_and_duplicate_open_keep_current_generation() {
        let endpoint = endpoint(false);
        let first = endpoint.allocate(7, None).unwrap();
        assert!(endpoint.allocate(7, None).is_err());
        assert_eq!(endpoint.get(7).unwrap().epoch, first.epoch);
        assert!(endpoint.remove(7, first.epoch));
        let second = endpoint.allocate(7, None).unwrap();
        assert!(!endpoint.remove(7, first.epoch));
        assert_eq!(endpoint.get(7).unwrap().epoch, second.epoch);
        assert!(!*second.cancelled.borrow());
        assert!(endpoint.remove(7, second.epoch));
    }

    #[tokio::test]
    async fn read_loop_releases_stream_when_ws_queue_closed() {
        let endpoint = endpoint(false);
        let flow = endpoint.allocate(7, None).unwrap();
        drop(endpoint.output_rx.lock().unwrap().take());
        let (mut app, local) = tokio::io::duplex(64);
        app.write_all(b"hello").await.unwrap();
        timeout(
            Duration::from_secs(1),
            endpoint.bridge(local, 7, flow.clone(), Vec::new()),
        )
        .await
        .unwrap();
        assert!(endpoint.get(7).is_none());
        assert!(*flow.cancelled.borrow());
        assert_eq!(app.read(&mut [0; 1]).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn read_loop_releases_stream_on_legacy_eof() {
        let endpoint = endpoint(false);
        let flow = endpoint.allocate(7, None).unwrap();
        let (app, local) = tokio::io::duplex(64);
        drop(app);
        timeout(
            Duration::from_secs(1),
            endpoint.bridge(local, 7, flow.clone(), Vec::new()),
        )
        .await
        .unwrap();
        assert!(endpoint.get(7).is_none());
        assert!(*flow.cancelled.borrow());
        assert!(
            flow.output_valid.load(Ordering::Acquire),
            "normal EOF preserves queued FIN"
        );
    }

    #[tokio::test]
    async fn data_fin_is_ordered_and_half_close_keeps_other_direction_alive() {
        let endpoint = endpoint(false);
        let flow = endpoint.allocate(7, Some(MUX_INITIAL_WINDOW)).unwrap();
        let mut output = endpoint.output_rx.lock().unwrap().take().unwrap();
        let (mut app, local) = tokio::io::duplex(64);
        let running = endpoint.clone();
        let stream = flow.clone();
        let task = tokio::spawn(async move {
            running.bridge(local, 7, stream, Vec::new()).await;
        });
        endpoint
            .dispatch(
                7,
                MUX_FLAG_DATA | MUX_FLAG_CLOSE,
                b"request".to_vec(),
                Duration::from_secs(1),
            )
            .await
            .unwrap();
        let mut request = Vec::new();
        timeout(Duration::from_secs(1), app.read_to_end(&mut request))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(request, b"request");
        assert!(
            endpoint.get(7).is_some(),
            "peer FIN only closes the local write half"
        );
        app.write_all(b"response after FIN").await.unwrap();
        app.shutdown().await.unwrap();
        let first = timeout(Duration::from_secs(1), output.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(
            matches!(first, Output::Record(Record { flags: MUX_FLAG_DATA, payload, .. }) if payload == b"response after FIN")
        );
        let second = timeout(Duration::from_secs(1), output.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(
            second,
            Output::Record(Record {
                flags: MUX_FLAG_CLOSE,
                ..
            })
        ));
        timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap();
        assert!(endpoint.get(7).is_none());
    }

    #[tokio::test]
    async fn first_stream_negotiates_and_old_server_fallback_is_latched() {
        let client = endpoint(true);
        let (a, mut old) = ws_pair().await;
        let running = client.clone();
        let task =
            tokio::spawn(async move { running.run(a, None, None, Duration::from_secs(1)).await });
        let (sid, flag, request) = recv_record(&mut old).await;
        assert_eq!((sid, flag), (0, MUX_FLAG_WIN));
        assert_eq!(parse_capability(&request, 1), Some(MUX_INITIAL_WINDOW));
        assert_eq!(client.peer_window(None).await, None);
        send_record(&mut old, 0, MUX_FLAG_WIN, &capability(2, MUX_INITIAL_WINDOW)).await;
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert_eq!(
            client.peer_window(None).await,
            None,
            "late ACK never upgrades a fallback session"
        );
        old.close(None).await.unwrap();
        timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn new_peers_negotiate_before_first_open() {
        let client = endpoint(true);
        let server = endpoint(false);
        let (a, b) = ws_pair().await;
        let c = client.clone();
        let s = server.clone();
        let ct = tokio::spawn(async move { c.run(a, None, None, Duration::from_secs(1)).await });
        let st = tokio::spawn(async move { s.run(b, None, None, Duration::from_secs(1)).await });
        assert_eq!(client.peer_window(None).await, Some(MUX_INITIAL_WINDOW));
        assert!(matches!(
            *client.negotiation.borrow(),
            Negotiation::Grow { window: MUX_INITIAL_WINDOW, adaptive: true }
        ));
        client.shutdown();
        server.shutdown();
        let _ = ct.await;
        let _ = st.await;
    }

    #[tokio::test]
    async fn busy_before_connect_preserves_prefix_and_allows_another_session() {
        let client = endpoint(true);
        let server = endpoint(false);
        let (a, b) = ws_pair().await;
        let c = client.clone();
        let s = server.clone();
        let ct = tokio::spawn(async move { c.run(a, None, None, Duration::from_secs(1)).await });
        let st = tokio::spawn(async move { s.run(b, None, None, Duration::from_secs(1)).await });
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = origin.local_addr().unwrap().port();
        let _held = server.receive_budget.clone()
            .try_acquire_many_owned(RECEIVE_BUDGET as u32).unwrap();
        // All ordinary slots still draining. The exit can still admit a replacement.
        let overlap = server.allocate(100, Some(MUX_INITIAL_WINDOW)).unwrap();
        let _remaining = server.receive_budget.clone()
            .try_acquire_many_owned(server.receive_budget.available_permits() as u32).unwrap();
        let (mut app, local) = tokio::io::duplex(64);
        let mut prefix = b"one request".to_vec();
        let failure = client.open_stream(local, "127.0.0.1", port, &mut prefix,
            Some((ConnectReply::Http, Duration::from_secs(2)))).await.unwrap_err();
        assert!(failure.err.is::<MuxSessionFull>());
        assert!(origin.accept().now_or_never().is_none());
        assert!(app.read(&mut [0]).now_or_never().is_none());
        assert_eq!(prefix, b"one request");
        let other = endpoint(true);
        let pool = TcpMuxSessionPool::from_sessions(vec![
            (7, TcpMuxClientHandle { endpoint: client.clone() }),
            (9, TcpMuxClientHandle { endpoint: other }),
        ]);
        assert_eq!(pool.pick_excluding(&[7]).await.unwrap().0, 9);
        assert!(pool.pick_excluding(&[7, 9]).await.is_none());
        server.remove(100, overlap.epoch);
        drop(overlap);
        client.open_stream(failure.local, "127.0.0.1", port, &mut prefix,
            Some((ConnectReply::Http, Duration::from_secs(2)))).await.map_err(|e| e.err).unwrap();
        let (mut connected, _) = origin.accept().await.unwrap();
        let mut data = [0; 11];
        timeout(Duration::from_secs(2), connected.read_exact(&mut data)).await.unwrap().unwrap();
        assert_eq!(&data, b"one request");
        client.shutdown();
        server.shutdown();
        let _ = ct.await;
        let _ = st.await;
    }

    #[tokio::test]
    async fn denied_growth_releases_only_unadvertised_credit() {
        for adaptive in [false, true] {
            let mut cfg = config();
            if !adaptive {
                cfg.mux_window_mib = MuxWindow::try_from(2).unwrap();
            }
            let client = Endpoint::new(true, cfg, ServerWsOutTiming::default());
            let server = endpoint(false);
            client.dispatch(0, MUX_FLAG_WIN, capability(CAP_GROW_ADAPTIVE, MUX_INITIAL_WINDOW), Duration::ZERO).await.unwrap();
            server.negotiation.send_replace(Negotiation::Credit(MUX_INITIAL_WINDOW));
            server.dispatch(0, MUX_FLAG_WIN, capability(CAP_GROW_STATUS, MUX_INITIAL_WINDOW), Duration::ZERO).await.unwrap();
            let flow = client.allocate(1, Some(MUX_INITIAL_WINDOW)).unwrap();
            let peer = server.allocate(1, Some(MUX_INITIAL_WINDOW)).unwrap();
            let _held = server.receive_budget.clone()
                .try_acquire_many_owned(server.receive_budget.available_permits() as u32).unwrap();
            client.record_progress(1, &flow, MUX_INITIAL_WINDOW).unwrap();
            let mut requests = client.control_rx.lock().unwrap().take().unwrap();
            let Output::Record(req) = requests.try_recv().unwrap() else { panic!("expected GROW") };
            server.handle_growth(1, &peer, req.payload[0]).unwrap();
            let mut replies = server.control_rx.lock().unwrap().take().unwrap();
            let Output::Record(reply) = replies.try_recv().unwrap() else { panic!("expected denial") };
            client.dispatch(1, reply.flags, reply.payload, Duration::ZERO).await.unwrap();
            let reserved = if adaptive { MAX_ADAPTIVE_WINDOW } else { MUX_INITIAL_WINDOW };
            assert_eq!(client.receive_budget.available_permits(), RECEIVE_BUDGET - reserved as usize);
            assert_eq!(flow.send.lock().unwrap().limit, MUX_INITIAL_WINDOW);
            assert_eq!(peer.send.lock().unwrap().limit, reserved);
            assert!(matches!(flow.receive.lock().unwrap().growth, Growth::Disabled));
        }
    }

    #[tokio::test]
    async fn blocked_writer_coalesces_credit_without_losing_bytes() {
        let server = endpoint(false);
        let flow = server.allocate(1, Some(MUX_INITIAL_WINDOW)).unwrap();
        for _ in 0..1024 {
            flow.enqueue(Bytes::from_static(b"x"), false).unwrap();
            let bytes = flow.receive().await.unwrap();
            flow.consumed(bytes.len());
            server.queue_credit(1, &flow, 1).unwrap();
        }
        let (mut peer, ws) = ws_pair().await;
        let running = server.clone();
        let task = tokio::spawn(async move { running.run(ws, None, None, Duration::ZERO).await });
        assert_eq!(recv_record(&mut peer).await, (1, MUX_FLAG_WIN, 1024u32.to_be_bytes().to_vec()));
        server.shutdown();
        let _ = task.await;
    }

    #[tokio::test]
    async fn old_servers_reject_confirmation_before_open_and_keep_plain_streams() {
        for state in [Negotiation::Legacy, Negotiation::Credit(MUX_INITIAL_WINDOW)] {
            let client = endpoint(true);
            client.negotiation.send_replace(state);
            let mut output = client.output_rx.lock().unwrap().take().unwrap();
            let handle = TcpMuxClientHandle {
                endpoint: client.clone(),
            };
            let (_app, local) = tokio::io::duplex(64);
            let failure = handle
                .open_confirmed(local, "example.test", 80, &mut vec![], ConnectReply::Http)
                .await
                .unwrap_err();
            assert!(failure.err.is::<MuxConfirmationUnsupported>());
            assert!(client.streams.lock().unwrap().is_empty());
            assert!(output.try_recv().is_err());
            handle
                .open_stream(failure.local, "example.test".into(), 80, vec![])
                .await
                .map_err(|e| e.err)
                .unwrap();
            let Output::Record(open) = output.try_recv().unwrap() else {
                panic!("expected plain OPEN");
            };
            let credit = matches!(state, Negotiation::Credit(_));
            assert_eq!(
                open.flags,
                MUX_FLAG_OPEN | if credit { OPEN_CREDIT } else { 0 }
            );
            client.shutdown();
        }
    }

    #[tokio::test]
    async fn confirmation_gates_reply_prefix_and_server_first_data() {
        for (reply, expected) in [
            (
                ConnectReply::Http,
                &b"HTTP/1.1 200 Connection Established\r\n\r\n"[..],
            ),
            (ConnectReply::Socks5, &[5, 0, 0, 1, 0, 0, 0, 0, 0, 0][..]),
            (ConnectReply::None, &[][..]),
        ] {
            let client = endpoint(true);
            client
                .negotiation
                .send_replace(Negotiation::ConfirmedCredit(MUX_INITIAL_WINDOW));
            let mut output = client.output_rx.lock().unwrap().take().unwrap();
            let handle = TcpMuxClientHandle {
                endpoint: client.clone(),
            };
            let (mut app, local) = tokio::io::duplex(128);
            let mut prefix = vec![7];
            let open = handle.open_confirmed(local, "example.test", 80, &mut prefix, reply);
            tokio::pin!(open);
            assert!(open.as_mut().now_or_never().is_none());
            let Output::Record(record) = output.try_recv().unwrap() else {
                panic!("expected confirmed OPEN");
            };
            assert_eq!(record.flags, MUX_FLAG_OPEN | OPEN_CREDIT | OPEN_CONFIRM);
            assert!(app.read(&mut [0]).now_or_never().is_none());
            assert!(output.try_recv().is_err());

            client
                .dispatch(record.sid, OPEN_CONFIRM, vec![], Duration::ZERO)
                .await
                .unwrap();
            client
                .dispatch(record.sid, MUX_FLAG_DATA, vec![8], Duration::ZERO)
                .await
                .unwrap();
            open.await.map_err(|e| e.err).unwrap();
            let mut received = vec![0; expected.len() + 1];
            timeout(Duration::from_secs(1), app.read_exact(&mut received))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(received, [expected, &[8]].concat());
            let Output::Record(data) = output.try_recv().unwrap() else {
                panic!("expected uplink prefix");
            };
            assert_eq!((data.flags, data.payload), (MUX_FLAG_DATA, vec![7]));
            client.shutdown();
        }
    }

    #[tokio::test]
    async fn reset_premature_data_and_timeout_return_unanswered_socket() {
        for response in [Some(MUX_FLAG_RST), Some(MUX_FLAG_DATA), Some(OPEN_CONFIRM), None] {
            let client = endpoint(true);
            client
                .negotiation
                .send_replace(Negotiation::ConfirmedCredit(MUX_INITIAL_WINDOW));
            let mut control = client.control_rx.lock().unwrap().take().unwrap();
            let (mut app, local) = tokio::io::duplex(64);
            let wait = if response.is_some() {
                Duration::from_secs(1)
            } else {
                Duration::from_millis(5)
            };
            let mut prefix = Vec::new();
            let open = client.open_stream(
                local,
                "example.test",
                80,
                &mut prefix,
                Some((ConnectReply::Http, wait)),
            );
            tokio::pin!(open);
            let mut failure = if let Some(flags) = response {
                assert!(open.as_mut().now_or_never().is_none());
                // A confirmation carrying a payload is malformed.
                client.dispatch(1, flags, vec![1], Duration::ZERO).await.unwrap();
                open.now_or_never().expect("reset must wake OPEN").unwrap_err()
            } else {
                open.await.unwrap_err()
            };
            assert!(!failure.err.is::<MuxConfirmationUnsupported>());
            assert!(!failure.err.is::<MuxSessionFull>());
            assert!(!failure.err.is::<MuxWriterStopped>());
            failure.local.write_all(b"failure").await.unwrap();
            let mut received = [0; 7];
            app.read_exact(&mut received).await.unwrap();
            assert_eq!(&received, b"failure");
            assert!(client.get(1).is_none());
            if response != Some(MUX_FLAG_RST) {
                let Output::Record(reset) = control.try_recv().unwrap() else {
                    panic!("expected stream reset");
                };
                assert_eq!((reset.sid, reset.flags), (1, MUX_FLAG_RST));
            }
        }
    }

    #[tokio::test]
    async fn server_confirms_only_requested_successful_connects_before_data() {
        let (mut peer, ws) = ws_pair().await;
        let server = endpoint(false);
        let running = server.clone();
        let task =
            tokio::spawn(async move { running.run(ws, None, None, Duration::from_secs(1)).await });
        send_record(&mut peer, 0, MUX_FLAG_WIN, &capability(1, MUX_INITIAL_WINDOW)).await;
        for kind in [CAP_GROW_ADAPTIVE, CAP_CONNECT, 2] {
            assert_eq!(
                recv_record(&mut peer).await,
                (0, MUX_FLAG_WIN, capability(kind, MUX_INITIAL_WINDOW))
            );
        }
        let flags = MUX_FLAG_OPEN | OPEN_CREDIT;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target =
            encode_mux_open_target("127.0.0.1", listener.local_addr().unwrap().port()).unwrap();
        for (sid, request) in [(1, flags | OPEN_CONFIRM), (2, flags)] {
            // A blocked bulk writer must not delay the connection result.
            let blocked = if request & OPEN_CONFIRM != 0 {
                Some(server.output_budget.clone().try_acquire_many_owned(OUTPUT_BUDGET as u32).unwrap())
            } else {
                None
            };
            send_record(&mut peer, sid, request, &target).await;
            let (mut origin, _) = timeout(Duration::from_secs(2), listener.accept())
                .await
                .unwrap()
                .unwrap();
            origin.write_all(b"!").await.unwrap();
            if request & OPEN_CONFIRM != 0 {
                assert_eq!(recv_record(&mut peer).await, (sid, OPEN_CONFIRM, vec![]));
            }
            drop(blocked);
            assert_eq!(recv_record(&mut peer).await, (sid, MUX_FLAG_DATA, vec![b'!']));
            origin.shutdown().await.unwrap();
            assert_eq!(recv_record(&mut peer).await, (sid, MUX_FLAG_CLOSE, vec![]));
        }
        // Keep the port reserved without listening so no other test can accept it.
        let refused = tokio::net::TcpSocket::new_v4().unwrap();
        refused.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let target =
            encode_mux_open_target("127.0.0.1", refused.local_addr().unwrap().port()).unwrap();
        send_record(&mut peer, 3, flags | OPEN_CONFIRM, &target).await;
        assert_eq!(recv_record(&mut peer).await, (3, MUX_FLAG_RST, vec![]));
        server.shutdown();
        let _ = task.await;
    }

    #[tokio::test]
    async fn malformed_credit_resets_only_its_stream() {
        let endpoint = endpoint(false);
        let bad = endpoint.allocate(1, Some(MUX_INITIAL_WINDOW)).unwrap();
        let good = endpoint.allocate(2, Some(MUX_INITIAL_WINDOW)).unwrap();
        endpoint
            .dispatch(
                1,
                MUX_FLAG_WIN,
                1u32.to_be_bytes().to_vec(),
                Duration::from_secs(1),
            )
            .await
            .unwrap();
        assert!(endpoint.get(1).is_none());
        assert!(*bad.cancelled.borrow());
        assert!(!*good.cancelled.borrow());
        endpoint
            .dispatch(
                2,
                MUX_FLAG_DATA,
                b"healthy".to_vec(),
                Duration::from_secs(1),
            )
            .await
            .unwrap();
        assert_eq!(good.receive().await.unwrap().as_ref(), b"healthy");
    }

    #[tokio::test]
    async fn output_bytes_and_control_lane_are_independent() {
        let endpoint = endpoint(true);
        let flow = endpoint.allocate(1, Some(1)).unwrap();
        let permit = endpoint
            .output_budget
            .clone()
            .acquire_many_owned(OUTPUT_BUDGET as u32)
            .await
            .unwrap();
        assert!(timeout(
            Duration::from_millis(20),
            endpoint.send(1, MUX_FLAG_DATA, vec![0], flow.clone())
        )
        .await
        .is_err());
        endpoint
            .control(1, MUX_FLAG_WIN, 1u32.to_be_bytes().to_vec(), Some(flow))
            .unwrap();
        let mut control = endpoint.control_rx.lock().unwrap().take().unwrap();
        assert!(matches!(
            control.try_recv(),
            Ok(Output::Record(Record {
                flags: MUX_FLAG_WIN,
                ..
            }))
        ));
        drop(permit);
        assert_eq!(endpoint.output_budget.available_permits(), OUTPUT_BUDGET);
    }

    #[tokio::test]
    async fn old_client_new_server_transfers_beyond_initial_window_without_win() {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = origin.local_addr().unwrap().port();
        let expected = vec![19; 2 * MUX_INITIAL_WINDOW as usize];
        let origin_task = tokio::spawn(async move {
            let (mut socket, _) = origin.accept().await.unwrap();
            write_test_payload(&mut socket, 19, 2 * MUX_INITIAL_WINDOW as usize).await;
        });
        let server = endpoint(false);
        let (mut old, b) = ws_pair().await;
        let running = server.clone();
        let task =
            tokio::spawn(async move { running.run(b, None, None, Duration::from_secs(1)).await });
        send_record(
            &mut old,
            1,
            MUX_FLAG_OPEN,
            &encode_mux_open_target("127.0.0.1", port).unwrap(),
        )
        .await;
        let mut received = Vec::new();
        loop {
            let (_, flags, payload) = recv_record(&mut old).await;
            if flags == MUX_FLAG_DATA {
                received.extend_from_slice(&payload);
            }
            if flags == MUX_FLAG_CLOSE {
                break;
            }
            assert_ne!(
                flags, MUX_FLAG_WIN,
                "legacy stream never needs to interpret credit"
            );
        }
        assert_eq!(received, expected);
        old.close(None).await.unwrap();
        timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        origin_task.await.unwrap();
    }

    #[tokio::test]
    async fn websocket_reader_routes_healthy_stream_while_another_write_is_blocked() {
        let client = endpoint(true);
        let slow = client.allocate(1, Some(MUX_INITIAL_WINDOW)).unwrap();
        let healthy = client.allocate(2, Some(MUX_INITIAL_WINDOW)).unwrap();
        let (_slow_app, slow_socket) = tokio::io::duplex(64);
        let (mut healthy_app, healthy_socket) = tokio::io::duplex(64);
        let c1 = client.clone();
        let c2 = client.clone();
        let slow_state = slow.clone();
        let p1 = tokio::spawn(async move {
            c1.bridge(slow_socket, 1, slow_state, Vec::new()).await;
        });
        let p2 = tokio::spawn(async move {
            c2.bridge(healthy_socket, 2, healthy, Vec::new()).await;
        });
        let (a, mut peer) = ws_pair().await;
        let running = client.clone();
        let session =
            tokio::spawn(async move { running.run(a, None, None, Duration::from_secs(1)).await });
        let _ = recv_record(&mut peer).await;
        let chunk = vec![1; 16384];
        for _ in 0..MUX_INITIAL_WINDOW as usize / chunk.len() {
            send_record(&mut peer, 1, MUX_FLAG_DATA, &chunk).await;
        }
        send_record(&mut peer, 2, MUX_FLAG_DATA, b"healthy").await;
        let mut marker = [0; 7];
        timeout(Duration::from_secs(1), healthy_app.read_exact(&mut marker))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&marker, b"healthy");
        assert_eq!(
            slow.receive.lock().unwrap().bytes,
            MUX_INITIAL_WINDOW as usize
        );
        assert!(
            client.get(1).is_some(),
            "admitted negotiated stream must stall without reset"
        );
        client.shutdown();
        let _ = session.await;
        p1.await.unwrap();
        p2.await.unwrap();
        drop(slow);
        assert_eq!(client.receive_budget.available_permits(), RECEIVE_BUDGET);
    }

    #[tokio::test]
    async fn new_client_old_server_sends_plain_open_and_unlimited_legacy_upload() {
        let client = endpoint(true);
        let (a, mut old) = ws_pair().await;
        let running = client.clone();
        let session =
            tokio::spawn(async move { running.run(a, None, None, Duration::from_secs(1)).await });
        let _ = recv_record(&mut old).await; // Old server ignores unknown WIN.
        let (sid, flags, payload) = recv_record(&mut old).await;
        assert_eq!((sid, flags), (0, MUX_FLAG_WIN));
        assert!(parse_capability(&payload, CAP_GROW_STATUS).is_some());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut app = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (local, _) = listener.accept().await.unwrap();
        client
            .open_stream(local, "example.test", 80, &mut Vec::new(), None)
            .await
            .map_err(|e| e.err)
            .unwrap();
        let (_, flags, _) = recv_record(&mut old).await;
        assert_eq!(flags, MUX_FLAG_OPEN);
        let upload = tokio::spawn(async move {
            write_test_payload(&mut app, 23, 2 * MUX_INITIAL_WINDOW as usize).await;
            app.shutdown().await.unwrap();
        });
        let mut received = 0;
        loop {
            let (_, flags, payload) = recv_record(&mut old).await;
            if flags == MUX_FLAG_CLOSE {
                break;
            }
            assert_eq!(flags, MUX_FLAG_DATA);
            assert!(payload.iter().all(|byte| *byte == 23));
            received += payload.len();
        }
        assert_eq!(received, 2 * MUX_INITIAL_WINDOW as usize);
        upload.await.unwrap();
        old.close(None).await.unwrap();
        timeout(Duration::from_secs(1), session)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn new_peers_transfer_multiple_windows_and_respond_after_request_fin() {
        transfer_multiple_windows(false, 1, 1).await;
    }

    #[tokio::test]
    async fn encrypted_peers_transfer_multiple_windows_with_padding_and_decoys() {
        transfer_multiple_windows(true, 1, 1).await;
    }

    #[tokio::test]
    async fn asymmetric_peers_transfer_multiple_configured_windows_both_directions() {
        for (client, server) in [(1, 4), (4, 1), (2, 2), (4, 4)] {
            transfer_multiple_windows(true, client, server).await;
        }
    }

    async fn transfer_multiple_windows(encrypted: bool, client_mib: u8, server_mib: u8) {
        let mut cfg = config();
        cfg.transport_v2 = encrypted;
        cfg.max_pad = if encrypted { 255 } else { 0 };
        cfg.decoy_max = if encrypted { 255 } else { 0 };
        let crypto = encrypted.then(|| {
            Arc::new(crate::crypto_layer::SessionCrypto::new(
                "buffer-pipeline-test",
                "test",
                &[1; 32],
                &[2; 32],
                255,
            ))
        });
        let request_len = 3 * usize::from(server_mib) * 1048576;
        let response_len = 2 * usize::from(client_mib) * 1048576;
        cfg.mux_window_mib = MuxWindow::try_from(client_mib).unwrap();
        let server_crypto = crypto.clone();
        let client = Endpoint::new(true, cfg.clone(), ServerWsOutTiming::default());
        cfg.mux_window_mib = MuxWindow::try_from(server_mib).unwrap();
        let server = Endpoint::new(false, cfg, ServerWsOutTiming::default());
        let (a, b) = ws_pair().await;
        let c = client.clone();
        let s = server.clone();
        let ct = tokio::spawn(async move { c.run(a, crypto, None, Duration::from_secs(1)).await });
        let st =
            tokio::spawn(
                async move { s.run(b, server_crypto, None, Duration::from_secs(1)).await },
            );
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = origin.local_addr().unwrap().port();
        let target = tokio::spawn(async move {
            let (mut socket, _) = origin.accept().await.unwrap();
            let mut request = Vec::new();
            read_test_payload(&mut socket, &mut request, "origin receiving request").await;
            assert_eq!(request, vec![31; request_len]);
            write_test_payload(&mut socket, 47, response_len).await;
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut app = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (local, _) = listener.accept().await.unwrap();
        client
            .open_stream(local, "127.0.0.1", port, &mut Vec::new(), None)
            .await
            .map_err(|e| e.err)
            .unwrap();
        assert!(
            client.get(1).unwrap().negotiated,
            "the first stream receives negotiated credits"
        );
        assert_eq!(
            client.get(1).unwrap().send.lock().unwrap().limit,
            u32::from(server_mib) * 1048576
        );
        // The debug crypto fixture moves up to 20 MiB on a shared runner.
        // Bound stalled reads/writes separately from total transfer duration.
        timeout(multi_window_transfer_timeout(), async {
            write_test_payload(&mut app, 31, request_len).await;
            app.shutdown().await.unwrap();
            let mut response = Vec::new();
            read_test_payload(&mut app, &mut response, "client receiving response").await;
            assert_eq!(response, vec![47; response_len]);
            target.await.unwrap();
        })
        .await
        .unwrap_or_else(|_| panic!("transfer exceeded total deadline (client={client_mib} MiB, server={server_mib} MiB)"));
        client.shutdown();
        server.shutdown();
        let _ = ct.await;
        let _ = st.await;
    }

    #[tokio::test]
    async fn aborting_session_releases_streams_and_wakes_blocked_pumps() {
        let client = endpoint(true);
        let (a, mut peer) = ws_pair().await;
        let running = client.clone();
        let session =
            tokio::spawn(async move { running.run(a, None, None, Duration::from_secs(1)).await });
        let _ = recv_record(&mut peer).await;
        let flow = client.allocate(1, Some(MUX_INITIAL_WINDOW)).unwrap();
        let (app, local) = tokio::io::duplex(64);
        let endpoint = client.clone();
        let stream = flow.clone();
        let pump = tokio::spawn(async move {
            endpoint.bridge(local, 1, stream, Vec::new()).await;
        });
        flow.enqueue(vec![7; 4096], false).unwrap();
        session.abort();
        let _ = session.await;
        assert!(
            *flow.cancelled.borrow(),
            "aborting owner task must cancel its stream pumps"
        );
        timeout(Duration::from_secs(1), pump)
            .await
            .unwrap()
            .unwrap();
        drop(flow);
        drop(app);
        assert_eq!(client.receive_budget.available_permits(), RECEIVE_BUDGET);
    }

    #[tokio::test]
    async fn write_completion_after_reset_keeps_byte_accounting_valid() {
        let endpoint = endpoint(false);
        let flow = endpoint.allocate(1, Some(MUX_INITIAL_WINDOW)).unwrap();
        flow.enqueue(vec![7; 32], false).unwrap();
        let data = flow.receive().await.unwrap();
        endpoint.remove(1, flow.epoch);
        // write_all can complete in the same poll as reset; cancellation must not zero this debt.
        flow.consumed(data.len());
        assert_eq!(flow.receive.lock().unwrap().bytes, 0);
        drop(data);
        drop(flow);
        assert_eq!(endpoint.receive_budget.available_permits(), SERVER_RECEIVE_BUDGET);
    }

    #[tokio::test]
    async fn receive_overflow_resets_only_offending_legacy_or_credit_stream() {
        for window in [None, Some(MUX_INITIAL_WINDOW)] {
            let endpoint = endpoint(false);
            let slow = endpoint.allocate(1, window).unwrap();
            let healthy = endpoint.allocate(2, window).unwrap();
            slow.enqueue(vec![7; MUX_INITIAL_WINDOW as usize], false)
                .unwrap();
            endpoint
                .dispatch(1, MUX_FLAG_DATA, vec![8], Duration::from_secs(1))
                .await
                .unwrap();
            assert!(endpoint.get(1).is_none());
            assert!(*slow.cancelled.borrow());
            endpoint
                .dispatch(
                    2,
                    MUX_FLAG_DATA,
                    b"healthy".to_vec(),
                    Duration::from_secs(1),
                )
                .await
                .unwrap();
            assert_eq!(healthy.receive().await.unwrap().as_ref(), b"healthy");
            let mut control = endpoint.control_rx.lock().unwrap().take().unwrap();
            assert!(matches!(
                control.try_recv(),
                Ok(Output::Record(Record {
                    sid: 1,
                    flags: MUX_FLAG_RST,
                    ..
                }))
            ));
        }
    }

    #[test]
    fn malformed_capabilities_do_not_negotiate() {
        assert_eq!(
            parse_capability(&capability(1, MUX_INITIAL_WINDOW), 1),
            Some(MUX_INITIAL_WINDOW)
        );
        assert_eq!(parse_capability(&capability(2, MUX_INITIAL_WINDOW), 1), None);
        for bad in [
            vec![],
            b"BFC1\x01\0\0\0\0".to_vec(),
            b"BFC1\x01\xff\xff\xff\xff".to_vec(),
            b"BFC1\x01\0\0\0\x01junk".to_vec(),
        ] {
            assert_eq!(parse_capability(&bad, 1), None);
        }
    }

    async fn local_tcp_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let app = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (local, _) = listener.accept().await.unwrap();
        (app, local)
    }

    #[tokio::test]
    async fn cancelled_open_reclaims_admission_during_byte_or_queue_backpressure() {
        for saturate_bytes in [true, false] {
            let endpoint = endpoint(true);
            endpoint.negotiation.send_replace(Negotiation::Legacy);
            let bytes = if saturate_bytes {
                Some(
                    endpoint
                        .output_budget
                        .clone()
                        .acquire_many_owned(OUTPUT_BUDGET as u32)
                        .await
                        .unwrap(),
                )
            } else {
                for _ in 0..512 {
                    assert!(endpoint.output.try_send(Output::Pong(Bytes::new())).is_ok());
                }
                None
            };
            let (_app, local) = local_tcp_pair().await;
            let opening = endpoint.clone();
            let task = tokio::spawn(async move {
                opening
                    .open_stream(local, "example.test", 80, &mut Vec::new(), None)
                    .await
                    .map_err(|e| e.err)
            });
            timeout(Duration::from_secs(1), async {
                while endpoint.get(1).is_none() {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            assert_eq!(
                endpoint.receive_budget.available_permits(),
                RECEIVE_BUDGET - MUX_INITIAL_WINDOW as usize
            );
            task.abort();
            let _ = task.await;
            assert!(
                endpoint.get(1).is_none(),
                "cancelled open must remove its map entry"
            );
            assert_eq!(endpoint.receive_budget.available_permits(), RECEIVE_BUDGET);
            drop(bytes);
            assert_eq!(endpoint.output_budget.available_permits(), OUTPUT_BUDGET);
        }
    }

    #[tokio::test]
    async fn stopped_writer_open_errors_preserve_retry_type_and_local_socket() {
        for closed_endpoint in [true, false] {
            let endpoint = endpoint(true);
            endpoint.negotiation.send_replace(Negotiation::Legacy);
            if closed_endpoint {
                endpoint.shutdown();
            } else {
                endpoint.output_budget.close();
            }
            let (mut app, local) = local_tcp_pair().await;
            let handle = TcpMuxClientHandle {
                endpoint: endpoint.clone(),
            };
            let mut failure = match handle
                .open_stream(local, "example.test".into(), 80, Vec::new())
                .await
            {
                Ok(()) => panic!("stopped writer must fail the open"),
                Err(failure) => failure,
            };
            assert!(
                failure
                    .err
                    .chain()
                    .any(|error| error.downcast_ref::<MuxWriterStopped>().is_some()),
                "retry classifier must recognize: {:#}",
                failure.err
            );
            app.write_all(b"r").await.unwrap();
            let mut marker = [0; 1];
            failure.local.read_exact(&mut marker).await.unwrap();
            assert_eq!(&marker, b"r");
            assert_eq!(endpoint.receive_budget.available_permits(), RECEIVE_BUDGET);
        }
    }

    #[tokio::test]
    async fn receive_allowance_is_restored_before_credit_publication() {
        let endpoint = endpoint(false);
        let flow = endpoint.allocate(1, Some(MUX_INITIAL_WINDOW)).unwrap();
        flow.enqueue(vec![0; MUX_INITIAL_WINDOW as usize], false)
            .unwrap();
        let bytes = flow.receive().await.unwrap();
        flow.consumed(bytes.len());
        drop(bytes);
        let publication = std::sync::Arc::new(std::sync::Barrier::new(2));
        let peer = flow.clone();
        let barrier = publication.clone();
        let peer_thread = std::thread::spawn(move || {
            barrier.wait();
            let result = peer.enqueue(vec![1; MUX_INITIAL_WINDOW as usize], false);
            barrier.wait();
            result
        });
        flow.publish_credit(MUX_INITIAL_WINDOW, || {
            // The peer consumes WIN immediately at its publication boundary.
            publication.wait();
            publication.wait();
            Ok(())
        })
        .unwrap();
        assert!(
            peer_thread.join().unwrap().is_ok(),
            "published credit must already be usable by the shared reader"
        );
    }

    #[tokio::test]
    async fn delayed_scoped_or_unknown_reset_does_not_reset_reused_id() {
        for known_stream in [true, false] {
            let server = endpoint(false);
            if known_stream {
                server.allocate(1, Some(MUX_INITIAL_WINDOW)).unwrap();
                server
                    .dispatch(1, MUX_FLAG_WIN, vec![0], Duration::from_secs(1))
                    .await
                    .unwrap();
            } else {
                server
                    .dispatch(
                        1,
                        MUX_FLAG_DATA,
                        b"unknown".to_vec(),
                        Duration::from_secs(1),
                    )
                    .await
                    .unwrap();
            }
            let current = server.allocate(1, Some(MUX_INITIAL_WINDOW)).unwrap();
            server
                .send(1, MUX_FLAG_DATA, b"current".to_vec(), current)
                .await
                .unwrap();
            let (mut peer, ws) = ws_pair().await;
            let running = server.clone();
            let task =
                tokio::spawn(
                    async move { running.run(ws, None, None, Duration::from_secs(1)).await },
                );
            let (sid, flags, payload) = recv_record(&mut peer).await;
            assert_eq!(
                (sid, flags, payload),
                (1, MUX_FLAG_DATA, b"current".to_vec())
            );
            server.shutdown();
            let _ = task.await;
        }
    }

    #[tokio::test]
    async fn failed_credit_publication_cancels_the_stream() {
        let endpoint = endpoint(false);
        let flow = endpoint.allocate(1, Some(MUX_INITIAL_WINDOW)).unwrap();
        flow.enqueue(vec![0; 32], false).unwrap();
        let data = flow.receive().await.unwrap();
        flow.consumed(data.len());
        assert!(flow
            .publish_credit(32, || anyhow::bail!("control output closed"))
            .is_err());
        assert!(
            *flow.cancelled.borrow(),
            "failed publication must not leave a live stream with unadvertised allowance"
        );
        assert!(flow.enqueue(vec![1], false).is_err());
    }

    #[tokio::test]
    async fn admission_exhaustion_is_not_a_stopped_writer_error() {
        let endpoint = endpoint(true);
        endpoint.negotiation.send_replace(Negotiation::Legacy);
        let _reserved = endpoint
            .receive_budget
            .clone()
            .acquire_many_owned(RECEIVE_BUDGET as u32)
            .await
            .unwrap();
        let (_app, local) = local_tcp_pair().await;
        let error = match endpoint
            .open_stream(local, "example.test", 80, &mut Vec::new(), None)
            .await
        {
            Err(failure) => failure.err,
            Ok(()) => panic!("exhausted admission must fail"),
        };
        assert!(!error
            .chain()
            .any(|error| error.downcast_ref::<MuxWriterStopped>().is_some()));
    }
}
