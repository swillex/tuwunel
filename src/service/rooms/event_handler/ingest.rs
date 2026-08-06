use std::{
	sync::{
		Arc,
		atomic::{AtomicBool, Ordering},
	},
	time::{Duration, Instant},
};

use futures::TryFutureExt;
use ruma::{CanonicalJsonObject, OwnedEventId, OwnedRoomId, OwnedServerName, RoomId, ServerName};
use tokio::sync::mpsc::UnboundedSender;
use tuwunel_core::{
	Result, debug, debug_warn, defer, implement, result::LogErr, smallvec::SmallVec, warn,
};

use crate::services::Services;

/// Wall-clock floor for one detached batch's ceiling, bounding the room mutex
/// hold between PDUs. The effective ceiling is never below the transaction
/// deadline, so a batch cannot end while its caller still waits on it.
const BATCH_LIMIT: Duration = Duration::from_mins(4);

/// In-flight ingest ceiling; a refusal fails the transaction so the sender
/// retries with backoff, restoring the acknowledgment's flow control.
const TASK_LIMIT: usize = 64;

/// One room's slice of a transaction staged for ingest.
pub type Pdus = SmallVec<[Pdu; 1]>;

/// Send half streaming each ingested PDU's result back to the caller.
pub type ResultSender = UnboundedSender<(OwnedEventId, Result)>;

pub struct Pdu {
	pub txn_index: usize,
	pub batch_index: usize,
	pub event_id: OwnedEventId,
	pub value: CanonicalJsonObject,
}

/// Ingest one room's transaction PDUs to completion on a detached task,
/// streaming each result back over `results`. The task runs the full batch
/// regardless of the caller's fate: a caller that stops waiting only stops
/// receiving, it never cancels a PDU mid-write. Interrupt and drop abort the
/// task in place, equivalent to a crash at that point.
#[implement(super::Service)]
pub fn ingest_room(
	&self,
	origin: &ServerName,
	room_id: &RoomId,
	pdus: Pdus,
	results: ResultSender,
) {
	let services = self.services.get().clone();
	let task = ingest_batch(services, origin.to_owned(), room_id.to_owned(), pdus, results);

	if !self.detach(task) && self.services.server.check_running().is_ok() {
		warn!(%origin, %room_id, "Ingest at capacity; refusing the batch.");
	}
}

/// Drain one room's batch under the room's federation mutex, stopping at a
/// shutdown or the batch ceiling; the remainder defers to backfill.
async fn ingest_batch(
	services: Arc<Services>,
	origin: OwnedServerName,
	room_id: OwnedRoomId,
	pdus: Pdus,
	results: ResultSender,
) {
	let handler = &services.event_handler;
	let _lock = handler.mutex_federation.lock(&room_id).await;

	let deadline = services
		.server
		.config
		.federation_transaction_timeout;
	let ceiling = BATCH_LIMIT.max(Duration::from_secs(deadline));

	let started = Instant::now();

	for pdu in pdus {
		if services.server.check_running().is_err() {
			break;
		}

		if started.elapsed() >= ceiling {
			warn!(
				%origin, %room_id, event_id = %pdu.event_id,
				"Ingest batch exceeded its ceiling; deferring to backfill.",
			);

			break;
		}

		let event_id = pdu.event_id.clone();
		let result = handler.ingest_pdu(&origin, &room_id, pdu).await;

		results.send((event_id, result)).ok();
	}
}

/// Spawn an ingest task owned by this service, reporting whether it was
/// admitted. Finished entries are reaped here; interrupt and drop abort
/// whatever remains, and a spawn after the interrupt is refused so nothing
/// lands in a set no longer drained.
#[implement(super::Service)]
fn detach(&self, task: impl Future<Output = ()> + Send + 'static) -> bool {
	let mut ingests = self.ingests.lock().expect("ingest set poisoned");

	// Checked under the lock to narrow the race with interrupt's drain.
	if self.services.server.check_running().is_err() {
		return false;
	}

	while let Some(finished) = ingests.try_join_next() {
		finished.log_err().ok();
	}

	if ingests.len() >= TASK_LIMIT {
		return false;
	}

	ingests.spawn_on(task, self.services.server.runtime());

	true
}

#[implement(super::Service)]
#[tracing::instrument(
	name = "ingest",
	level = "debug",
	skip_all,
	fields(
		%origin,
		%event_id,
		%txn_index,
		%batch_index,
	),
)]
async fn ingest_pdu(
	&self,
	origin: &ServerName,
	room_id: &RoomId,
	Pdu { txn_index, batch_index, event_id, value }: Pdu,
) -> Result {
	let started = Instant::now();
	let completed: AtomicBool = Default::default();
	defer! {{
		if !completed.load(Ordering::Acquire) {
			debug_warn!(
				%room_id, %event_id, %batch_index, %txn_index,
				elapsed = ?started.elapsed(),
				"Incoming PDU ingest interrupted.",
			);
		}
	}}

	let result = self
		.handle_incoming_pdu(origin, room_id, &event_id, value, true)
		.map_ok(|_| ())
		.await;

	completed.store(true, Ordering::Release);
	debug!(elapsed = ?started.elapsed(), "Finished PDU");

	result
}
