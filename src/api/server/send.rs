use std::{collections::BTreeMap, iter::once, net::IpAddr, time::Duration};

use axum::extract::State;
use futures::{FutureExt, Stream, StreamExt, TryFutureExt, TryStreamExt};
use http::StatusCode;
use ruma::{
	CanonicalJsonObject, CanonicalJsonValue, MilliSecondsSinceUnixEpoch, OwnedDeviceId,
	OwnedEventId, OwnedRoomId, OwnedUserId, RoomId, ServerName, TransactionId, UserId,
	api::{
		error::{ErrorKind, LimitExceededErrorData},
		federation::transactions::{
			edu::{
				DeviceListUpdateContent, DirectDeviceContent, Edu, PresenceContent,
				PresenceUpdate, ReceiptContent, ReceiptData, ReceiptMap, SigningKeyUpdateContent,
				TypingContent,
			},
			send_transaction_message,
		},
	},
	events::receipt::{ReceiptEvent, ReceiptEventContent, ReceiptType},
	int,
	serde::Raw,
	to_device::DeviceIdOrAllDevices,
	uint,
};
use tokio::{
	sync::mpsc::unbounded_channel,
	time::{Instant, timeout_at},
};
use tuwunel_core::{
	Err, Error, Result, debug,
	debug::INFO_SPAN_LEVEL,
	debug_warn, err, error,
	itertools::Itertools,
	result::LogErr,
	smallvec::SmallVec,
	trace,
	utils::{
		debug::str_truncated,
		future::TryExtExt,
		millis_since_unix_epoch,
		stream::{BroadbandExt, IterStream, ReadyExt, TryBroadbandExt, automatic_width},
	},
	warn,
};
use tuwunel_service::{
	Services,
	rooms::{
		event_handler::ingest::{Pdu as IngestPdu, Pdus as IngestPdus},
		state_res::{is_topologically_sorted_in_place, topological_sort},
	},
	sending::{EDU_LIMIT, PDU_LIMIT},
};

use crate::{ClientIp, Ruma};

type ResolvedMap = BTreeMap<OwnedEventId, Result>;
type RoomResults = SmallVec<[(OwnedEventId, Result); 1]>;
type RoomPduIds = SmallVec<[OwnedEventId; 1]>;
type RoomsPdus = SmallVec<[RoomPdus; 1]>;
type RoomPdus = (OwnedRoomId, TxnPdus);
type TxnPdus = SmallVec<[(usize, Pdu); 1]>;
type Pdu = (OwnedRoomId, OwnedEventId, CanonicalJsonObject);

/// Recipient devices of one `AllDevices` to-device send paired with their
/// inbox counts.
type Deliveries = SmallVec<[(OwnedDeviceId, u64); 1]>;

struct Txn<'a> {
	origin: &'a ServerName,
	txn_id: &'a TransactionId,
	started: Instant,
	deadline: Instant,
}

/// # `PUT /_matrix/federation/v1/send/{txnId}`
///
/// Push EDUs and PDUs to this server.
#[tracing::instrument(
	name = "txn",
	level = INFO_SPAN_LEVEL,
	skip_all,
	fields(
		txn = str_truncated(body.transaction_id.as_str(), 20),
		origin = body.origin().as_str(),
		%client,
	),
)]
pub(crate) async fn send_transaction_message_route(
	State(services): State<crate::State>,
	ClientIp(client): ClientIp,
	body: Ruma<send_transaction_message::v1::Request>,
) -> Result<send_transaction_message::v1::Response> {
	if body.origin() != body.body.origin {
		return Err!(Request(Forbidden(
			"Not allowed to send transactions on behalf of other servers"
		)));
	}

	if body.pdus.len() > PDU_LIMIT {
		return Err!(Request(Forbidden(
			"Not allowed to send more than {PDU_LIMIT} PDUs in one transaction"
		)));
	}

	if body.edus.len() > EDU_LIMIT {
		return Err!(Request(Forbidden(
			"Not allowed to send more than {EDU_LIMIT} EDUs in one transaction"
		)));
	}

	// Clear any failure bucket before processing consults the peer gate.
	services
		.sending
		.notify_peer_alive(body.origin())
		.await;

	let timeout = Duration::from_secs(services.config.federation_transaction_timeout);
	let started = Instant::now();
	let deadline = started
		.checked_add(timeout)
		.expect("deadline within Instant range");

	let txn = Txn {
		origin: body.origin(),
		txn_id: &body.transaction_id,
		started,
		deadline,
	};

	trace!(pdus = body.pdus.len(), edus = body.edus.len(), "Starting txn");

	let pdus = body
		.pdus
		.iter()
		.stream()
		.enumerate()
		.broad_filter_map(|(i, pdu)| {
			services
				.event_handler
				.parse_incoming_pdu(pdu)
				.inspect_err(move |e| debug_warn!("Could not parse PDU[{i}]: {e}"))
				.map_ok(move |pdu| (i, pdu))
				.ok()
		});

	let edus = body
		.edus
		.iter()
		.stream()
		.enumerate()
		.ready_filter_map(|(i, edu)| {
			serde_json::from_str(edu.json().get())
				.inspect_err(|e| debug_warn!("Could not parse EDU[{i}]: {e}"))
				.map(|edu| (i, edu))
				.ok()
		});

	let results = handle(&services, &client, &txn, pdus, edus).await?;

	debug!(
		pdus = body.pdus.len(),
		edus = body.edus.len(),
		elapsed = ?txn.started.elapsed(),
		"Finished txn",
	);

	for (id, result) in &results {
		if let Err(e) = result
			&& matches!(e, Error::BadRequest(ErrorKind::NotFound, _))
		{
			warn!("Incoming PDU failed {id}: {e:?}");
		}
	}

	if Instant::now() >= txn.deadline {
		warn!(
			origin = %txn.origin,
			txn_id = %txn.txn_id,
			elapsed = ?txn.started.elapsed(),
			"Transaction processing ran past the deadline.",
		);
	}

	Ok(send_transaction_message::v1::Response {
		pdus: results
			.into_iter()
			.map(|(e, r)| (e, r.map_err(error::sanitized_message)))
			.collect(),
	})
}

async fn handle(
	services: &Services,
	client: &IpAddr,
	txn: &Txn<'_>,
	pdus: impl Stream<Item = (usize, Pdu)> + Send,
	edus: impl Stream<Item = (usize, Edu)> + Send,
) -> Result<ResolvedMap> {
	let results = handle_pdus(services, client, txn, pdus).await?;

	handle_edus(services, client, txn, edus).await?;

	Ok(results)
}

async fn handle_pdus(
	services: &Services,
	client: &IpAddr,
	txn: &Txn<'_>,
	pdus: impl Stream<Item = (usize, Pdu)> + Send,
) -> Result<ResolvedMap> {
	pdus.collect()
		.map(Ok)
		.map_ok(|pdus: TxnPdus| {
			pdus.into_iter()
				.sorted_by(|(_, (room_a, ..)), (_, (room_b, ..))| room_a.cmp(room_b))
				.into_grouping_map_by(|(_, (room_id, ..))| room_id.clone())
				.collect()
				.into_iter()
				.try_stream()
		})
		.try_flatten_stream()
		.try_collect::<RoomsPdus>()
		.map_ok(IntoIterator::into_iter)
		.map_ok(IterStream::try_stream)
		.try_flatten_stream()
		.broad_and_then(async |(room_id, pdus)| {
			handle_room(services, client, txn, room_id, pdus)
				.map_ok(IntoIterator::into_iter)
				.map_ok(IterStream::try_stream)
				.await
		})
		.try_flatten()
		.try_collect()
		.await
}

#[tracing::instrument(
	name = "room",
	level = INFO_SPAN_LEVEL,
	skip_all,
	fields(%room_id)
)]
async fn handle_room(
	services: &Services,
	_client: &IpAddr,
	txn: &Txn<'_>,
	ref room_id: OwnedRoomId,
	pdus: TxnPdus,
) -> Result<RoomResults> {
	let pdus = sort_pdus(pdus).await;

	let expected: RoomPduIds = pdus
		.iter()
		.map(|(_, (_, event_id, _))| event_id.clone())
		.collect();

	let batch: IngestPdus = pdus
		.into_iter()
		.enumerate()
		.map(|(ri, (ti, (_, event_id, value)))| IngestPdu {
			txn_index: ti,
			batch_index: ri,
			event_id,
			value,
		})
		.collect();

	let (sender, mut receiver) = unbounded_channel();

	services
		.event_handler
		.ingest_room(txn.origin, room_id, batch, sender);

	let mut results = RoomResults::with_capacity(expected.len());

	while results.len() < expected.len() {
		match timeout_at(txn.deadline, receiver.recv()).await {
			| Ok(Some(result)) => results.push(result),
			| Err(_) => break,
			| Ok(None) => {
				services.server.check_running()?;

				// A dead task must fail the txn for redelivery; senders back off
				// on the rate-limit status where a plain 400 retries immediately.
				return Err(Error::Request(
					ErrorKind::LimitExceeded(LimitExceededErrorData { retry_after: None }),
					"Ingest ended before the room's batch completed.".into(),
					StatusCode::TOO_MANY_REQUESTS,
				));
			},
		}
	}

	// The task ingests in batch order, so results form a prefix of expected.
	let received = results.len();

	// Release builds elide the spans, so events carry their own context.
	if let Some(in_flight) = expected.get(received) {
		warn!(
			origin = %txn.origin, txn_id = %txn.txn_id, %room_id, %in_flight,
			deferred = expected.len().saturating_sub(received),
			"Deadline reached; deferring PDUs still processing.",
		);
	}

	results.extend(
		expected
			.into_iter()
			.skip(received)
			.map(|event_id| (event_id, Err(deferred()))),
	);

	Ok(results)
}

fn deferred() -> Error {
	err!(Request(Unknown("Processing deferred past the transaction deadline")))
}

/// Reorder a room's transaction PDUs so each event follows the in-batch events
/// it references. An already-ordered batch is returned unchanged; references to
/// events outside the batch are non-edges. The sort is an optimization, so a
/// failure falls back to the arrival order.
async fn sort_pdus(mut pdus: TxnPdus) -> TxnPdus {
	if already_sorted(&pdus) {
		return pdus;
	}

	let event_ids: BTreeMap<&str, &OwnedEventId> = pdus
		.iter()
		.map(|(_, (_, event_id, _))| (event_id.as_str(), event_id))
		.collect();

	let graph = pdus
		.iter()
		.map(|(_, (_, event_id, value))| {
			let references = prev_event_ids(value)
				.filter_map(|prev| event_ids.get(prev).copied())
				.map(ToOwned::to_owned)
				.collect();

			(event_id.clone(), references)
		})
		.collect();

	// Causal order alone matters here, so the tie-break inputs are constant.
	let query = async |_event_id: OwnedEventId| {
		Ok((int!(0).into(), MilliSecondsSinceUnixEpoch(uint!(0))))
	};

	let Ok(order) = topological_sort(graph, &query).await else {
		return pdus;
	};

	let position: BTreeMap<&str, usize> = order
		.iter()
		.enumerate()
		.map(|(i, event_id)| (event_id.as_str(), i))
		.collect();

	pdus.sort_by_key(|(_, (_, event_id, _))| position.get(event_id.as_str()).copied());
	pdus
}

/// Whether the batch is already in causal order, in which case the sort can be
/// skipped.
fn already_sorted(pdus: &[(usize, Pdu)]) -> bool {
	is_topologically_sorted_in_place(
		pdus,
		|(_, (_, id, _))| id.as_str(),
		|(_, (_, _, value))| prev_event_ids(value),
	)
}

/// The `prev_events` of a PDU held as canonical JSON.
fn prev_event_ids(value: &CanonicalJsonObject) -> impl Iterator<Item = &str> + '_ {
	value
		.get("prev_events")
		.and_then(CanonicalJsonValue::as_array)
		.into_iter()
		.flatten()
		.filter_map(CanonicalJsonValue::as_str)
}

#[tracing::instrument(name = "edus", level = "debug", skip_all)]
async fn handle_edus(
	services: &Services,
	client: &IpAddr,
	txn: &Txn<'_>,
	edus: impl Stream<Item = (usize, Edu)> + Send,
) -> Result {
	edus.for_each_concurrent(automatic_width(), |(i, edu)| {
		handle_edu(services, client, txn, i, edu)
	})
	.await;

	Ok(())
}

#[tracing::instrument(
	name = "edu",
	level = "debug",
	skip_all,
	fields(%i),
)]
async fn handle_edu(services: &Services, client: &IpAddr, txn: &Txn<'_>, i: usize, edu: Edu) {
	let origin = txn.origin;

	match edu {
		| Edu::Presence(presence) if services.server.config.allow_incoming_presence =>
			handle_edu_presence(services, client, origin, presence).await,

		| Edu::Receipt(receipt)
			if services
				.server
				.config
				.allow_incoming_read_receipts =>
			handle_edu_receipt(services, client, origin, receipt).await,

		| Edu::Typing(typing) if services.server.config.allow_incoming_typing =>
			handle_edu_typing(services, client, origin, typing).await,

		| Edu::DeviceListUpdate(content) =>
			handle_edu_device_list_update(services, client, origin, content).await,

		| Edu::DirectToDevice(content) =>
			handle_edu_direct_to_device(services, client, origin, content).await,

		| Edu::SigningKeyUpdate(content) =>
			handle_edu_signing_key_update(services, client, origin, content).await,

		| Edu::_Custom(ref _custom) => debug_warn!(?i, ?edu, "received custom/unknown EDU"),

		| _ => trace!(?i, ?edu, "skipped"),
	}
}

async fn handle_edu_presence(
	services: &Services,
	_client: &IpAddr,
	origin: &ServerName,
	presence: PresenceContent,
) {
	presence
		.push
		.into_iter()
		.stream()
		.for_each_concurrent(automatic_width(), |update| {
			handle_edu_presence_update(services, origin, update)
		})
		.await;
}

async fn handle_edu_presence_update(
	services: &Services,
	origin: &ServerName,
	update: PresenceUpdate,
) {
	if update.user_id.server_name() != origin {
		debug_warn!(
			%update.user_id, %origin,
			"received presence EDU for user not belonging to origin"
		);
		return;
	}

	services
		.presence
		.set_presence_from_federation(
			&update.user_id,
			&update.presence,
			update.currently_active,
			update.last_active_ago,
			update.status_msg.clone(),
		)
		.await
		.log_err()
		.ok();
}

async fn handle_edu_receipt(
	services: &Services,
	_client: &IpAddr,
	origin: &ServerName,
	receipt: ReceiptContent,
) {
	receipt
		.receipts
		.into_iter()
		.stream()
		.for_each_concurrent(automatic_width(), |(room_id, room_updates)| {
			handle_edu_receipt_room(services, origin, room_id, room_updates)
		})
		.await;
}

async fn handle_edu_receipt_room(
	services: &Services,
	origin: &ServerName,
	room_id: OwnedRoomId,
	room_updates: ReceiptMap,
) {
	if services
		.event_handler
		.acl_check(origin, &room_id)
		.await
		.is_err()
	{
		debug_warn!(
			%origin, %room_id,
			"received read receipt EDU from ACL'd server"
		);
		return;
	}

	let room_id = &room_id;
	room_updates
		.read
		.into_iter()
		.stream()
		.for_each_concurrent(automatic_width(), async |(user_id, user_updates)| {
			handle_edu_receipt_room_user(services, origin, room_id, &user_id, user_updates).await;
		})
		.await;
}

async fn handle_edu_receipt_room_user(
	services: &Services,
	origin: &ServerName,
	room_id: &RoomId,
	user_id: &UserId,
	user_updates: ReceiptData,
) {
	if user_id.server_name() != origin {
		debug_warn!(
			%user_id, %origin,
			"received read receipt EDU for user not belonging to origin"
		);
		return;
	}

	if !services
		.state_cache
		.server_in_room(origin, room_id)
		.await
	{
		debug_warn!(
			%user_id, %room_id, %origin,
			"received read receipt EDU from server who does not have a member in the room",
		);
		return;
	}

	let data = &user_updates.data;
	user_updates
		.event_ids
		.into_iter()
		.stream()
		.for_each_concurrent(automatic_width(), async |event_id| {
			let user_data = [(user_id.to_owned(), data.clone())];
			let receipts = [(ReceiptType::Read, BTreeMap::from(user_data))];
			let content = [(event_id.clone(), BTreeMap::from(receipts))];
			services
				.read_receipt
				.readreceipt_update(user_id, room_id, &ReceiptEvent {
					content: ReceiptEventContent(content.into()),
					room_id: room_id.to_owned(),
				})
				.await;
		})
		.await;
}

async fn handle_edu_typing(
	services: &Services,
	_client: &IpAddr,
	origin: &ServerName,
	typing: TypingContent,
) {
	if typing.user_id.server_name() != origin {
		debug_warn!(
			%typing.user_id, %origin,
			"received typing EDU for user not belonging to origin"
		);
		return;
	}

	if services
		.event_handler
		.acl_check(typing.user_id.server_name(), &typing.room_id)
		.await
		.is_err()
	{
		debug_warn!(
			%typing.user_id, %typing.room_id, %origin,
			"received typing EDU for ACL'd user's server"
		);
		return;
	}

	if !services
		.state_cache
		.is_joined(&typing.user_id, &typing.room_id)
		.await
	{
		debug_warn!(
			%typing.user_id, %typing.room_id, %origin,
			"received typing EDU for user not in room"
		);
		return;
	}

	if typing.typing {
		let secs = services.server.config.typing_federation_timeout_s;
		let timeout = millis_since_unix_epoch().saturating_add(secs.saturating_mul(1000));

		services
			.typing
			.typing_add(&typing.user_id, &typing.room_id, timeout)
			.await
			.log_err()
			.ok();
	} else {
		services
			.typing
			.typing_remove(&typing.user_id, &typing.room_id)
			.await
			.log_err()
			.ok();
	}
}

async fn handle_edu_device_list_update(
	services: &Services,
	_client: &IpAddr,
	origin: &ServerName,
	content: DeviceListUpdateContent,
) {
	let DeviceListUpdateContent { user_id, .. } = content;

	if user_id.server_name() != origin {
		debug_warn!(
			%user_id, %origin,
			"received device list update EDU for user not belonging to origin"
		);
		return;
	}

	services
		.users
		.mark_device_key_update(&user_id)
		.await;
}

async fn handle_edu_direct_to_device(
	services: &Services,
	_client: &IpAddr,
	origin: &ServerName,
	content: DirectDeviceContent,
) {
	let DirectDeviceContent {
		ref sender,
		ref ev_type,
		ref message_id,
		messages,
	} = content;

	if sender.server_name() != origin {
		debug_warn!(
			%sender, %origin,
			"received direct to device EDU for user not belonging to origin"
		);
		return;
	}

	// Check if this is a new transaction id
	if services
		.transaction_ids
		.existing_txnid(sender, None, message_id)
		.await
		.is_ok()
	{
		return;
	}

	let ev_type = ev_type.to_string();

	messages
		.into_iter()
		.stream()
		.broad_filter_map(async |(target_user_id, map)| {
			to_device_deliverable(services, &target_user_id)
				.await
				.then_some((target_user_id, map))
		})
		.for_each_concurrent(automatic_width(), |(target_user_id, map)| {
			handle_edu_direct_to_device_user(services, target_user_id, sender, &ev_type, map)
		})
		.await;

	// Save transaction id with empty data
	services
		.transaction_ids
		.add_txnid(sender, None, message_id, &[]);
}

/// A local account we store or forward to-device events for: one that is
/// active, or claimed by an appservice namespace so its puppet events reach the
/// bridge.
async fn to_device_deliverable(services: &Services, user_id: &UserId) -> bool {
	services.globals.user_is_local(user_id)
		&& (services.users.is_active(user_id).await
			|| services
				.appservice
				.is_interested_in_user(user_id)
				.await)
}

async fn handle_edu_direct_to_device_user<Event: Send + Sync>(
	services: &Services,
	target_user_id: OwnedUserId,
	sender: &UserId,
	ev_type: &str,
	map: BTreeMap<DeviceIdOrAllDevices, Raw<Event>>,
) {
	map.into_iter()
		.stream()
		.ready_filter_map(|(tid, raw)| {
			raw.deserialize_as()
				.map_err(|e| {
					err!(Request(InvalidParam(error!("To-Device event is invalid: {e}"))))
				})
				.ok()
				.map(|ev| (tid, ev))
		})
		.for_each_concurrent(automatic_width(), |(tid, ev)| {
			handle_edu_direct_to_device_event(services, &target_user_id, sender, tid, ev_type, ev)
		})
		.await;
}

async fn handle_edu_direct_to_device_event(
	services: &Services,
	target_user_id: &UserId,
	sender: &UserId,
	target_device_id_maybe: DeviceIdOrAllDevices,
	ev_type: &str,
	event: serde_json::Value,
) {
	match target_device_id_maybe {
		| DeviceIdOrAllDevices::DeviceId(ref target_device_id) => {
			let count = services.users.add_to_device_event(
				sender,
				target_user_id,
				target_device_id,
				ev_type,
				&event,
			);

			services
				.sending
				.send_to_device_appservices(
					sender,
					target_user_id,
					once((&**target_device_id, count)),
					ev_type,
					&event,
				)
				.await
				.log_err()
				.ok();
		},

		| DeviceIdOrAllDevices::AllDevices => {
			let interested = services
				.appservice
				.is_interested_in_user(target_user_id)
				.await;

			let deliveries: Deliveries = services
				.users
				.all_device_ids(target_user_id)
				.map(|target_device_id| {
					let count = services.users.add_to_device_event(
						sender,
						target_user_id,
						target_device_id,
						ev_type,
						&event,
					);

					(target_device_id, count)
				})
				.ready_filter_map(|(target_device_id, count)| {
					interested.then(|| (target_device_id.to_owned(), count))
				})
				.collect()
				.await;

			if !deliveries.is_empty() {
				services
					.sending
					.send_to_device_appservices(
						sender,
						target_user_id,
						deliveries
							.iter()
							.map(|(device_id, count)| (&**device_id, *count)),
						ev_type,
						&event,
					)
					.await
					.log_err()
					.ok();
			}
		},
	}
}

async fn handle_edu_signing_key_update(
	services: &Services,
	_client: &IpAddr,
	origin: &ServerName,
	content: SigningKeyUpdateContent,
) {
	let SigningKeyUpdateContent { user_id, master_key, self_signing_key } = content;

	if user_id.server_name() != origin {
		debug_warn!(
			%user_id, %origin,
			"received signing key update EDU from server that does not belong to user's server"
		);
		return;
	}

	services
		.users
		.add_cross_signing_keys(&user_id, &master_key, &self_signing_key, &None, true)
		.await
		.log_err()
		.ok();
}

#[cfg(test)]
mod tests {
	use ruma::{CanonicalJsonObject, OwnedEventId, event_id, room_id};
	use serde_json::json;

	use super::{Pdu, TxnPdus, already_sorted, prev_event_ids, sort_pdus};

	fn pdu(index: usize, id: &OwnedEventId, prev: &[&OwnedEventId]) -> (usize, Pdu) {
		let prev_events: Vec<&str> = prev.iter().map(|e| e.as_str()).collect();
		let value: CanonicalJsonObject =
			serde_json::from_value(json!({ "prev_events": prev_events }))
				.expect("valid canonical json");

		(index, (room_id!("!r:example.com").to_owned(), id.clone(), value))
	}

	fn ids() -> (OwnedEventId, OwnedEventId, OwnedEventId) {
		(
			event_id!("$a:example.com").to_owned(),
			event_id!("$b:example.com").to_owned(),
			event_id!("$c:example.com").to_owned(),
		)
	}

	fn order(pdus: &[(usize, Pdu)]) -> Vec<&str> {
		pdus.iter()
			.map(|(_, (_, id, _))| id.as_str())
			.collect()
	}

	#[test]
	fn sorted_when_parents_lead() {
		let (a, b, c) = ids();
		let pdus = [pdu(0, &a, &[]), pdu(1, &b, &[&a]), pdu(2, &c, &[&b])];

		assert!(already_sorted(&pdus));
	}

	#[test]
	fn unsorted_when_child_leads() {
		let (a, b, _c) = ids();
		let pdus = [pdu(0, &b, &[&a]), pdu(1, &a, &[])];

		assert!(!already_sorted(&pdus));
	}

	#[test]
	fn sorted_ignores_out_of_batch_references() {
		let (a, b, c) = ids();
		let pdus = [pdu(0, &b, &[&c]), pdu(1, &a, &[&c])];

		assert!(already_sorted(&pdus));
	}

	#[tokio::test]
	async fn sort_orders_parents_before_children() {
		let (a, b, c) = ids();
		let pdus: TxnPdus = [pdu(0, &c, &[&b]), pdu(1, &b, &[&a]), pdu(2, &a, &[])]
			.into_iter()
			.collect();

		let sorted = sort_pdus(pdus).await;

		assert_eq!(order(&sorted), ["$a:example.com", "$b:example.com", "$c:example.com"]);
	}

	#[tokio::test]
	async fn sort_is_noop_when_already_ordered() {
		let (a, b, c) = ids();
		let pdus: TxnPdus = [pdu(0, &a, &[]), pdu(1, &b, &[&a]), pdu(2, &c, &[&b])]
			.into_iter()
			.collect();

		let sorted = sort_pdus(pdus.clone()).await;

		assert_eq!(order(&sorted), order(&pdus));
	}

	#[tokio::test]
	async fn sort_preserves_duplicates() {
		let (a, b, _c) = ids();
		let pdus: TxnPdus = [pdu(0, &b, &[&a]), pdu(1, &a, &[]), pdu(2, &b, &[&a])]
			.into_iter()
			.collect();

		let sorted = sort_pdus(pdus).await;

		assert_eq!(sorted.len(), 3);
	}

	#[tokio::test]
	async fn sort_preserves_a_cycle() {
		let (a, b, _c) = ids();
		let pdus: TxnPdus = [pdu(0, &a, &[&b]), pdu(1, &b, &[&a])]
			.into_iter()
			.collect();

		let sorted = sort_pdus(pdus).await;

		assert_eq!(sorted.len(), 2);
	}

	#[test]
	fn prev_event_ids_reads_the_array() {
		let (a, b, _c) = ids();
		let (_, (_, _, value)) = pdu(0, &a, &[&b]);

		let prev: Vec<&str> = prev_event_ids(&value).collect();

		assert_eq!(prev, ["$b:example.com"]);
	}

	#[test]
	fn prev_event_ids_empty_when_absent() {
		let value = CanonicalJsonObject::new();

		assert_eq!(prev_event_ids(&value).count(), 0);
	}
}
