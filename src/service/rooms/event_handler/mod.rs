mod acl_check;
mod backoff;
mod fetch_auth;
mod fetch_prev;
mod fetch_state;
mod handle_incoming_pdu;
mod handle_outlier_pdu;
mod handle_prev_pdu;
pub mod ingest;
mod outlier_state;
mod parse_incoming_pdu;
mod policy_server;
mod resolve_state;
mod state_at_incoming;
mod state_local_build;
mod upgrade_outlier_pdu;

use std::{
	fmt::Write,
	mem::take,
	num::NonZeroUsize,
	sync::{Arc, Mutex},
	time::Duration,
};

use async_trait::async_trait;
use ruma::{EventId, OwnedRoomId, RoomVersionId, events::AnyStrippedStateEvent, serde::Raw};
use tokio::{task::JoinSet, time::timeout};
use tuwunel_core::{Result, implement, matrix::PduEvent, utils::MutexMap};
use tuwunel_database::Map;

pub use self::{policy_server::PolicyCheck, state_local_build::LocalBuildReport};

pub struct Service {
	pub mutex_federation: RoomMutexMap,
	ingests: Mutex<JoinSet<()>>,
	services: Arc<crate::services::OnceServices>,
	db: Data,
}

struct Data {
	eventid_backoff: Arc<Map>,
	eventid_policysigstate: Arc<Map>,
	eventid_resolvedstate: Arc<Map>,
}

type RoomMutexMap = MutexMap<OwnedRoomId, ()>;

// Distinct candidate servers tried per fetch, not retries per server.
const EVENT_FETCH_ATTEMPT_LIMIT: NonZeroUsize = NonZeroUsize::new(3).unwrap();

/// How long interrupt waits for in-flight ingest tasks before aborting them.
/// Zeroed for an in-place restart, which spends its watchdog budget on the
/// exec instead.
const INGEST_SHUTDOWN_GRACE: Duration = Duration::from_secs(15);

#[async_trait]
impl crate::Service for Service {
	fn build(args: &crate::Args<'_>) -> Result<Arc<Self>> {
		Ok(Arc::new(Self {
			mutex_federation: RoomMutexMap::new(),
			ingests: Mutex::new(JoinSet::new()),
			services: args.services.clone(),
			db: Data {
				eventid_backoff: args.db["eventid_backoff"].clone(),
				eventid_policysigstate: args.db["eventid_policysigstate"].clone(),
				eventid_resolvedstate: args.db["eventid_resolvedstate"].clone(),
			},
		}))
	}

	async fn interrupt(&self) {
		let mut ingests = take(&mut *self.ingests.lock().expect("ingest set poisoned"));

		// The grace preserves the pre-detach shutdown window in which an
		// in-flight PDU could still complete; stragglers abort in place.
		let grace = if self.services.server.is_restarting() {
			Duration::ZERO
		} else {
			INGEST_SHUTDOWN_GRACE
		};

		let drain = async { while ingests.join_next().await.is_some() {} };

		if timeout(grace, drain).await.is_err() {
			ingests.shutdown().await;
		}
	}

	async fn memory_usage(&self, out: &mut (dyn Write + Send)) -> Result {
		let mutex_federation = self.mutex_federation.len();
		writeln!(out, "- federation_mutex: {mutex_federation}")?;

		Ok(())
	}

	async fn clear_cache(&self) {
		self.db.eventid_backoff.clear().await;
		self.db.eventid_resolvedstate.clear().await;
	}

	fn name(&self) -> &str { crate::service::make_name(std::module_path!()) }
}

#[implement(Service)]
#[tracing::instrument(
	name = "exists",
	level = "trace",
	ret(level = "trace"),
	skip_all,
	fields(%event_id)
)]
async fn event_exists(&self, event_id: &EventId) -> bool {
	self.services.timeline.pdu_exists(event_id).await
}

#[implement(Service)]
#[tracing::instrument(
	name = "fetch",
	level = "trace",
	skip_all,
	fields(%event_id)
)]
async fn event_fetch(&self, event_id: &EventId) -> Result<PduEvent> {
	self.services.timeline.get_pdu(event_id).await
}

/// Extract a room's version from the create event in a stripped-state list (as
/// stored for an out-of-band invite or knock).
fn room_version_of(stripped: &[Raw<AnyStrippedStateEvent>]) -> Option<RoomVersionId> {
	stripped
		.iter()
		.find_map(|event| match event.deserialize() {
			| Ok(AnyStrippedStateEvent::RoomCreate(create)) => Some(create.content.room_version),
			| _ => None,
		})
}
