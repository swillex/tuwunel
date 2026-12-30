//! Bind a successful TeamSheet dispatch to the next matching authenticated
//! invite. A restart, a different replica, or another invite path supplies no
//! grant. The authority enforces the original grant deadline at membership.

#[cfg(test)]
mod tests;

use std::{
	collections::HashMap,
	sync::Mutex,
	time::{Duration, Instant},
};

use ruma::{
	DeviceId, EventEncryptionAlgorithm, OwnedDeviceId, OwnedRoomId, OwnedUserId, RoomId, UserId,
	events::{
		StateEventType,
		invite_permission_config::InvitePermission,
		room::{
			history_visibility::{HistoryVisibility, RoomHistoryVisibilityEventContent},
			join_rules::{JoinRule, RoomJoinRulesEventContent},
		},
	},
};
use serde::Serialize;
use tuwunel_core::{Err, Result, implement};

use super::{RoomMutexMap, Service};

const MAX_PENDING: usize = 4096;
const MAX_AGE: Duration = Duration::from_secs(30);
pub(super) const MAX_PARTICIPANTS: usize = 50;

// The authority issues one grant per room and recipient. A renewed grant
// can belong to a different moderator or device but occupies the same slot.
#[derive(Clone, Eq, Hash, PartialEq)]
struct Recipient {
	room: OwnedRoomId,
	target: OwnedUserId,
}

impl Recipient {
	fn new(room: &RoomId, target: &UserId) -> Self {
		Self {
			room: room.to_owned(),
			target: target.to_owned(),
		}
	}
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Grant {
	pub(super) actor_device_id: OwnedDeviceId,
	pub(super) history_grant_id: String,
}

struct Handoff {
	actor: OwnedUserId,
	grant: Grant,
	until: Instant,
}

// A present key with no handoff is held exclusively by a dispatch or a
// membership write. Only idle handoffs expire during a sweep.
#[derive(Default)]
pub(super) struct PendingInvites(Mutex<HashMap<Recipient, Option<Handoff>>>);

struct Reservation<'a> {
	pending: &'a PendingInvites,
	recipient: Recipient,
	on_release: Option<Handoff>,
}

// Never hold the map mutex over an await. Cancellation restores the previous
// handoff during authorization and consumes it during membership.
impl Drop for Reservation<'_> {
	fn drop(&mut self) {
		let Ok(mut slots) = self.pending.0.lock() else { return };
		if let Some(handoff) = self.on_release.take() {
			slots.insert(self.recipient.clone(), Some(handoff));
		} else {
			slots.remove(&self.recipient);
		}
	}
}

impl PendingInvites {
	fn reserve(
		&self,
		recipient: Recipient,
		grant: &Grant,
		participants: &[OwnedUserId],
		now: Instant,
	) -> Option<Reservation<'_>> {
		let mut slots = self.0.lock().ok()?;
		slots.retain(|_, slot| slot.as_ref().is_none_or(|h| h.until > now));
		match slots.get(&recipient) {
			| Some(None) => return None,
			| Some(Some(old)) if old.grant.history_grant_id == grant.history_grant_id =>
				return None,
			| None if slots.len() >= MAX_PENDING => return None,
			| _ => {},
		}

		// Count distinct pending recipients, including claimed invites waiting
		// for the room lock. A committed invite may already be in participants.
		let others = slots
			.keys()
			.filter(|key| {
				key.room == recipient.room
					&& key.target != recipient.target
					&& !participants.contains(&key.target)
			})
			.count();
		if participants.len().saturating_add(others) >= MAX_PARTICIPANTS {
			return None;
		}
		let on_release = slots.insert(recipient.clone(), None).flatten();
		Some(Reservation { pending: self, recipient, on_release })
	}

	// The caller holds the room state lock from the participant read through
	// publication. Reserve before polling the one-shot authority callback.
	pub(super) async fn dispatch(
		&self,
		room: &RoomId,
		actor: &UserId,
		target: &UserId,
		grant: &Grant,
		participants: &[OwnedUserId],
		authorize: impl Future<Output = Result> + Send,
	) -> Result {
		let now = Instant::now();
		let Some(mut slot) = self.reserve(Recipient::new(room, target), grant, participants, now)
		else {
			return Err!(Request(Forbidden("This operation is not permitted.")));
		};
		let Some(until) = now.checked_add(MAX_AGE) else {
			return Err!(Request(Forbidden("This operation is not permitted.")));
		};
		authorize.await?;
		if Instant::now() >= until {
			return Err!(Request(Forbidden("This operation is not permitted.")));
		}
		slot.on_release = Some(Handoff {
			actor: actor.to_owned(),
			grant: grant.clone(),
			until,
		});
		Ok(())
	}

	fn claim(
		&self,
		recipient: &Recipient,
		actor: &UserId,
		device: &DeviceId,
		now: Instant,
	) -> Option<(Reservation<'_>, Handoff)> {
		let mut slots = self.0.lock().ok()?;
		let slot = slots.get_mut(recipient)?;
		let binding = slot.as_ref()?;
		if binding.until <= now
			|| binding.actor != actor
			|| binding.grant.actor_device_id != device
		{
			return None;
		}
		let binding = slot.take()?;
		let hold = Reservation {
			pending: self,
			recipient: recipient.clone(),
			on_release: None,
		};
		Some((hold, binding))
	}

	async fn with_invite<F>(
		&self,
		rooms: &RoomMutexMap,
		recipient: Recipient,
		actor: &UserId,
		device: Option<&DeviceId>,
		invite: impl FnOnce(bool) -> F + Send,
	) -> Result
	where
		F: Future<Output = Result> + Send,
	{
		// Wait for an overlapping dispatch to publish its approval or restore
		// the previous binding on denial. Membership takes this lock again.
		let claim = if let Some(device) = device {
			let _lock = rooms.lock(&*recipient.room).await;
			self.claim(&recipient, actor, device, Instant::now())
		} else {
			None
		};
		let Some((_hold, binding)) = claim else {
			return INVITE.scope(None, invite(false)).await;
		};
		INVITE
			.scope(Some((recipient, binding)), invite(true))
			.await
	}
}

tokio::task_local! {
	static INVITE: Option<(Recipient, Handoff)>;
}

pub(super) fn current_grant(room: &RoomId, actor: &UserId, target: &UserId) -> Option<Grant> {
	INVITE
		.try_with(|entry| {
			let (recipient, binding) = entry.as_ref()?;
			(recipient.room == room && binding.actor == actor && recipient.target == target)
				.then(|| binding.grant.clone())
		})
		.ok()
		.flatten()
}

/// Keep the binding local to the request and out of Matrix event JSON.
#[implement(Service)]
pub async fn with_history_invite<Invite, F>(
	&self,
	room: &RoomId,
	actor: &UserId,
	device: Option<&DeviceId>,
	target: &UserId,
	invite: Invite,
) -> Result
where
	Invite: FnOnce(bool) -> F + Send,
	F: Future<Output = Result> + Send,
{
	self.history_invites
		.with_invite(
			&self.services.state.mutex,
			Recipient::new(room, target),
			actor,
			device,
			invite,
		)
		.await
}

/// Verify current room state and ask the configured TeamSheet authority
/// before the client starts the SDK's history-sharing invite operation.
#[implement(Service)]
pub async fn authorize_history_dispatch(
	&self,
	room: &RoomId,
	actor: &UserId,
	device: &DeviceId,
	target: &UserId,
	grant_id: &str,
) -> Result {
	let s = &self.services;
	if !s
		.server
		.config
		.teamsheet_direct_authorization_required
		|| !s.globals.user_is_local(actor)
		|| !s.globals.user_is_local(target)
		|| actor == target
		|| device.as_str().is_empty()
		|| !s.state_cache.is_joined(actor, room).await
	{
		return Err!(Request(Forbidden("This operation is not permitted.")));
	}
	s.antispam
		.user_may_invite(actor, target, room)
		.await?;

	let lock = s.state.mutex.lock(room).await;
	if !s
		.state_accessor
		.user_can_invite(room, actor, target, &lock)
		.await
	{
		return Err!(Request(Forbidden("This operation is not permitted.")));
	}

	let grant = Grant {
		actor_device_id: device.to_owned(),
		history_grant_id: grant_id.to_owned(),
	};
	self.request_history_dispatch(room, actor, target, &grant)
		.await
}

#[implement(Service)]
pub(super) async fn require_history_room(
	&self,
	room: &RoomId,
	actor: &UserId,
	target: &UserId,
) -> Result {
	let s = &self.services;
	// A silently ignored invitation would never appear in the recipient's sync.
	if s.users.invite_permission(actor, target).await != InvitePermission::Allow
		|| s.users.user_is_ignored(target, actor).await
	{
		return Err!(Request(Forbidden("This operation is not permitted.")));
	}
	self.require_history_state(room).await
}

// Dispatch, invitation and acceptance each hold the state lock. Require
// explicit live state without falling back to room display defaults.
#[implement(Service)]
pub(super) async fn require_history_state(&self, room: &RoomId) -> Result {
	let s = &self.services;
	let visibility: RoomHistoryVisibilityEventContent = s
		.state_accessor
		.room_state_get_content(room, &StateEventType::RoomHistoryVisibility, "")
		.await?;
	let rules: RoomJoinRulesEventContent = s
		.state_accessor
		.room_state_get_content(room, &StateEventType::RoomJoinRules, "")
		.await?;
	let algorithm = s.state_accessor.get_room_encryption(room).await?;
	check_history_state(&visibility.history_visibility, &rules.join_rule, &algorithm)
}

fn check_history_state(
	visibility: &HistoryVisibility,
	rule: &JoinRule,
	algorithm: &EventEncryptionAlgorithm,
) -> Result {
	if *visibility != HistoryVisibility::Shared
		|| *rule != JoinRule::Invite
		|| *algorithm != EventEncryptionAlgorithm::MegolmV1AesSha2
	{
		return Err!(Request(Forbidden("This operation is not permitted.")));
	}
	Ok(())
}
