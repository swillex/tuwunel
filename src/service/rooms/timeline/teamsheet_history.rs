//! Bind a successful TeamSheet dispatch to the next matching authenticated
//! invite. This short-lived handoff is local to one server. A restart, a
//! different replica, or any other invite path supplies no grant.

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

use super::Service;

const MAX_PENDING: usize = 4096;
const MAX_AGE: Duration = Duration::from_secs(30);

#[derive(Clone, Eq, Hash, PartialEq)]
struct Scope {
	room: OwnedRoomId,
	actor: OwnedUserId,
	device: OwnedDeviceId,
	target: OwnedUserId,
}

impl Scope {
	fn new(room: &RoomId, actor: &UserId, device: &DeviceId, target: &UserId) -> Self {
		Self {
			room: room.to_owned(),
			actor: actor.to_owned(),
			device: device.to_owned(),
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

#[derive(Default)]
pub(super) struct PendingInvites(Mutex<HashMap<Scope, (Instant, String)>>);

impl PendingInvites {
	fn remember(&self, scope: Scope, grant: String, now: Instant) -> bool {
		let Ok(mut entries) = self.0.lock() else { return false };
		entries.retain(|_, (until, _)| *until > now);
		if entries.len() >= MAX_PENDING || entries.contains_key(&scope) {
			return false;
		}
		entries.insert(scope, (now + MAX_AGE, grant));
		true
	}

	fn claim(&self, scope: Scope, now: Instant) -> Option<(Scope, String)> {
		let (until, grant) = self.0.lock().ok()?.remove(&scope)?;
		(until > now).then_some((scope, grant))
	}
}

tokio::task_local! {
	static INVITE: Option<(Scope, String)>;
}

pub(super) fn current_grant(room: &RoomId, actor: &UserId, target: &UserId) -> Option<Grant> {
	INVITE
		.try_with(|entry| {
			let (scope, grant) = entry.as_ref()?;
			(scope.room == room && scope.actor == actor && scope.target == target).then(|| {
				Grant {
					actor_device_id: scope.device.clone(),
					history_grant_id: grant.clone(),
				}
			})
		})
		.ok()
		.flatten()
}

/// Keep the binding local to the request and out of Matrix event JSON.
#[implement(Service)]
pub async fn with_history_invite(
	&self,
	room: &RoomId,
	actor: &UserId,
	device: Option<&DeviceId>,
	target: &UserId,
	invite: impl Future<Output = Result<()>> + Send,
) -> Result {
	let entry = device.and_then(|device| {
		self.history_invites
			.claim(Scope::new(room, actor, device, target), Instant::now())
	});
	INVITE.scope(entry, invite).await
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

	let scope = Scope::new(room, actor, device, target);
	let grant = Grant {
		actor_device_id: device.to_owned(),
		history_grant_id: grant_id.to_owned(),
	};
	let started = Instant::now();
	self.request_history_dispatch(room, actor, target, &grant)
		.await?;
	drop(lock);
	if started.elapsed() >= MAX_AGE
		|| !self
			.history_invites
			.remember(scope, grant.history_grant_id, started)
	{
		return Err!(Request(Forbidden("This operation is not permitted.")));
	}
	Ok(())
}

// Both history callbacks hold the current room state lock. Check explicit
// state each time, without the defaults used to display ordinary rooms.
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
	let visibility: RoomHistoryVisibilityEventContent = s
		.state_accessor
		.room_state_get_content(room, &StateEventType::RoomHistoryVisibility, "")
		.await?;
	let rules: RoomJoinRulesEventContent = s
		.state_accessor
		.room_state_get_content(room, &StateEventType::RoomJoinRules, "")
		.await?;
	if visibility.history_visibility != HistoryVisibility::Shared
		|| rules.join_rule != JoinRule::Invite
		|| s.state_accessor.get_room_encryption(room).await?
			!= EventEncryptionAlgorithm::MegolmV1AesSha2
	{
		return Err!(Request(Forbidden("This operation is not permitted.")));
	}
	Ok(())
}

#[cfg(test)]
mod tests {
	use std::time::Instant;

	use ruma::{OwnedDeviceId, owned_room_id, owned_user_id};

	use super::{INVITE, MAX_AGE, PendingInvites, Scope, current_grant};

	fn scope() -> Scope {
		Scope {
			room: owned_room_id!("!event:example.org"),
			actor: owned_user_id!("@actor:example.org"),
			device: OwnedDeviceId::from("PHONE"),
			target: owned_user_id!("@reader:example.org"),
		}
	}

	#[test]
	fn history_invites_are_exact_single_use_and_expire_on_restart_or_deadline() {
		let pending = PendingInvites::default();
		let now = Instant::now();
		let key = scope();
		assert!(pending.remember(key.clone(), "first".into(), now));
		assert!(!pending.remember(key.clone(), "second".into(), now));
		for wrong in [
			Scope {
				device: OwnedDeviceId::from("OTHER"),
				..scope()
			},
			Scope {
				room: owned_room_id!("!another:example.org"),
				..scope()
			},
			Scope {
				actor: owned_user_id!("@other:example.org"),
				..scope()
			},
			Scope {
				target: owned_user_id!("@other:example.org"),
				..scope()
			},
		] {
			assert!(pending.claim(wrong, now).is_none());
		}
		assert!(
			PendingInvites::default()
				.claim(key.clone(), now)
				.is_none()
		);
		assert_eq!(pending.claim(key.clone(), now).unwrap().1, "first");
		assert!(pending.claim(key.clone(), now).is_none());
		assert!(pending.remember(key.clone(), "next".into(), now));
		assert!(pending.claim(key, now + MAX_AGE).is_none());
	}

	#[tokio::test]
	async fn history_grant_stays_with_the_authenticated_invite_future() {
		let key = scope();
		let read = || current_grant(&key.room, &key.actor, &key.target);
		assert!(read().is_none());
		let granted = INVITE.scope(Some((scope(), "grant".into())), async {
			tokio::task::yield_now().await;
			let grant = read().expect("matching context");
			assert_eq!(grant.actor_device_id.as_str(), "PHONE");
			assert_eq!(grant.history_grant_id, "grant");
			assert!(current_grant(&key.room, &key.target, &key.actor).is_none());
			assert!(
				current_grant(&owned_room_id!("!other:example.org"), &key.actor, &key.target)
					.is_none()
			);
		});
		tokio::join!(granted, async {
			assert!(read().is_none());
		});
		assert!(read().is_none());
	}
}
