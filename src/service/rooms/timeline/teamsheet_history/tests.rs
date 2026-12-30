use std::{future::pending, time::Instant};

use futures::FutureExt;
use ruma::{
	EventEncryptionAlgorithm::{MegolmV1AesSha2, OlmV1Curve25519AesSha2},
	OwnedUserId, UserId, device_id,
	events::room::{history_visibility::HistoryVisibility, join_rules::JoinRule},
	owned_room_id, owned_user_id, user_id,
};
use tuwunel_core::{Err, Result};

use super::{
	Grant, MAX_AGE, MAX_PENDING, PendingInvites, Recipient, RoomMutexMap, check_history_state,
	current_grant,
};

fn reader() -> Recipient {
	Recipient {
		room: owned_room_id!("!event:example.org"),
		target: owned_user_id!("@reader:example.org"),
	}
}

fn other() -> Recipient {
	Recipient {
		target: owned_user_id!("@other:example.org"),
		..reader()
	}
}

fn actor() -> &'static UserId { user_id!("@actor:example.org") }

fn grant(id: &str) -> Grant {
	Grant {
		actor_device_id: device_id!("PHONE").to_owned(),
		history_grant_id: id.to_owned(),
	}
}

fn participants(count: usize) -> Vec<OwnedUserId> {
	(0..count)
		.map(|i| UserId::parse(format!("@member{i}:example.org")).unwrap())
		.collect()
}

async fn approve(
	pending: &PendingInvites,
	key: &Recipient,
	id: &str,
	members: &[OwnedUserId],
) -> Result {
	pending
		.dispatch(&key.room, actor(), &key.target, &grant(id), members, async { Ok(()) })
		.await
}

#[test]
fn live_room_policy_requires_all_three_settings() {
	use HistoryVisibility::{Joined, Shared, WorldReadable};
	use JoinRule::{Invite, Public};

	check_history_state(&Shared, &Invite, &MegolmV1AesSha2).unwrap();
	assert!(check_history_state(&Joined, &Invite, &MegolmV1AesSha2).is_err());
	assert!(check_history_state(&WorldReadable, &Invite, &MegolmV1AesSha2).is_err());
	assert!(check_history_state(&Shared, &Public, &MegolmV1AesSha2).is_err());
	assert!(check_history_state(&Shared, &Invite, &OlmV1Curve25519AesSha2).is_err());
}

#[tokio::test]
async fn history_invites_are_exact_single_use_and_expire_on_restart_or_deadline() {
	let slots = PendingInvites::default();
	let key = reader();
	let phone = device_id!("PHONE");
	approve(&slots, &key, "first", &[]).await.unwrap();
	let now = Instant::now();
	let another_room = Recipient {
		room: owned_room_id!("!another:example.org"),
		..reader()
	};
	for (recipient, sender, device) in [
		(reader(), actor(), device_id!("OTHER")),
		(another_room, actor(), phone),
		(reader(), user_id!("@other:example.org"), phone),
		(other(), actor(), phone),
	] {
		assert!(
			slots
				.claim(&recipient, sender, device, now)
				.is_none()
		);
	}
	assert!(
		PendingInvites::default()
			.claim(&key, actor(), phone, now)
			.is_none()
	);
	assert_eq!(
		slots
			.claim(&key, actor(), phone, now)
			.unwrap()
			.1
			.grant
			.history_grant_id,
		"first"
	);
	assert!(slots.claim(&key, actor(), phone, now).is_none());
	approve(&slots, &key, "next", &[]).await.unwrap();
	assert!(
		slots
			.claim(&key, actor(), phone, Instant::now() + MAX_AGE)
			.is_none()
	);
}

#[tokio::test]
async fn last_place_is_reserved_before_dispatch_until_membership_finishes() {
	let rooms = RoomMutexMap::new();
	let slots = PendingInvites::default();
	let members = participants(49);
	let key = reader();
	let second = other();
	let blocked = async || {
		let result = slots
			.dispatch(&second.room, actor(), &second.target, &grant("B"), &members, async {
				panic!("overbooking must be refused before consuming the authority grant")
			})
			.await;
		assert!(result.is_err());
	};
	slots
		.dispatch(&key.room, actor(), &key.target, &grant("A"), &members, async {
			blocked().await;
			Ok(())
		})
		.await
		.unwrap();
	blocked().await;
	slots
		.with_invite(&rooms, key.clone(), actor(), Some(device_id!("PHONE")), |bound| {
			assert!(bound);
			async {
				tokio::task::yield_now().await;
				blocked().await;
				assert!(
					approve(&slots, &key, "replacement", &members)
						.await
						.is_err()
				);
				Ok(())
			}
		})
		.await
		.unwrap();
	assert!(
		approve(&slots, &second, "B", &participants(50))
			.await
			.is_err()
	);
	approve(&slots, &second, "B", &members)
		.await
		.unwrap();
}

#[tokio::test]
async fn seats_are_per_room_and_distinct_from_committed_participants() {
	let slots = PendingInvites::default();
	let mut members = participants(48);
	approve(&slots, &reader(), "first", &members)
		.await
		.unwrap();
	members.push(reader().target);
	approve(&slots, &other(), "second", &members)
		.await
		.unwrap();
	let elsewhere = Recipient {
		room: owned_room_id!("!another:example.org"),
		..reader()
	};
	approve(&slots, &elsewhere, "third", &participants(49))
		.await
		.unwrap();
	assert!(
		slots
			.reserve(
				Recipient {
					target: owned_user_id!("@third:example.org"),
					..reader()
				},
				&grant("renew"),
				&participants(49),
				Instant::now() + MAX_AGE
			)
			.is_some()
	);
}

#[tokio::test]
async fn only_a_fresh_approved_grant_can_replace_an_abandoned_dispatch() {
	let slots = PendingInvites::default();
	let key = reader();
	let members = participants(49);
	// The API's deadline starts at issuance, before the local handoff.
	// A replacement may therefore be approved while A is still cached.
	approve(&slots, &key, "A", &members)
		.await
		.unwrap();
	assert!(
		approve(&slots, &key, "A", &members)
			.await
			.is_err()
	);
	approve(&slots, &key, "B", &members)
		.await
		.unwrap();
	let denied = slots
		.dispatch(&key.room, actor(), &key.target, &grant("A"), &members, async {
			Err!(Request(Forbidden("stale")))
		})
		.await;
	assert!(denied.is_err());
	let (_, binding) = slots
		.claim(&key, actor(), device_id!("PHONE"), Instant::now())
		.unwrap();
	assert_eq!(binding.grant.history_grant_id, "B");
}

#[tokio::test]
async fn matching_invite_waits_for_a_stale_renewal_to_be_denied() {
	let slots = PendingInvites::default();
	let rooms = RoomMutexMap::new();
	let key = reader();
	approve(&slots, &key, "approved", &[])
		.await
		.unwrap();

	let lock = rooms.lock(&*key.room).await;
	let (deny, denied) = tokio::sync::oneshot::channel();
	let stale = grant("stale");
	let mut replacement =
		std::pin::pin!(slots.dispatch(&key.room, actor(), &key.target, &stale, &[], async {
			denied.await.unwrap();
			Err!(Request(Forbidden("denied")))
		}));
	assert!(futures::poll!(&mut replacement).is_pending());

	let mut invite = std::pin::pin!(slots.with_invite(
		&rooms,
		key.clone(),
		actor(),
		Some(device_id!("PHONE")),
		|bound| {
			assert!(bound);
			async {
				// The membership path needs its own state lock.
				let _lock = rooms
					.try_lock(&*key.room)
					.expect("claim released state");
				let grant = current_grant(&key.room, actor(), &key.target).unwrap();
				assert_eq!(grant.history_grant_id, "approved");
				Ok(())
			}
		}
	));
	assert!(futures::poll!(&mut invite).is_pending());
	deny.send(()).unwrap();
	assert!(replacement.await.is_err());
	drop(lock);
	invite.await.unwrap();
}

#[tokio::test]
async fn cancelled_dispatch_restores_previous_binding_and_cancelled_invite_consumes_it() {
	let rooms = RoomMutexMap::new();
	let slots = PendingInvites::default();
	let key = reader();
	let members = participants(49);
	let phone = device_id!("PHONE");
	approve(&slots, &key, "original", &members)
		.await
		.unwrap();
	assert!(
		slots
			.dispatch(&key.room, actor(), &key.target, &grant("renew"), &members, pending())
			.now_or_never()
			.is_none()
	);
	let invite = slots.with_invite(&rooms, key.clone(), actor(), Some(phone), |bound| {
		assert!(bound);
		pending()
	});
	assert!(invite.now_or_never().is_none());
	assert!(
		slots
			.claim(&key, actor(), phone, Instant::now())
			.is_none()
	);
	approve(&slots, &other(), "next", &members)
		.await
		.unwrap();
}

#[tokio::test]
async fn full_handoff_store_refuses_before_callback_but_allows_renewal() {
	let slots = PendingInvites::default();
	approve(&slots, &reader(), "old", &[])
		.await
		.unwrap();
	for target in participants(MAX_PENDING - 1) {
		slots.0.lock().unwrap().insert(
			Recipient {
				room: owned_room_id!("!elsewhere:example.org"),
				target,
			},
			None,
		);
	}
	let next = other();
	let result = slots
		.dispatch(&next.room, actor(), &next.target, &grant("new"), &[], async {
			panic!("no free cache entry")
		})
		.await;
	assert!(result.is_err());
	approve(&slots, &reader(), "renewal", &[])
		.await
		.unwrap();
}

#[tokio::test]
async fn history_grant_stays_with_the_authenticated_invite_future() {
	let rooms = RoomMutexMap::new();
	let slots = PendingInvites::default();
	let key = reader();
	let read = || current_grant(&key.room, actor(), &key.target);
	approve(&slots, &key, "grant", &[]).await.unwrap();
	slots
		.with_invite(&rooms, key.clone(), actor(), None, async |bound| {
			assert!(!bound);
			assert!(read().is_none());
			Ok(())
		})
		.await
		.unwrap();
	let granted = slots.with_invite(
		&rooms,
		key.clone(),
		actor(),
		Some(device_id!("PHONE")),
		async |bound| {
			assert!(bound);
			tokio::task::yield_now().await;
			let grant = read().expect("matching context");
			assert_eq!(grant.actor_device_id.as_str(), "PHONE");
			assert_eq!(grant.history_grant_id, "grant");
			assert!(current_grant(&reader().room, &reader().target, actor()).is_none());
			assert!(
				current_grant(&owned_room_id!("!other:example.org"), actor(), &reader().target)
					.is_none()
			);
			Ok(())
		},
	);
	let (result, ()) = tokio::join!(granted, async {
		assert!(read().is_none());
	});
	result.unwrap();
	assert!(read().is_none());
}
