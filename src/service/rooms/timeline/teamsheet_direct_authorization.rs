use std::{
	collections::HashSet,
	fmt::Write,
	time::{Duration, SystemTime, UNIX_EPOCH},
};

use aws_lc_rs::hmac;
use futures::{TryStreamExt, future::try_join};
use reqwest::StatusCode;
use ruma::{
	OwnedUserId, RoomId, UserId,
	events::{
		TimelineEventType,
		room::member::{MembershipState, RoomMemberEventContent},
	},
};
use serde::{Deserialize, Serialize};
use tokio::time::timeout;
use tuwunel_core::{Err, Result, implement, warn};
use tuwunel_matrix::{event::Event, pdu::PduEvent};

use super::{
	Service,
	teamsheet_history::{Grant, MAX_PARTICIPANTS, current_grant},
};
use crate::client::read_response_capped;

const RESPONSE_LIMIT: usize = 4096;

// The acceptance callback includes the new member. Reserve that slot
// during both dispatch and membership authorization.
fn has_history_capacity(existing: usize) -> bool { existing < MAX_PARTICIPANTS }

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
enum DirectAction {
	HistoryDispatch,
	CreateRoom,
	Invite,
	Accept,
	Send,
	Continue,
}

#[derive(Debug)]
struct AuthorizationContext {
	action: DirectAction,
	subject: Option<OwnedUserId>,
	participants: Vec<OwnedUserId>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AuthorizationPayload<'a> {
	actor_matrix_user_id: &'a UserId,
	#[serde(skip_serializing_if = "Option::is_none")]
	subject_matrix_user_id: Option<&'a UserId>,
	participant_matrix_user_ids: &'a [OwnedUserId],
	action: DirectAction,
	room_id: &'a RoomId,
	correlation_id: &'a str,
	#[serde(flatten, skip_serializing_if = "Option::is_none")]
	grant: Option<&'a Grant>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AuthorizationResponse {
	allowed: bool,
	policy_version: Option<String>,
}

impl AuthorizationResponse {
	fn requires_history_state(&self, action: DirectAction) -> bool {
		matches!(action, DirectAction::Accept)
			&& self.policy_version.as_deref() == Some("event-history/v1")
	}
}

#[implement(Service)]
pub(super) async fn enforce_teamsheet_direct_authorization(&self, pdu: &PduEvent) -> Result {
	let config = &self.services.server.config;
	let callback = config.teamsheet_direct_authorization_url.as_ref();
	let secret = config
		.teamsheet_direct_authorization_secret
		.as_deref();

	if callback.is_none() || secret.is_none() {
		return if config.teamsheet_direct_authorization_required {
			Err!(Request(Forbidden("This operation is not permitted.")))
		} else {
			Ok(())
		};
	}

	let Some(context) = self.direct_authorization_context(pdu).await? else {
		return Ok(());
	};

	let grant = match context.action {
		| DirectAction::Invite | DirectAction::CreateRoom => context
			.subject
			.as_deref()
			.and_then(|target| current_grant(pdu.room_id(), pdu.sender(), target)),
		| _ => None,
	};
	self.authorize_context(pdu.room_id(), pdu.sender(), &context, grant.as_ref())
		.await
}

#[implement(Service)]
pub(super) async fn request_history_dispatch(
	&self,
	room_id: &RoomId,
	sender: &UserId,
	target: &UserId,
	grant: &Grant,
) -> Result {
	let participants = self.authorization_participants(room_id).await?;
	if !participants.contains(sender) || participants.contains(target) {
		return Err!(Request(Forbidden("This operation is not permitted.")));
	}
	let mut participants: Vec<_> = participants.into_iter().collect();
	participants.sort_unstable_by(|a, b| a.as_str().cmp(b.as_str()));
	let context = AuthorizationContext {
		action: DirectAction::HistoryDispatch,
		subject: Some(target.to_owned()),
		participants,
	};
	let authorize = self.authorize_context(room_id, sender, &context, Some(grant));
	self.history_invites
		.dispatch(room_id, sender, target, grant, &context.participants, authorize)
		.await
}

#[implement(Service)]
async fn authorize_context(
	&self,
	room_id: &RoomId,
	sender: &UserId,
	context: &AuthorizationContext,
	grant: Option<&Grant>,
) -> Result {
	if grant.is_some() {
		if !has_history_capacity(context.participants.len()) {
			return Err!(Request(Forbidden("This operation is not permitted.")));
		}
		let Some(target) = context.subject.as_deref() else {
			return Err!(Request(Forbidden("This operation is not permitted.")));
		};
		self.require_history_room(room_id, sender, target)
			.await?;
	}
	let config = &self.services.server.config;
	let (Some(callback), Some(secret)) = (
		config.teamsheet_direct_authorization_url.as_ref(),
		config
			.teamsheet_direct_authorization_secret
			.as_deref(),
	) else {
		return Err!(Request(Forbidden("This operation is not permitted.")));
	};
	let timestamp = SystemTime::now()
		.duration_since(UNIX_EPOCH)
		.map_or(0, |duration| duration.as_secs())
		.to_string();
	let nonce = random_uuid_v4();
	let payload = AuthorizationPayload {
		actor_matrix_user_id: sender,
		subject_matrix_user_id: context.subject.as_deref(),
		participant_matrix_user_ids: &context.participants,
		action: context.action,
		room_id,
		correlation_id: &nonce,
		grant,
	};
	let Some(approval) = request_authorization(
		&self.services.client.teamsheet_authorization,
		callback,
		secret,
		&timestamp,
		&nonce,
		&payload,
		Duration::from_millis(config.teamsheet_direct_authorization_timeout_ms),
	)
	.await
	else {
		warn!(
			%room_id,
			action = ?context.action,
			"TeamSheet direct authorization denied or unavailable"
		);
		return Err!(Request(Forbidden("This operation is not permitted.")));
	};

	// The callback checks eligibility, but room state may have changed since
	// the invitation. Recheck it under the join's state lock, even when the
	// inviter has left and there is no counterparty or grant.
	if approval.requires_history_state(context.action) {
		self.require_history_state(room_id).await?;
	}

	Ok(())
}

async fn request_authorization(
	client: &reqwest::Client,
	callback: &url::Url,
	secret: &str,
	timestamp: &str,
	nonce: &str,
	payload: &AuthorizationPayload<'_>,
	request_timeout: Duration,
) -> Option<AuthorizationResponse> {
	let body = serde_json::to_vec(payload).ok()?;
	let signature = hmac_signature(secret, timestamp, nonce, &body);
	let request = async {
		let response = client
			.post(callback.clone())
			.header("content-type", "application/json")
			.header("x-teamsheet-timestamp", timestamp)
			.header("x-teamsheet-nonce", nonce)
			.header("x-teamsheet-signature", signature)
			.body(body)
			.send()
			.await
			.ok()?;
		if response.status() != StatusCode::OK {
			return None;
		}
		let body = read_response_capped(response, RESPONSE_LIMIT)
			.await
			.ok()?;
		serde_json::from_slice::<AuthorizationResponse>(&body)
			.ok()
			.filter(|response| response.allowed)
	};

	timeout(request_timeout, request)
		.await
		.ok()
		.flatten()
}

#[implement(Service)]
async fn authorization_participants(&self, room_id: &RoomId) -> Result<HashSet<OwnedUserId>> {
	let (joined, invited) = try_join(
		self.services
			.state_cache
			.room_members_checked(room_id)
			.map_ok(ToOwned::to_owned)
			.try_collect::<Vec<_>>(),
		self.services
			.state_cache
			.room_members_invited_checked(room_id)
			.map_ok(ToOwned::to_owned)
			.try_collect::<Vec<_>>(),
	)
	.await?;
	let participants = joined
		.into_iter()
		.chain(invited)
		.collect::<HashSet<_>>();
	Ok(participants)
}

#[implement(Service)]
async fn direct_authorization_context(
	&self,
	pdu: &PduEvent,
) -> Result<Option<AuthorizationContext>> {
	if !self.services.globals.user_is_local(pdu.sender()) {
		return Ok(None);
	}

	let participants = self
		.authorization_participants(pdu.room_id())
		.await?;
	let sorted_participants = || {
		let mut values = participants.iter().cloned().collect::<Vec<_>>();
		values.sort_unstable_by(|left, right| left.as_str().cmp(right.as_str()));
		values
	};

	if *pdu.kind() == TimelineEventType::RoomMember {
		let content: RoomMemberEventContent = pdu.get_content()?;
		let Some(target) = pdu
			.state_key()
			.and_then(|state_key| UserId::parse(state_key).ok())
		else {
			return Err!(Request(Forbidden("This operation is not permitted.")));
		};

		return match content.membership {
			| MembershipState::Invite if target != pdu.sender() => {
				let action = if participants.len() <= 1 {
					DirectAction::CreateRoom
				} else {
					DirectAction::Invite
				};
				Ok(Some(AuthorizationContext {
					action,
					subject: Some(target),
					participants: sorted_participants(),
				}))
			},
			| MembershipState::Join if target == pdu.sender() => {
				let sole_invitee = participants.len() == 1
					&& participants.contains(&target)
					&& self
						.services
						.state_cache
						.try_is_invited(&target, pdu.room_id())
						.await?;
				Ok(self_join_context(&participants, target.as_ref(), sole_invitee))
			},
			| _ => Ok(None),
		};
	}

	let action = if matches!(
		pdu.kind(),
		TimelineEventType::RoomEncrypted | TimelineEventType::RoomMessage
	) {
		DirectAction::Send
	} else {
		DirectAction::Continue
	};

	Ok(room_context(&participants, pdu.sender(), action))
}

fn self_join_context(
	participants: &HashSet<OwnedUserId>,
	target: &UserId,
	sole_invitee: bool,
) -> Option<AuthorizationContext> {
	// The inviter may have left. The remaining invitation still requires
	// acceptance authorization, unlike a creator's initial self-join.
	if sole_invitee {
		return Some(AuthorizationContext {
			action: DirectAction::Accept,
			subject: None,
			participants: vec![target.to_owned()],
		});
	}
	let mut proposed = participants.clone();
	proposed.insert(target.to_owned());
	room_context(&proposed, target, DirectAction::Accept)
}

fn room_context(
	participants: &HashSet<OwnedUserId>,
	sender: &UserId,
	action: DirectAction,
) -> Option<AuthorizationContext> {
	if participants.len() < 2 || !participants.contains(sender) {
		return None;
	}
	let subject = (participants.len() == 2)
		.then(|| {
			participants
				.iter()
				.find(|participant| participant.as_str() != sender.as_str())
				.cloned()
		})
		.flatten();
	let mut participants = participants.iter().cloned().collect::<Vec<_>>();
	participants.sort_unstable_by(|left, right| left.as_str().cmp(right.as_str()));
	Some(AuthorizationContext { action, subject, participants })
}

fn hmac_signature(secret: &str, timestamp: &str, nonce: &str, body: &[u8]) -> String {
	let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
	let mut hmac = hmac::Context::with_key(&key);
	hmac.update(timestamp.as_bytes());
	hmac.update(b".");
	hmac.update(nonce.as_bytes());
	hmac.update(b".");
	hmac.update(body);
	format!("sha256={}", hex_lower(hmac.sign().as_ref()))
}

fn random_uuid_v4() -> String {
	let mut bytes = [0_u8; 16];
	rand::fill(&mut bytes);
	bytes[6] = (bytes[6] & 0x0F) | 0x40;
	bytes[8] = (bytes[8] & 0x3F) | 0x80;
	bytes
		.iter()
		.enumerate()
		.fold(String::with_capacity(36), |mut output, (index, byte)| {
			if matches!(index, 4 | 6 | 8 | 10) {
				output.push('-');
			}
			write!(&mut output, "{byte:02x}").expect("writing to String cannot fail");
			output
		})
}

fn hex_lower(bytes: &[u8]) -> String {
	bytes
		.iter()
		.fold(String::with_capacity(bytes.len().saturating_mul(2)), |mut output, byte| {
			write!(&mut output, "{byte:02x}").expect("writing to String cannot fail");
			output
		})
}

#[cfg(test)]
mod tests {
	use std::{collections::HashSet, time::Duration};

	use reqwest::redirect;
	use ruma::{OwnedUserId, owned_room_id, owned_user_id};
	use tokio::{
		io::{AsyncReadExt, AsyncWriteExt},
		net::TcpListener,
		time::sleep,
	};
	use url::Url;

	use super::{
		AuthorizationContext, AuthorizationPayload, AuthorizationResponse, DirectAction,
		hmac_signature, random_uuid_v4, request_authorization, room_context, self_join_context,
	};

	const SECRET: &str = "test-secret-with-at-least-32-characters";
	const TIMESTAMP: &str = "1786536000";
	const NONCE: &str = "63fdb10e-640d-4494-b3b8-87de52f13875";

	#[test]
	fn a_history_invitation_reserves_space_for_the_joiner() {
		assert!(super::has_history_capacity(49));
		assert!(!super::has_history_capacity(50));
	}

	#[test]
	fn exact_two_person_state_selects_the_authoritative_counterparty() {
		let participants: HashSet<OwnedUserId> =
			[owned_user_id!("@actor:example.org"), owned_user_id!("@subject:example.org")].into();
		let context = room_context(
			&participants,
			owned_user_id!("@actor:example.org").as_ref(),
			DirectAction::Send,
		)
		.expect("two-person room has a subject");

		assert_eq!(context.subject, Some(owned_user_id!("@subject:example.org")));
		assert_eq!(context.participants.len(), 2);
	}

	#[test]
	fn ambiguous_or_non_member_state_cannot_select_a_counterparty() {
		let actor = owned_user_id!("@actor:example.org");
		let subject = owned_user_id!("@subject:example.org");
		let third = owned_user_id!("@third:example.org");
		assert!(
			room_context(&[actor.clone()].into(), actor.as_ref(), DirectAction::Continue,)
				.is_none()
		);
		assert!(
			room_context(
				&[actor.clone(), subject, third].into(),
				actor.as_ref(),
				DirectAction::Continue,
			)
			.is_some_and(|context| context.subject.is_none() && context.participants.len() == 3)
		);
		assert!(
			room_context(
				&[owned_user_id!("@other:example.org"), owned_user_id!("@subject:example.org")]
					.into(),
				actor.as_ref(),
				DirectAction::Continue,
			)
			.is_none()
		);
	}

	#[test]
	fn a_self_join_is_authorized_against_the_complete_proposed_membership() {
		let existing = owned_user_id!("@member:example.org");
		let joining = owned_user_id!("@intruder:example.org");
		let existing_participants: HashSet<OwnedUserId> = [existing].into();
		let context = self_join_context(&existing_participants, joining.as_ref(), false)
			.expect("a join into an occupied room must be authorized");

		assert_eq!(context.subject, Some(owned_user_id!("@member:example.org")));
		assert_eq!(context.participants, vec![
			owned_user_id!("@intruder:example.org"),
			owned_user_id!("@member:example.org"),
		]);
	}

	#[test]
	fn a_sole_invitee_still_needs_acceptance_authorization() {
		let target = owned_user_id!("@member:example.org");
		assert!(self_join_context(&HashSet::new(), &target, false).is_none());
		let participants = [target.clone()].into();
		assert!(self_join_context(&participants, &target, false).is_none());
		let context = self_join_context(&participants, &target, true).expect("pending invite");
		assert!(matches!(context.action, DirectAction::Accept));
		assert!(context.subject.is_none());
		assert_eq!(context.participants, vec![target]);
	}

	#[test]
	fn signature_matches_the_teamsheet_callback_contract() {
		let signature = hmac_signature(
			SECRET,
			TIMESTAMP,
			NONCE,
			br#"{"actorMatrixUserId":"@actor:example.org","subjectMatrixUserId":"@subject:example.org","participantMatrixUserIds":["@actor:example.org","@subject:example.org"],"action":"send","roomId":"!direct:example.org","correlationId":"63fdb10e-640d-4494-b3b8-87de52f13875"}"#,
		);
		assert_eq!(
			signature,
			"sha256=d6969ebd4b77e8ca58fe351616ed2f386d10902d01b56fcb9bb846f4244ded20"
		);
	}

	#[test]
	fn nonce_is_a_lowercase_uuid_v4() {
		let nonce = random_uuid_v4();
		assert_eq!(nonce.len(), 36);
		assert_eq!(nonce.chars().nth(14), Some('4'));
		assert!(matches!(nonce.chars().nth(19), Some('8' | '9' | 'a' | 'b')));
		assert_eq!(
			nonce
				.chars()
				.filter(|character| *character == '-')
				.count(),
			4
		);
	}

	#[tokio::test]
	async fn a_changed_room_blocks_an_approved_join_until_policy_is_restored()
	-> tuwunel_core::Result {
		use ruma::{
			events::room::{
				encryption::RoomEncryptionEventContent,
				history_visibility::{HistoryVisibility, RoomHistoryVisibilityEventContent},
				member::MembershipState,
			},
			room_id, user_id,
		};
		use tuwunel_core::config::Figment;
		use tuwunel_matrix::pdu::PduBuilder;

		use crate::test_utils::{fixture, invite_only, membership};

		let callback = mock_response(
			200,
			r#"{"allowed":true,"policyVersion":"event-history/v1"}"#,
			Duration::ZERO,
			None,
		)
		.await;
		let config = Figment::new()
			.merge(("teamsheet_direct_authorization_url", callback.as_str()))
			.merge(("teamsheet_direct_authorization_secret", SECRET))
			.merge(("teamsheet_direct_authorization_required", true))
			.merge(("teamsheet_direct_authorization_insecure_local", true));
		let Some(fixture) = fixture(config).await? else { return Ok(()) };
		let services = &fixture.services;
		let room = room_id!("!history:localhost");
		let creator = user_id!("@creator:localhost");
		let member = user_id!("@member:localhost");
		let lock = services.state.mutex.lock(room).await;
		invite_only(services, room, creator, &lock).await?;
		let visibility =
			|value| PduBuilder::state("", &RoomHistoryVisibilityEventContent::new(value));
		let write = |pdu| {
			services
				.timeline
				.build_and_append_pdu(pdu, creator, room, &lock)
		};
		write(PduBuilder::state("", &RoomEncryptionEventContent::with_recommended_defaults()))
			.await?;
		write(visibility(HistoryVisibility::Shared)).await?;
		write(membership(member, MembershipState::Invite)).await?;
		write(visibility(HistoryVisibility::Joined)).await?;

		let join = || {
			services.timeline.build_and_append_pdu(
				membership(member, MembershipState::Join),
				member,
				room,
				&lock,
			)
		};
		let denied = join()
			.await
			.expect_err("changed room must refuse acceptance");
		assert_eq!(denied.status_code(), http::StatusCode::FORBIDDEN);
		assert!(
			services
				.state_cache
				.try_is_invited(member, room)
				.await?
		);
		assert!(!services.state_cache.is_joined(member, room).await);

		write(visibility(HistoryVisibility::Shared)).await?;
		join().await?;
		assert!(services.state_cache.is_joined(member, room).await);
		Ok(())
	}

	#[tokio::test]
	async fn enrolled_acceptance_requires_live_state_even_after_the_inviter_leaves() {
		let target = owned_user_id!("@member:example.org");
		let inviter = owned_user_id!("@inviter:example.org");
		for participants in
			[HashSet::from([target.clone(), inviter]), HashSet::from([target.clone()])]
		{
			let context =
				self_join_context(&participants, &target, participants.len() == 1).expect("join");
			let callback = mock_response(
				200,
				r#"{"allowed":true,"policyVersion":"event-history/v1"}"#,
				Duration::ZERO,
				None,
			)
			.await;
			let approval = authorize_action(callback, Duration::from_secs(1), &target, &context)
				.await
				.expect("approved accept");
			assert!(approval.requires_history_state(context.action));
			assert!(!approval.requires_history_state(DirectAction::Send));
		}
	}

	#[test]
	fn ordinary_acceptance_does_not_apply_the_history_room_policy() {
		for body in
			[r#"{"allowed":true}"#, r#"{"allowed":true,"policyVersion":"managed-room/v1"}"#]
		{
			let approval: AuthorizationResponse =
				serde_json::from_str(body).expect("ordinary approval");
			assert!(!approval.requires_history_state(DirectAction::Accept));
		}
	}

	#[tokio::test]
	async fn callback_allows_only_an_explicit_well_formed_allow_response() {
		let callback = mock_response(200, "{\"allowed\":true}", Duration::ZERO, None).await;
		assert!(authorize(callback, Duration::from_secs(1)).await);

		for (status, body) in [
			(200, "{\"allowed\":false}"),
			(200, r#"{"allowed":false,"policyVersion":"event-history/v1"}"#),
			(200, r#"{"allowed":true,"policyVersion":42}"#),
			(200, "{\"allowed\":\"yes\"}"),
			(401, "{\"allowed\":true}"),
			(503, "{\"allowed\":true}"),
		] {
			let callback = mock_response(status, body, Duration::ZERO, None).await;
			assert!(!authorize(callback, Duration::from_secs(1)).await);
		}
	}

	#[tokio::test]
	async fn callback_fails_closed_for_timeout_oversize_and_redirect() {
		let callback =
			mock_response(200, "{\"allowed\":true}", Duration::from_millis(100), None).await;
		assert!(!authorize(callback, Duration::from_millis(10)).await);

		let oversized = "x".repeat(super::RESPONSE_LIMIT + 1);
		let callback = mock_response(200, &oversized, Duration::ZERO, None).await;
		assert!(!authorize(callback, Duration::from_secs(1)).await);

		let allowed_target = mock_response(200, "{\"allowed\":true}", Duration::ZERO, None).await;
		let callback =
			mock_response(302, "", Duration::ZERO, Some(allowed_target.as_str())).await;
		assert!(!authorize(callback, Duration::from_secs(1)).await);
	}

	async fn authorize(callback: Url, request_timeout: Duration) -> bool {
		let actor = owned_user_id!("@actor:example.org");
		let subject = owned_user_id!("@subject:example.org");
		let context = AuthorizationContext {
			action: DirectAction::Send,
			subject: Some(subject.clone()),
			participants: vec![actor.clone(), subject],
		};
		authorize_action(callback, request_timeout, &actor, &context)
			.await
			.is_some()
	}

	async fn authorize_action(
		callback: Url,
		request_timeout: Duration,
		actor: &ruma::UserId,
		context: &AuthorizationContext,
	) -> Option<AuthorizationResponse> {
		let room = owned_room_id!("!direct:example.org");
		let payload = AuthorizationPayload {
			actor_matrix_user_id: actor,
			subject_matrix_user_id: context.subject.as_deref(),
			participant_matrix_user_ids: &context.participants,
			action: context.action,
			room_id: room.as_ref(),
			correlation_id: NONCE,
			grant: None,
		};
		let client = reqwest::Client::builder()
			.redirect(redirect::Policy::none())
			.build()
			.expect("test client builds");
		request_authorization(
			&client,
			&callback,
			SECRET,
			TIMESTAMP,
			NONCE,
			&payload,
			request_timeout,
		)
		.await
	}

	async fn mock_response(
		status: u16,
		body: &str,
		delay: Duration,
		location: Option<&str>,
	) -> Url {
		let listener = TcpListener::bind("127.0.0.1:0")
			.await
			.expect("test callback binds");
		let address = listener
			.local_addr()
			.expect("test callback has an address");
		let body = body.to_owned();
		let location = location.map(ToOwned::to_owned);
		tokio::spawn(async move {
			let reason = if status == 200 { "OK" } else { "Response" };
			let location = location
				.map(|value| format!("Location: {value}\r\n"))
				.unwrap_or_default();
			let response = format!(
				"HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nContent-Type: \
				 application/json\r\n{location}Connection: close\r\n\r\n{body}",
				body.len()
			);
			while let Ok((mut stream, _)) = listener.accept().await {
				let mut request = [0_u8; 4096];
				if let Ok(1..) = stream.read(&mut request).await {
					sleep(delay).await;
					// Timeout tests can close the client before the response.
					match stream.write_all(response.as_bytes()).await {
						| Ok(()) | Err(_) => {},
					}
				}
			}
		});
		Url::parse(&format!("http://{address}/")).expect("test callback URL parses")
	}
}
