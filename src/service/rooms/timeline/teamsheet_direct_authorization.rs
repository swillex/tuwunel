use std::{
	collections::HashSet,
	fmt::Write,
	time::{Duration, SystemTime, UNIX_EPOCH},
};

use aws_lc_rs::hmac;
use futures::{TryStreamExt, future::try_join};
use reqwest::StatusCode;
use ruma::{
	OwnedUserId, UserId,
	events::{
		TimelineEventType,
		room::member::{MembershipState, RoomMemberEventContent},
	},
};
use serde::{Deserialize, Serialize};
use tokio::time::timeout;
use tuwunel_core::{Err, Result, implement, warn};
use tuwunel_matrix::{event::Event, pdu::PduEvent};

use super::Service;
use crate::client::read_response_capped;

const RESPONSE_LIMIT: usize = 4096;

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
enum DirectAction {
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
	room_id: &'a ruma::RoomId,
	correlation_id: &'a str,
}

#[derive(Deserialize)]
struct AuthorizationResponse {
	allowed: bool,
}

#[implement(Service)]
pub(super) async fn enforce_teamsheet_direct_authorization(&self, pdu: &PduEvent) -> Result {
	let config = &self.services.server.config;
	let callback = config.teamsheet_direct_authorization_url.as_ref();
	let secret = config
		.teamsheet_direct_authorization_secret
		.as_deref();

	let (Some(callback), Some(secret)) = (callback, secret) else {
		return if config.teamsheet_direct_authorization_required {
			Err!(Request(Forbidden("This operation is not permitted.")))
		} else {
			Ok(())
		};
	};

	let Some(context) = self.direct_authorization_context(pdu).await? else {
		return Ok(());
	};

	let timestamp = SystemTime::now()
		.duration_since(UNIX_EPOCH)
		.map_or(0, |duration| duration.as_secs())
		.to_string();
	let nonce = random_uuid_v4();
	let payload = AuthorizationPayload {
		actor_matrix_user_id: pdu.sender(),
		subject_matrix_user_id: context.subject.as_deref(),
		participant_matrix_user_ids: &context.participants,
		action: context.action,
		room_id: pdu.room_id(),
		correlation_id: &nonce,
	};
	let allowed = request_authorization(
		&self.services.client.teamsheet_authorization,
		callback,
		secret,
		&timestamp,
		&nonce,
		&payload,
		Duration::from_millis(config.teamsheet_direct_authorization_timeout_ms),
	)
	.await;

	if !allowed {
		warn!(
			room_id = %pdu.room_id(),
			action = ?context.action,
			"TeamSheet direct authorization denied or unavailable"
		);
		return Err!(Request(Forbidden("This operation is not permitted.")));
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
) -> bool {
	let Ok(body) = serde_json::to_vec(payload) else {
		return false;
	};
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
			.map(|response| response.allowed)
	};

	timeout(request_timeout, request)
		.await
		.ok()
		.flatten()
		.unwrap_or(false)
}

#[implement(Service)]
async fn direct_authorization_context(
	&self,
	pdu: &PduEvent,
) -> Result<Option<AuthorizationContext>> {
	if !self.services.globals.user_is_local(pdu.sender()) {
		return Ok(None);
	}

	let (joined, invited) = try_join(
		self.services
			.state_cache
			.room_members_checked(pdu.room_id())
			.map_ok(ToOwned::to_owned)
			.try_collect::<Vec<_>>(),
		self.services
			.state_cache
			.room_members_invited_checked(pdu.room_id())
			.map_ok(ToOwned::to_owned)
			.try_collect::<Vec<_>>(),
	)
	.await?;
	let participants = joined
		.into_iter()
		.chain(invited)
		.collect::<HashSet<_>>();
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
				Ok(self_join_context(&participants, target.as_ref()))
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
) -> Option<AuthorizationContext> {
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
		AuthorizationPayload, DirectAction, hmac_signature, random_uuid_v4,
		request_authorization, room_context, self_join_context,
	};

	const SECRET: &str = "test-secret-with-at-least-32-characters";
	const TIMESTAMP: &str = "1786536000";
	const NONCE: &str = "63fdb10e-640d-4494-b3b8-87de52f13875";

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
		let context = self_join_context(&existing_participants, joining.as_ref())
			.expect("a join into an occupied room must be authorized");

		assert_eq!(context.subject, Some(owned_user_id!("@member:example.org")));
		assert_eq!(
			context.participants,
			vec![owned_user_id!("@intruder:example.org"), owned_user_id!("@member:example.org"),]
		);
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
	async fn callback_allows_only_an_explicit_well_formed_allow_response() {
		let callback = mock_response(200, "{\"allowed\":true}", Duration::ZERO, None).await;
		assert!(authorize(callback, Duration::from_secs(1)).await);

		for (status, body) in [
			(200, "{\"allowed\":false}"),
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
		let room = owned_room_id!("!direct:example.org");
		let participants = [actor.clone(), subject.clone()];
		let payload = AuthorizationPayload {
			actor_matrix_user_id: actor.as_ref(),
			subject_matrix_user_id: Some(subject.as_ref()),
			participant_matrix_user_ids: &participants,
			action: DirectAction::Send,
			room_id: room.as_ref(),
			correlation_id: NONCE,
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
			let (mut stream, _) = listener
				.accept()
				.await
				.expect("test callback accepts");
			let mut request = [0_u8; 1];
			stream
				.read_exact(&mut request)
				.await
				.expect("test callback reads request");
			sleep(delay).await;
			let reason = if status == 200 { "OK" } else { "Response" };
			let location = location
				.map(|value| format!("Location: {value}\r\n"))
				.unwrap_or_default();
			let response = format!(
				"HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nContent-Type: \
				 application/json\r\n{location}Connection: close\r\n\r\n{body}",
				body.len()
			);
			match stream.write_all(response.as_bytes()).await {
				| Ok(()) | Err(_) => {},
			}
		});
		Url::parse(&format!("http://{address}/")).expect("test callback URL parses")
	}
}
