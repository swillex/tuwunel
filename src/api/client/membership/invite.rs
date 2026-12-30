use axum::extract::State;
use futures::join;
use ruma::{
	api::client::membership::invite_user::{
		self,
		v3::{InvitationRecipient, InviteUserId},
	},
	events::room::member::MembershipState,
};
use tuwunel_core::{Err, Result};

use super::banned_room_check;
use crate::{ClientIp, Ruma, utils::invite_check};

/// # `POST /_matrix/client/r0/rooms/{roomId}/invite`
///
/// Tries to send an invite event into the room.
#[tracing::instrument(skip_all, fields(%client), name = "invite")]
pub(crate) async fn invite_user_route(
	State(services): State<crate::State>,
	ClientIp(client): ClientIp,
	body: Ruma<invite_user::v3::Request>,
) -> Result<invite_user::v3::Response> {
	let sender_user = body.sender_user();

	let room_id = &body.room_id;

	invite_check(&services, sender_user, room_id).await?;

	banned_room_check(&services, sender_user, room_id, None, client).await?;

	let InvitationRecipient::UserId(InviteUserId { user_id, reason }) = &body.recipient else {
		return Err!(Request(ThreepidDenied("Third party identifiers are not implemented")));
	};

	// Appservices may supply a device ID for a virtual user. That is not a
	// device authenticated with the user's own access token.
	let device = body
		.sender_device
		.as_deref()
		.filter(|_| body.appservice_info.is_none());

	// Claim first so an ignore-list change also consumes the handoff.
	let invite = async |has_history| {
		let member = services
			.state_accessor
			.get_member(room_id, user_id);
		let ignored = services
			.users
			.user_is_ignored(user_id, sender_user);
		let (member, ignored) = join!(member, ignored);
		let invite =
			services
				.membership
				.invite(sender_user, user_id, room_id, reason.as_ref(), false);
		deliver_invite(member.ok().map(|m| m.membership), ignored, has_history, invite).await
	};
	services
		.timeline
		.with_history_invite(room_id, sender_user, device, user_id, invite)
		.await?;

	Ok(invite_user::v3::Response {})
}

async fn deliver_invite(
	membership: Option<MembershipState>,
	ignored: bool,
	has_history: bool,
	invite: impl Future<Output = Result>,
) -> Result {
	// The ban takes precedence, independent of the sender's ignore list.
	if membership == Some(MembershipState::Ban) {
		return Err!(Request(Forbidden("User is banned from this room.")));
	}

	if ignored {
		// Matrix normally drops this silently. A history client must not
		// record a successful invitation when no membership event was sent.
		if has_history {
			return Err!(Request(Forbidden("This operation is not permitted.")));
		}
		return Ok(());
	}

	invite.await
}

#[cfg(test)]
mod tests {
	use http::StatusCode;
	use tuwunel_core::Error;

	use super::{MembershipState, deliver_invite};

	fn assert_forbidden(error: Error, expected: &str) {
		assert_eq!(error.status_code(), StatusCode::FORBIDDEN);
		assert!(matches!(error, Error::Request(_, message, _) if message == expected));
	}

	#[tokio::test]
	async fn history_invite_cannot_report_success_after_sender_ignores_target() {
		for has_history in [false, true] {
			let mut sent = false;
			let result = deliver_invite(None, true, has_history, async {
				sent = true;
				Ok(())
			})
			.await;
			assert!(!sent);
			if has_history {
				let error = result.expect_err("ignored history invite must fail");
				assert_forbidden(error, "This operation is not permitted.");
			} else {
				result.expect("ordinary ignored invite is silent");
			}
		}
	}

	#[tokio::test]
	async fn ban_precedes_ignore_and_allowed_invites_still_reach_membership() {
		for has_history in [false, true] {
			let error =
				deliver_invite(Some(MembershipState::Ban), true, has_history, async { Ok(()) })
					.await
					.expect_err("banned invite");
			assert_forbidden(error, "User is banned from this room.");

			let mut sent = false;
			deliver_invite(None, false, has_history, async {
				sent = true;
				Ok(())
			})
			.await
			.expect("allowed invite");
			assert!(sent);
		}
	}
}
