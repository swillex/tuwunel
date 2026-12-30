use std::fmt;

use axum::extract::State;
use ruma::{
	DeviceId, OwnedDeviceId, OwnedRoomId, OwnedUserId,
	api::{
		IncomingRequest, OutgoingBodyJson, OutgoingResponse,
		auth_scheme::AccessToken,
		error::{DeserializationError, Error, IntoHttpError},
	},
};
use serde::{Deserialize, Serialize};
use tuwunel_core::{Err, Result};

use super::banned_room_check;
use crate::{ClientIp, Ruma, utils::invite_check};

ruma::api::metadata! {
	method: POST,
	rate_limited: true,
	authentication: AccessToken,
	history: {
		unstable => "/_matrix/client/unstable/com.teamsheet/history/dispatch",
	}
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Request {
	room_id: OwnedRoomId,
	target_matrix_user_id: OwnedUserId,
	history_grant_id: String,
}

// Keep grant IDs and user input out of request diagnostics.
impl fmt::Debug for Request {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.debug_struct("HistoryDispatch")
			.finish_non_exhaustive()
	}
}

impl IncomingRequest for Request {
	type EndpointError = Error;
	type OutgoingResponse = Response;

	fn try_from_http_request_inner(
		request: http::Request<&[u8]>,
		_path_args: &[&str],
	) -> Result<Self, DeserializationError> {
		let bytes = request.into_body().trim_ascii_start();
		// Serde also accepts positional arrays for structs. Only the named
		// fields of a JSON object are valid on this endpoint.
		if bytes.starts_with(b"{")
			&& let Ok(body) = serde_json::from_slice::<Self>(bytes)
			&& valid_grant_id(&body.history_grant_id)
		{
			return Ok(body);
		}

		Err(DeserializationError::Json(serde::de::Error::custom(
			"Invalid history dispatch request",
		)))
	}
}

// TeamSheet issues canonical lowercase UUIDv4 grant IDs.
fn valid_grant_id(id: &str) -> bool {
	id.len() == 36
		&& id.bytes().enumerate().all(|(i, byte)| match i {
			| 8 | 13 | 18 | 23 => byte == b'-',
			| 14 => byte == b'4',
			| 19 => matches!(byte, b'8' | b'9' | b'a' | b'b'),
			| _ => matches!(byte, b'0'..=b'9' | b'a'..=b'f'),
		})
}

#[derive(Serialize, OutgoingBodyJson)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Response {
	allowed: bool,
	actor_device_id: OwnedDeviceId,
	history_grant_id: String,
}

impl OutgoingResponse for Response {
	type Body = Self;

	fn try_into_http_response_inner(self) -> Result<http::Response<Self>, IntoHttpError> {
		Ok(http::Response::builder()
			.header(http::header::CACHE_CONTROL, "no-store")
			.body(self)?)
	}
}

fn authenticated_device(body: &Ruma<Request>) -> Result<&DeviceId> {
	if body.appservice_info.is_some() {
		return Err!(Request(Forbidden("History dispatch requires a user device.")));
	}

	body.sender_device()
}

/// # `POST /_matrix/client/unstable/com.teamsheet/history/dispatch`
///
/// Authorize a single history invitation before the client starts sharing keys.
#[tracing::instrument(skip_all)]
pub(crate) async fn history_dispatch_route(
	State(services): State<crate::State>,
	ClientIp(client): ClientIp,
	body: Ruma<Request>,
) -> Result<Response> {
	let device = authenticated_device(&body)?;
	let actor = body.sender_user();
	let room_id = &body.room_id;

	invite_check(&services, actor, room_id).await?;
	banned_room_check(&services, actor, room_id, None, client).await?;
	services
		.timeline
		.authorize_history_dispatch(
			room_id,
			actor,
			device,
			&body.target_matrix_user_id,
			&body.history_grant_id,
		)
		.await?;

	Ok(Response {
		allowed: true,
		actor_device_id: device.to_owned(),
		history_grant_id: body.body.history_grant_id,
	})
}

#[cfg(test)]
mod tests;
