use axum_extra::extract::cookie::CookieJar;
use http::{Method, StatusCode, header};
use ruma::{
	api::{
		IncomingRequestExt, Metadata, OutgoingResponseExt,
		appservice::{Namespaces, RegistrationInit},
		auth_scheme::AccessToken,
		error::FromHttpRequestError,
		path_builder::PathBuilder,
	},
	server_name, user_id,
};
use serde_json::{Value, json};
use tuwunel_service::appservice::RegistrationInfo;

use super::{Request, Response, Ruma, authenticated_device};

const PATH: &str = "/_matrix/client/unstable/com.teamsheet/history/dispatch";
const GRANT: &str = "c7d03791-ef11-419b-89da-f4a3f69188a5";

fn payload() -> Value {
	json!({
		"roomId": "!room:matrix.test",
		"targetMatrixUserId": "@guest:matrix.test",
		"historyGrantId": GRANT
	})
}

fn parse(method: Method, value: &Value) -> Result<Request, FromHttpRequestError> {
	let bytes = serde_json::to_vec(value).expect("valid JSON");
	let request = http::Request::builder()
		.method(method)
		.uri(PATH)
		.header(header::CONTENT_TYPE, "application/json")
		.body(bytes.as_slice())
		.expect("valid HTTP request");

	Request::try_from_http_request(request, &[])
}

#[test]
fn dispatch_requires_authenticated_post_with_named_identifiers() {
	fn requires_access_token<T: Metadata<Authentication = AccessToken>>() {}
	requires_access_token::<Request>();
	assert!(Request::PATH_BUILDER.all_paths().eq([PATH]));
	assert!(Request::RATE_LIMITED);
	parse(Method::GET, &payload()).expect_err("GET must fail");

	let body = parse(Method::POST, &payload()).expect("valid dispatch");
	assert_eq!(body.room_id.as_str(), "!room:matrix.test");
	assert_eq!(body.target_matrix_user_id.as_str(), "@guest:matrix.test");
	assert_eq!(body.history_grant_id, GRANT);
	assert!(!format!("{body:?}").contains(GRANT));
}

#[test]
fn dispatch_rejects_actor_overrides_and_invalid_identifiers() {
	for key in ["actorDeviceId", "actorMatrixUserId", "accessToken", "extra"] {
		let mut value = payload();
		value[key] = json!("unexpected");
		parse(Method::POST, &value).expect_err("unexpected field");
	}
	for (key, replacement) in [
		("roomId", "room"),
		("targetMatrixUserId", "guest"),
		("historyGrantId", ""),
		("historyGrantId", "not-a-uuid"),
		("historyGrantId", "c7d03791-ef11-419b-89da-f4a3f69188ag"),
		("historyGrantId", "c7d03791-ef11-119b-89da-f4a3f69188a5"),
		("historyGrantId", "c7d03791-ef11-419b-19da-f4a3f69188a5"),
	] {
		let mut value = payload();
		value[key] = json!(replacement);
		parse(Method::POST, &value).expect_err("invalid identifier");
	}
	for value in [
		json!({}),
		json!(null),
		json!(["!room:matrix.test", "@guest:matrix.test", GRANT]),
		json!({"roomId":"!room:matrix.test", "targetMatrixUserId":"@guest:matrix.test"}),
	] {
		parse(Method::POST, &value).expect_err("invalid request shape");
	}
}

#[test]
fn dispatch_rejects_missing_and_appservice_devices() {
	let mut request = Ruma {
		body: parse(Method::POST, &payload()).expect("valid dispatch"),
		cookie: CookieJar::new(),
		origin: None,
		sender_user: Some(user_id!("@mod:matrix.test").to_owned()),
		sender_device: None,
		appservice_info: None,
		json_body: None,
		rate_limit_ip: Err("No client address in this fixture."),
	};
	authenticated_device(&request).expect_err("missing device");
	request.sender_device = Some("device".into());
	assert_eq!(
		authenticated_device(&request)
			.expect("user device")
			.as_str(),
		"device"
	);

	let registration = RegistrationInit {
		id: "bridge".to_owned(),
		url: None,
		as_token: "synthetic".to_owned(),
		hs_token: "synthetic".to_owned(),
		sender_localpart: "bridge_bot".to_owned(),
		namespaces: Namespaces::default(),
		rate_limited: None,
		protocols: None,
	}
	.into();
	request.appservice_info = Some(
		RegistrationInfo::new(registration, server_name!("matrix.test"))
			.expect("valid registration"),
	);
	authenticated_device(&request).expect_err("appservice device");
}

#[test]
fn dispatch_receipt_contains_only_the_bound_device_and_grant() {
	let response = Response {
		allowed: true,
		actor_device_id: "device".into(),
		history_grant_id: GRANT.to_owned(),
	}
	.try_into_http_response::<Vec<u8>>()
	.expect("valid receipt");

	assert_eq!(response.status(), StatusCode::OK);
	assert_eq!(response.headers()[header::CONTENT_TYPE], "application/json");
	assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
	assert_eq!(
		serde_json::from_slice::<Value>(response.body()).expect("valid JSON"),
		json!({"allowed": true, "actorDeviceId":"device", "historyGrantId":GRANT})
	);
}
