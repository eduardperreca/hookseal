//// [Standard Webhooks](https://www.standardwebhooks.com): HMAC-SHA256 over
//// `{id}.{timestamp}.{body}`, sent in the `webhook-id`, `webhook-timestamp`
//// and `webhook-signature` headers. Secrets look like `whsec_<base64>`.
////
//// Svix and the services that send through it (Resend, Clerk, ...) use the
//// same scheme with `svix-id`, `svix-timestamp` and `svix-signature`; both
//// sets of headers are accepted.

import gleam/bit_array
import gleam/crypto
import gleam/int
import gleam/list
import gleam/result
import gleam/string
import hookseal.{type Error}

/// Verify a request against the current time. Returns the body.
///
/// ```gleam
/// use body <- result.try(standard.verify(secret, req.headers, body))
/// ```
pub fn verify(
  secret secret: String,
  headers headers: List(#(String, String)),
  body body: BitArray,
) -> Result(BitArray, Error) {
  verify_at(secret, headers, body, hookseal.now())
}

/// Like `verify`, with `now` in Unix seconds.
pub fn verify_at(
  secret secret: String,
  headers headers: List(#(String, String)),
  body body: BitArray,
  now now: Int,
) -> Result(BitArray, Error) {
  use #(id, ts, sigs) <- result.try(parse(headers, now))
  use expected <- result.try(sign(secret, id, ts, body))
  // Other versions (such as `v2a`, asymmetric) are skipped, not rejected.
  list.filter(sigs, string.starts_with(_, "v1,"))
  |> hookseal.any_match(expected, _, body)
}

/// Read the three headers and check the timestamp. Returns the id, the
/// timestamp and the space-separated `version,signature` entries. Reads the
/// `svix-` headers when `svix-id` is present, `webhook-` otherwise.
@internal
pub fn parse(
  headers: List(#(String, String)),
  now: Int,
) -> Result(#(String, Int, List(String)), Error) {
  let prefix = case hookseal.header(headers, "svix-id") {
    Ok(_) -> "svix-"
    Error(_) -> "webhook-"
  }
  use id <- result.try(hookseal.header(headers, prefix <> "id"))
  use ts <- result.try(hookseal.header(headers, prefix <> "timestamp"))
  use sigs <- result.try(hookseal.header(headers, prefix <> "signature"))
  use ts <- result.try(hookseal.timestamp(ts, prefix <> "timestamp", now, 300))
  Ok(#(id, ts, string.split(sigs, " ")))
}

/// Sign a message. Returns the value for the `webhook-signature` header,
/// such as `v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=`.
pub fn sign(
  secret secret: String,
  id id: String,
  timestamp timestamp: Int,
  body body: BitArray,
) -> Result(String, Error) {
  use key <- result.try(decode_secret(secret))
  let data = <<id:utf8, ".":utf8, int.to_string(timestamp):utf8, ".":utf8>>
  let mac = hookseal.hmac(key, bit_array.append(data, body))
  Ok("v1," <> bit_array.base64_encode(mac, True))
}

/// The three headers to send with a webhook, signed now.
///
/// ```gleam
/// let assert Ok(headers) = standard.headers(secret, "msg_123", body)
/// ```
pub fn headers(
  secret secret: String,
  id id: String,
  body body: BitArray,
) -> Result(List(#(String, String)), Error) {
  let now = hookseal.now()
  use sig <- result.try(sign(secret, id, now, body))
  Ok(delivery_headers(id, now, sig))
}

@internal
pub fn delivery_headers(
  id: String,
  now: Int,
  sig: String,
) -> List(#(String, String)) {
  [
    #("webhook-id", id),
    #("webhook-timestamp", int.to_string(now)),
    #("webhook-signature", sig),
  ]
}

/// A new random secret (24 bytes), such as `whsec_C2FVsBQIhrscChlQIMV+b5sSYspob7oD`.
/// Give one to each customer that receives your webhooks.
pub fn generate_secret() -> String {
  "whsec_" <> bit_array.base64_encode(crypto.strong_random_bytes(24), True)
}

fn decode_secret(secret: String) -> Result(BitArray, Error) {
  let raw = case secret {
    "whsec_" <> rest -> rest
    _ -> secret
  }
  bit_array.base64_decode(raw) |> result.replace_error(hookseal.InvalidSecret)
}

// Endpoint verification
// https://github.com/standard-webhooks/standard-webhooks/blob/main/spec/extensions/endpoint-verification.md

/// The `webhook-challenge-response` value for a `webhook-challenge` request,
/// such as `v1,2WoO4Z1kjgoudcvk4PX/8LDD6FNJDEUHMtYqZpNx/FA=`.
///
/// A request with a `webhook-challenge` header is not a delivery: respond
/// 204 with this header and do not process the body. Answer even if the
/// request fails verification.
///
/// ```gleam
/// case list.key_find(req.headers, "webhook-challenge") {
///   Ok(challenge) -> {
///     let assert Ok(value) = standard.challenge_response(secret, challenge)
///     wisp.response(204) |> wisp.set_header("webhook-challenge-response", value)
///   }
///   Error(_) -> handle_webhook(req)
/// }
/// ```
pub fn challenge_response(
  secret secret: String,
  challenge challenge: String,
) -> Result(String, Error) {
  use key <- result.try(decode_secret(secret))
  Ok("v1," <> wev(key, challenge))
}

/// For senders: check an endpoint's `webhook-challenge-response` header
/// against the challenge you sent. With several active secrets, call it once
/// for each.
pub fn verify_challenge_response(
  secret secret: String,
  challenge challenge: String,
  response response: String,
) -> Result(Nil, Error) {
  use expected <- result.try(challenge_response(secret, challenge))
  hookseal.any_match(expected, [response], <<>>) |> result.replace(Nil)
}

/// For senders: a new challenge for the `webhook-challenge` header (32 random
/// bytes, base64). Use a new one for every request.
pub fn generate_challenge() -> String {
  bit_array.base64_encode(crypto.strong_random_bytes(32), True)
}

/// `base64(HMAC(HMAC(endpoint_key, "wev-v1"), challenge))`.
@internal
pub fn wev(endpoint_key: BitArray, challenge: String) -> String {
  let verification_key = hookseal.hmac(endpoint_key, <<"wev-v1":utf8>>)
  hookseal.hmac(verification_key, <<challenge:utf8>>)
  |> bit_array.base64_encode(True)
}
