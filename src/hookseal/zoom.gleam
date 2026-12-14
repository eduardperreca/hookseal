//// [Zoom](https://developers.zoom.us/docs/api/webhooks/): HMAC-SHA256 over
//// `v0:{timestamp}:{body}`, sent as `x-zm-signature: v0=...` with
//// `x-zm-request-timestamp`. The key is the app's secret token.

import gleam/bit_array
import gleam/int
import gleam/result
import hookseal.{type Error}

/// Verify a request. Returns the body.
pub fn verify(
  secret secret: String,
  headers headers: List(#(String, String)),
  body body: BitArray,
) -> Result(BitArray, Error) {
  use ts <- result.try(hookseal.header(headers, "x-zm-request-timestamp"))
  use sig <- result.try(hookseal.header(headers, "x-zm-signature"))
  hookseal.any_match(signature(secret, ts, body), [sig], body)
}

/// The `x-zm-signature` header value for `body`.
pub fn sign(
  secret secret: String,
  timestamp timestamp: Int,
  body body: BitArray,
) -> String {
  signature(secret, int.to_string(timestamp), body)
}

fn signature(secret: String, ts: String, body: BitArray) -> String {
  let data = bit_array.append(<<"v0:":utf8, ts:utf8, ":":utf8>>, body)
  "v0=" <> hookseal.hex(hookseal.hmac(<<secret:utf8>>, data))
}

/// The `encryptedToken` for Zoom's endpoint URL validation
/// (`endpoint.url_validation` events). Respond with
/// `{"plainToken": plain_token, "encryptedToken": <this>}`.
pub fn validation_token(
  secret secret: String,
  plain_token plain_token: String,
) -> String {
  hookseal.hex(hookseal.hmac(<<secret:utf8>>, <<plain_token:utf8>>))
}
