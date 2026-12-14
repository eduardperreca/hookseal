//// [Slack](https://api.slack.com/authentication/verifying-requests-from-slack):
//// HMAC-SHA256 over `v0:{timestamp}:{body}`, sent as `X-Slack-Signature: v0=...`
//// with `X-Slack-Request-Timestamp`.

import gleam/bit_array
import gleam/int
import gleam/result
import hookseal.{type Error}

/// Verify a request against the current time. Returns the body.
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
  let ts_name = "x-slack-request-timestamp"
  use ts <- result.try(hookseal.header(headers, ts_name))
  use sig <- result.try(hookseal.header(headers, "x-slack-signature"))
  use ts <- result.try(hookseal.timestamp(ts, ts_name, now, 300))
  hookseal.any_match(sign(secret, ts, body), [sig], body)
}

/// The `X-Slack-Signature` header value for `body`.
pub fn sign(
  secret secret: String,
  timestamp timestamp: Int,
  body body: BitArray,
) -> String {
  let data =
    bit_array.append(
      <<"v0:":utf8, int.to_string(timestamp):utf8, ":":utf8>>,
      body,
    )
  "v0=" <> hookseal.hex(hookseal.hmac(<<secret:utf8>>, data))
}
