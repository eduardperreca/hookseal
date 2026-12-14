//// [Paddle Billing](https://developer.paddle.com/webhooks/signature-verification):
//// HMAC-SHA256 over `{ts}:{body}`, sent as `Paddle-Signature: ts=...;h1=...`.
//// The key is the endpoint secret key (`pdl_ntfset_...`) as is.
////
//// Like Paddle's SDKs, this rejects timestamps more than 5 seconds from
//// now, so keep your server clock synced.

import gleam/bit_array
import gleam/int
import gleam/list
import gleam/result
import hookseal.{type Error}

const name = "paddle-signature"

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
  use value <- result.try(hookseal.header(headers, name))
  let pairs = hookseal.pairs(value, ";")
  use ts <- result.try(
    list.key_find(pairs, "ts")
    |> result.replace_error(hookseal.MalformedHeader(name)),
  )
  use ts <- result.try(hookseal.timestamp(ts, name, now, 5))
  // Several h1 entries are sent while a secret is being rotated.
  hookseal.any_match(
    signature(secret, ts, body),
    list.key_filter(pairs, "h1"),
    body,
  )
}

/// The `Paddle-Signature` header value for `body`.
pub fn sign(
  secret secret: String,
  timestamp timestamp: Int,
  body body: BitArray,
) -> String {
  "ts="
  <> int.to_string(timestamp)
  <> ";h1="
  <> signature(secret, timestamp, body)
}

fn signature(secret: String, timestamp: Int, body: BitArray) -> String {
  let data = bit_array.append(<<int.to_string(timestamp):utf8, ":":utf8>>, body)
  hookseal.hex(hookseal.hmac(<<secret:utf8>>, data))
}
