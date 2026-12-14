//// [Stripe](https://docs.stripe.com/webhooks#verify-manually): HMAC-SHA256
//// over `{t}.{body}`, sent as `Stripe-Signature: t=...,v1=...`. The key is
//// the endpoint secret (`whsec_...`) as is.

import gleam/bit_array
import gleam/int
import gleam/list
import gleam/result
import hookseal.{type Error}

const name = "stripe-signature"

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
  t_v1(name, 300, secret, headers, body, now)
}

/// The `t=...,v1=...` scheme, shared with Calendly.
@internal
pub fn t_v1(
  name: String,
  tolerance: Int,
  secret: String,
  headers: List(#(String, String)),
  body: BitArray,
  now: Int,
) -> Result(BitArray, Error) {
  use value <- result.try(hookseal.header(headers, name))
  let pairs = hookseal.pairs(value, ",")
  use ts <- result.try(
    list.key_find(pairs, "t")
    |> result.replace_error(hookseal.MalformedHeader(name)),
  )
  use ts <- result.try(hookseal.timestamp(ts, name, now, tolerance))
  hookseal.any_match(
    signature(secret, ts, body),
    hookseal.values(pairs, "v1"),
    body,
  )
}

/// The `Stripe-Signature` header value for `body`, to test your handler.
pub fn sign(
  secret secret: String,
  timestamp timestamp: Int,
  body body: BitArray,
) -> String {
  "t="
  <> int.to_string(timestamp)
  <> ",v1="
  <> signature(secret, timestamp, body)
}

@internal
pub fn signature(secret: String, timestamp: Int, body: BitArray) -> String {
  let data = bit_array.append(<<int.to_string(timestamp):utf8, ".":utf8>>, body)
  hookseal.hex(hookseal.hmac(<<secret:utf8>>, data))
}
