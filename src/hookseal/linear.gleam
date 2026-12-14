//// [Linear](https://linear.app/developers/webhooks): HMAC-SHA256 over the
//// body, hex, sent as `Linear-Signature`. The key is the webhook's signing
//// secret.
////
//// The signature does not cover a header timestamp. To guard against
//// replays, check after decoding that the body's `webhookTimestamp`
//// (milliseconds) is within a minute of now, as Linear recommends.

import gleam/result
import hookseal.{type Error}

/// Verify a request. Returns the body.
pub fn verify(
  secret secret: String,
  headers headers: List(#(String, String)),
  body body: BitArray,
) -> Result(BitArray, Error) {
  use value <- result.try(hookseal.header(headers, "linear-signature"))
  hookseal.any_match(sign(secret, body), [value], body)
}

/// The `Linear-Signature` header value for `body`.
pub fn sign(secret secret: String, body body: BitArray) -> String {
  hookseal.hex(hookseal.hmac(<<secret:utf8>>, body))
}
