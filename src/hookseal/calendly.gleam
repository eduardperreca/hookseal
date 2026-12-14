//// [Calendly](https://developer.calendly.com/docs/webhooks/overview):
//// HMAC-SHA256 over `{t}.{body}`, sent as
//// `Calendly-Webhook-Signature: t=...,v1=...`. The key is the signing key you
//// set when creating the subscription. The header is only sent when the
//// subscription has a signing key. Timestamps older than 3 minutes are
//// rejected, as in Calendly's examples.

import gleam/int
import hookseal.{type Error}
import hookseal/stripe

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
  stripe.t_v1("calendly-webhook-signature", 180, secret, headers, body, now)
}

/// The `Calendly-Webhook-Signature` header value for `body`.
pub fn sign(
  secret secret: String,
  timestamp timestamp: Int,
  body body: BitArray,
) -> String {
  "t="
  <> int.to_string(timestamp)
  <> ",v1="
  <> stripe.signature(secret, timestamp, body)
}
