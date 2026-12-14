//// [Square](https://developer.squareup.com/docs/webhooks/step3validate):
//// HMAC-SHA256 over `{notification_url}{body}`, base64, sent as
//// `x-square-hmacsha256-signature`. The key is the subscription's signature
//// key. Square sends no timestamp, so there is no replay window to check;
//// deduplicate on the event's `event_id`.

import gleam/bit_array
import gleam/result
import hookseal.{type Error}

/// Verify a request. `notification_url` must be exactly the URL configured
/// for the subscription. Returns the body.
pub fn verify(
  secret secret: String,
  notification_url notification_url: String,
  headers headers: List(#(String, String)),
  body body: BitArray,
) -> Result(BitArray, Error) {
  use value <- result.try(hookseal.header(
    headers,
    "x-square-hmacsha256-signature",
  ))
  hookseal.any_match(sign(secret, notification_url, body), [value], body)
}

/// The `x-square-hmacsha256-signature` value for `body`.
pub fn sign(
  secret secret: String,
  notification_url notification_url: String,
  body body: BitArray,
) -> String {
  let data = bit_array.append(<<notification_url:utf8>>, body)
  bit_array.base64_encode(hookseal.hmac(<<secret:utf8>>, data), True)
}
