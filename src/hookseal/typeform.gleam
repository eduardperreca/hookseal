//// [Typeform](https://www.typeform.com/developers/webhooks/secure-your-webhooks/):
//// HMAC-SHA256 over the body, base64, sent as `Typeform-Signature: sha256=...`.
//// Typeform sends no timestamp, so there is no replay window to check.

import gleam/bit_array
import gleam/result
import hookseal.{type Error}

/// Verify a request. Returns the body.
pub fn verify(
  secret secret: String,
  headers headers: List(#(String, String)),
  body body: BitArray,
) -> Result(BitArray, Error) {
  use value <- result.try(hookseal.header(headers, "typeform-signature"))
  hookseal.any_match(sign(secret, body), [value], body)
}

/// The `Typeform-Signature` header value for `body`.
pub fn sign(secret secret: String, body body: BitArray) -> String {
  "sha256="
  <> bit_array.base64_encode(hookseal.hmac(<<secret:utf8>>, body), True)
}
