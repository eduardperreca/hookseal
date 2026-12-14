//// [GitHub](https://docs.github.com/en/webhooks/using-webhooks/validating-webhook-deliveries):
//// HMAC-SHA256 over the body, sent as `X-Hub-Signature-256: sha256=...`.
//// GitHub sends no timestamp, so there is no replay window to check.

import gleam/result
import hookseal.{type Error}

const name = "x-hub-signature-256"

/// Verify a request. Returns the body.
pub fn verify(
  secret secret: String,
  headers headers: List(#(String, String)),
  body body: BitArray,
) -> Result(BitArray, Error) {
  use value <- result.try(hookseal.header(headers, name))
  hookseal.any_match(sign(secret, body), [value], body)
}

/// The `X-Hub-Signature-256` header value for `body`.
pub fn sign(secret secret: String, body body: BitArray) -> String {
  "sha256=" <> hookseal.hex(hookseal.hmac(<<secret:utf8>>, body))
}
