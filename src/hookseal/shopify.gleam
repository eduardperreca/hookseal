//// [Shopify](https://shopify.dev/docs/apps/build/webhooks/subscribe/https#step-2-validate-the-origin-of-your-webhook-to-ensure-its-coming-from-shopify):
//// HMAC-SHA256 over the body, base64, sent as `X-Shopify-Hmac-Sha256`. The
//// key is your app's client secret. Shopify sends no signed timestamp, so
//// there is no replay window to check; deduplicate on `X-Shopify-Webhook-Id`.

import gleam/bit_array
import gleam/result
import hookseal.{type Error}

const name = "x-shopify-hmac-sha256"

/// Verify a request. Returns the body.
pub fn verify(
  secret secret: String,
  headers headers: List(#(String, String)),
  body body: BitArray,
) -> Result(BitArray, Error) {
  use value <- result.try(hookseal.header(headers, name))
  hookseal.any_match(sign(secret, body), [value], body)
}

/// The `X-Shopify-Hmac-Sha256` header value for `body`.
pub fn sign(secret secret: String, body body: BitArray) -> String {
  bit_array.base64_encode(hookseal.hmac(<<secret:utf8>>, body), True)
}
