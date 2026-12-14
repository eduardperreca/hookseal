//// [Discord](https://discord.com/developers/docs/interactions/overview#setting-up-an-endpoint-validating-security-request-headers)
//// interactions: Ed25519 over `{timestamp}{body}`, sent as
//// `X-Signature-Ed25519` (hex) and `X-Signature-Timestamp`. The key is your
//// application's public key (hex) from the Developer Portal.
////
//// Discord sends invalid signatures on purpose to test your endpoint, and
//// removes it if they are accepted. Respond 401 to any error.

import gleam/bit_array
import gleam/result
import hookseal.{type Error}

/// Verify an interaction request. Returns the body.
pub fn verify(
  public_key public_key: String,
  headers headers: List(#(String, String)),
  body body: BitArray,
) -> Result(BitArray, Error) {
  use key <- result.try(case bit_array.base16_decode(public_key) {
    Ok(<<_:bytes-size(32)>> as key) -> Ok(key)
    _ -> Error(hookseal.InvalidSecret)
  })
  use sig <- result.try(hookseal.header(headers, "x-signature-ed25519"))
  use ts <- result.try(hookseal.header(headers, "x-signature-timestamp"))
  let valid = case bit_array.base16_decode(sig) {
    Ok(sig) ->
      hookseal.ed25519_verify(key, bit_array.append(<<ts:utf8>>, body), sig)
    Error(_) -> False
  }
  case valid {
    True -> Ok(body)
    False -> Error(hookseal.NoMatchingSignature)
  }
}
