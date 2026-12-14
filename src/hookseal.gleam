//// Verify and sign webhooks.
////
//// Pick the module for the sender:
////
//// - `hookseal/standard`: the [Standard Webhooks](https://www.standardwebhooks.com)
////   spec (Svix, Resend, Clerk, Supabase, ...). Also use it to sign the
////   webhooks your own service sends.
//// - `hookseal/standard/asymmetric`: the same spec with Ed25519 (`v2a`)
////   signatures.
//// - `hookseal/stripe`
//// - `hookseal/github`
//// - `hookseal/slack`
//// - `hookseal/shopify`
////
//// Every `verify` takes the secret, the request headers and the raw body, and
//// returns the body when the signature is valid.

import gleam/bit_array
import gleam/crypto
import gleam/int
import gleam/list
import gleam/string
import gleam/time/timestamp

pub type Error {
  /// A required header is not in the request.
  MissingHeader(name: String)
  /// A header is there but cannot be parsed.
  MalformedHeader(name: String)
  /// The secret or key is not in the format the sender uses.
  InvalidSecret
  /// The timestamp is more than 5 minutes away from now: a replay or a
  /// wrong clock.
  TimestampOutOfRange
  /// None of the signatures in the request match the body.
  NoMatchingSignature
}

/// Seconds a signed timestamp may differ from now, in either direction.
const tolerance = 300

@internal
pub fn header(
  headers: List(#(String, String)),
  name: String,
) -> Result(String, Error) {
  list.find_map(headers, fn(h) {
    case string.lowercase(h.0) == name {
      True -> Ok(h.1)
      False -> Error(Nil)
    }
  })
  |> map_error(MissingHeader(name))
}

@internal
pub fn timestamp(value: String, name: String, now: Int) -> Result(Int, Error) {
  case int.parse(value) {
    Error(_) -> Error(MalformedHeader(name))
    Ok(ts) ->
      case int.absolute_value(now - ts) <= tolerance {
        True -> Ok(ts)
        False -> Error(TimestampOutOfRange)
      }
  }
}

@internal
pub fn now() -> Int {
  timestamp.system_time()
  |> timestamp.to_unix_seconds_and_nanoseconds
  |> fn(t) { t.0 }
}

@internal
pub fn hmac(key: BitArray, data: BitArray) -> BitArray {
  crypto.hmac(data, crypto.Sha256, key)
}

@internal
pub fn hex(data: BitArray) -> String {
  bit_array.base16_encode(data) |> string.lowercase
}

/// Constant-time check that `expected` is one of `candidates`.
@internal
pub fn any_match(
  expected: String,
  candidates: List(String),
  body: BitArray,
) -> Result(BitArray, Error) {
  let expected = <<expected:utf8>>
  case
    list.any(candidates, fn(c) { crypto.secure_compare(expected, <<c:utf8>>) })
  {
    True -> Ok(body)
    False -> Error(NoMatchingSignature)
  }
}

fn map_error(result: Result(a, Nil), error: Error) -> Result(a, Error) {
  case result {
    Ok(a) -> Ok(a)
    Error(_) -> Error(error)
  }
}
