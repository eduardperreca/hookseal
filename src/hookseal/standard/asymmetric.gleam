//// Standard Webhooks with asymmetric (`v2a`) signatures: Ed25519 over the
//// SHA-256 of `{endpoint_id}.{id}.{timestamp}.{body}`.
////
//// The sender keeps one key pair per environment and shares the public key
//// (`whpk_...`) and an endpoint id with each receiver. The endpoint id is not
//// sent with the webhook: the receiver uses the one it was given, which stops
//// a webhook for one endpoint from being replayed to another. Ids must not
//// contain a `.`.
////
//// The deprecated `v1a` scheme is not supported.

import gleam/bit_array
import gleam/crypto
import gleam/int
import gleam/list
import gleam/result
import gleam/string
import hookseal.{type Error}
import hookseal/standard

/// Verify a request against the current time. Returns the body.
///
/// Pass every public key you trust: during key rotation the sender may sign
/// with a key you have not seen yet, so keep the old one in the list too.
pub fn verify(
  public_keys public_keys: List(String),
  endpoint_id endpoint_id: String,
  headers headers: List(#(String, String)),
  body body: BitArray,
) -> Result(BitArray, Error) {
  verify_at(public_keys, endpoint_id, headers, body, hookseal.now())
}

/// Like `verify`, with `now` in Unix seconds.
pub fn verify_at(
  public_keys public_keys: List(String),
  endpoint_id endpoint_id: String,
  headers headers: List(#(String, String)),
  body body: BitArray,
  now now: Int,
) -> Result(BitArray, Error) {
  use keys <- result.try(list.try_map(public_keys, decode(_, "whpk_")))
  use #(id, ts, sigs) <- result.try(standard.parse(headers, now))
  let digest = digest(endpoint_id, id, ts, body)
  let valid =
    list.filter_map(sigs, fn(sig) {
      case sig {
        "v2a," <> sig -> bit_array.base64_decode(sig)
        _ -> Error(Nil)
      }
    })
    |> list.any(fn(sig) {
      list.any(keys, fn(key) { hookseal.ed25519_verify(key, digest, sig) })
    })
  case valid {
    True -> Ok(body)
    False -> Error(hookseal.NoMatchingSignature)
  }
}

/// Sign a message. Returns a `webhook-signature` entry such as `v2a,kG9X...`.
pub fn sign(
  secret_key secret_key: String,
  endpoint_id endpoint_id: String,
  id id: String,
  timestamp timestamp: Int,
  body body: BitArray,
) -> Result(String, Error) {
  use seed <- result.try(decode(secret_key, "whsk_"))
  let sig =
    hookseal.ed25519_sign(seed, digest(endpoint_id, id, timestamp, body))
  Ok("v2a," <> bit_array.base64_encode(sig, True))
}

/// The three headers to send with a webhook, signed now.
pub fn headers(
  secret_key secret_key: String,
  endpoint_id endpoint_id: String,
  id id: String,
  body body: BitArray,
) -> Result(List(#(String, String)), Error) {
  let now = hookseal.now()
  use sig <- result.try(sign(secret_key, endpoint_id, id, now, body))
  Ok([
    #("webhook-id", id),
    #("webhook-timestamp", int.to_string(now)),
    #("webhook-signature", sig),
  ])
}

/// A new key pair: `#(secret_key, public_key)`, as `whsk_...` and `whpk_...`.
/// Keep the secret key on the sending side; give receivers the public key.
pub fn generate_key_pair() -> #(String, String) {
  let seed = crypto.strong_random_bytes(32)
  #(
    "whsk_" <> bit_array.base64_encode(seed, True),
    "whpk_" <> bit_array.base64_encode(hookseal.ed25519_public_key(seed), True),
  )
}

/// The public key for a secret key.
pub fn public_key(secret_key secret_key: String) -> Result(String, Error) {
  use seed <- result.try(decode(secret_key, "whsk_"))
  Ok(
    "whpk_" <> bit_array.base64_encode(hookseal.ed25519_public_key(seed), True),
  )
}

fn digest(
  endpoint_id: String,
  id: String,
  ts: Int,
  body: BitArray,
) -> BitArray {
  let prefix = endpoint_id <> "." <> id <> "." <> int.to_string(ts) <> "."
  crypto.hash(crypto.Sha256, bit_array.append(<<prefix:utf8>>, body))
}

/// Ed25519 keys are 32 raw bytes.
fn decode(key: String, prefix: String) -> Result(BitArray, Error) {
  let raw = case string.starts_with(key, prefix) {
    True -> string.drop_start(key, string.length(prefix))
    False -> key
  }
  case bit_array.base64_decode(raw) {
    Ok(<<_:bytes-size(32)>> as bytes) -> Ok(bytes)
    _ -> Error(hookseal.InvalidSecret)
  }
}

/// The `webhook-challenge-response` value for a `webhook-challenge` request,
/// computed from the public key and endpoint id you were given. See
/// `standard.challenge_response`.
pub fn challenge_response(
  public_key public_key: String,
  endpoint_id endpoint_id: String,
  challenge challenge: String,
) -> Result(String, Error) {
  use key <- result.try(decode(public_key, "whpk_"))
  let endpoint_key = bit_array.append(key, <<".":utf8, endpoint_id:utf8>>)
  Ok("v2a," <> standard.wev(endpoint_key, challenge))
}

/// For senders: check an endpoint's `webhook-challenge-response` header.
/// With several active key pairs, call it once for each public key.
pub fn verify_challenge_response(
  public_key public_key: String,
  endpoint_id endpoint_id: String,
  challenge challenge: String,
  response response: String,
) -> Result(Nil, Error) {
  use expected <- result.try(challenge_response(
    public_key,
    endpoint_id,
    challenge,
  ))
  hookseal.any_match(expected, [response], <<>>) |> result.replace(Nil)
}
