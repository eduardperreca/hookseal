//// [HubSpot](https://developers.hubspot.com/docs/api/webhooks/validating-requests)
//// signature v3: HMAC-SHA256 over `{method}{uri}{body}{timestamp}`, base64,
//// sent as `X-HubSpot-Signature-v3` with `X-HubSpot-Request-Timestamp`
//// (milliseconds). The key is your app's client secret. Requests older than
//// 5 minutes are rejected.

import gleam/bit_array
import gleam/bool
import gleam/int
import gleam/list
import gleam/result
import gleam/string
import hookseal.{type Error}

const ts_name = "x-hubspot-request-timestamp"

/// Verify a request against the current time. `url` is the full URL HubSpot
/// called (`https://host/path?query`). Returns the body.
pub fn verify(
  secret secret: String,
  method method: String,
  url url: String,
  headers headers: List(#(String, String)),
  body body: BitArray,
) -> Result(BitArray, Error) {
  verify_at(secret, method, url, headers, body, hookseal.now())
}

/// Like `verify`, with `now` in Unix seconds.
pub fn verify_at(
  secret secret: String,
  method method: String,
  url url: String,
  headers headers: List(#(String, String)),
  body body: BitArray,
  now now: Int,
) -> Result(BitArray, Error) {
  use sig <- result.try(hookseal.header(headers, "x-hubspot-signature-v3"))
  use ts <- result.try(hookseal.header(headers, ts_name))
  use ms <- result.try(
    int.parse(ts) |> result.replace_error(hookseal.MalformedHeader(ts_name)),
  )
  use <- bool.guard(
    int.absolute_value(now * 1000 - ms) > 300_000,
    Error(hookseal.TimestampOutOfRange),
  )
  hookseal.any_match(signature(secret, method, url, ts, body), [sig], body)
}

/// The `X-HubSpot-Signature-v3` value for a request. `timestamp` is in
/// milliseconds.
pub fn sign(
  secret secret: String,
  method method: String,
  url url: String,
  timestamp timestamp: Int,
  body body: BitArray,
) -> String {
  signature(secret, method, url, int.to_string(timestamp), body)
}

fn signature(
  secret: String,
  method: String,
  url: String,
  ts: String,
  body: BitArray,
) -> String {
  let data =
    bit_array.concat([<<method:utf8, decode(url):utf8>>, body, <<ts:utf8>>])
  bit_array.base64_encode(hookseal.hmac(<<secret:utf8>>, data), True)
}

/// HubSpot decodes exactly these escapes in the URI before signing.
fn decode(url: String) -> String {
  [
    #("3A", ":"),
    #("2F", "/"),
    #("3F", "?"),
    #("40", "@"),
    #("21", "!"),
    #("24", "$"),
    #("27", "'"),
    #("28", "("),
    #("29", ")"),
    #("2A", "*"),
    #("2C", ","),
    #("3B", ";"),
  ]
  |> list.fold(url, fn(url, e) {
    url
    |> string.replace("%" <> e.0, e.1)
    |> string.replace("%" <> string.lowercase(e.0), e.1)
  })
}
