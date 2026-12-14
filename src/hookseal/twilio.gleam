//// [Twilio](https://www.twilio.com/docs/usage/webhooks/webhooks-security):
//// HMAC-SHA1 over the full URL followed by every POST parameter (sorted,
//// name then value), base64, sent as `X-Twilio-Signature`. The key is your
//// account Auth Token.
////
//// The logic follows Twilio's own `RequestValidator`:
////
//// - JSON requests carry a `bodySHA256` query parameter; the body is checked
////   against it and only the URL is signed.
//// - The URL is tried with and without the default port, because Twilio is
////   not consistent about it.
//// - Webhooks signed with a SharedKey send
////   `X-Twilio-Webhooks-Signature-Settings: key=...,algorithm=HMAC_SHA256`;
////   pass the SharedKey secret as `auth_token` and HMAC-SHA256 is used.

import gleam/bit_array
import gleam/crypto
import gleam/list
import gleam/option.{None, Some}
import gleam/result
import gleam/string
import gleam/uri
import hookseal.{type Error}

/// Verify a request. `url` is the full URL Twilio called, as configured in
/// the console, including the query string. Returns the body.
pub fn verify(
  auth_token auth_token: String,
  url url: String,
  headers headers: List(#(String, String)),
  body body: BitArray,
) -> Result(BitArray, Error) {
  use sig <- result.try(hookseal.header(headers, "x-twilio-signature"))
  use algorithm <- result.try(algorithm(headers))
  use parsed <- result.try(
    uri.parse(url) |> result.replace_error(hookseal.NoMatchingSignature),
  )
  let query =
    option.unwrap(parsed.query, "") |> uri.parse_query |> result.unwrap([])
  use params <- result.try(case list.key_find(query, "bodySHA256") {
    Ok(hash) ->
      case hookseal.hex(crypto.hash(crypto.Sha256, body)) == hash {
        True -> Ok([])
        False -> Error(hookseal.NoMatchingSignature)
      }
    Error(_) -> form_params(body)
  })
  let expected =
    [url, with_port(url, parsed), without_port(url, parsed)]
    |> list.unique
    |> list.map(signature(auth_token, algorithm, _, params))
  hookseal.any_match(sig, expected, body)
}

/// The `X-Twilio-Signature` value for a form POST signed with an Auth Token.
pub fn sign(
  auth_token auth_token: String,
  url url: String,
  params params: List(#(String, String)),
) -> String {
  signature(auth_token, crypto.Sha1, url, params)
}

fn signature(
  token: String,
  algorithm: crypto.HashAlgorithm,
  url: String,
  params: List(#(String, String)),
) -> String {
  let names =
    list.map(params, fn(p) { p.0 }) |> list.unique |> list.sort(string.compare)
  let data =
    list.fold(names, url, fn(acc, name) {
      hookseal.values(params, name)
      |> list.unique
      |> list.sort(string.compare)
      |> list.fold(acc, fn(acc, value) { acc <> name <> value })
    })
  crypto.hmac(<<data:utf8>>, algorithm, <<token:utf8>>)
  |> bit_array.base64_encode(True)
}

fn algorithm(
  headers: List(#(String, String)),
) -> Result(crypto.HashAlgorithm, Error) {
  let name = "x-twilio-webhooks-signature-settings"
  let algorithm =
    hookseal.header(headers, name)
    |> result.map(hookseal.pairs(_, ","))
    |> result.try(fn(pairs) {
      list.key_find(pairs, "algorithm")
      |> result.replace_error(hookseal.MissingHeader(name))
    })
  case result.map(algorithm, string.uppercase) {
    Error(_) | Ok("HMAC_SHA1") -> Ok(crypto.Sha1)
    Ok("HMAC_SHA256") -> Ok(crypto.Sha256)
    Ok(_) -> Error(hookseal.MalformedHeader(name))
  }
}

fn form_params(body: BitArray) -> Result(List(#(String, String)), Error) {
  case bit_array.to_string(body) {
    Ok("") -> Ok([])
    Ok(text) ->
      uri.parse_query(text)
      |> result.replace_error(hookseal.NoMatchingSignature)
    Error(_) -> Error(hookseal.NoMatchingSignature)
  }
}

fn with_port(url: String, parsed: uri.Uri) -> String {
  case parsed.port {
    Some(_) -> url
    None -> {
      let port = case parsed.scheme {
        Some("https") -> 443
        _ -> 80
      }
      uri.to_string(uri.Uri(..parsed, port: Some(port)))
    }
  }
}

fn without_port(url: String, parsed: uri.Uri) -> String {
  case parsed.port {
    None -> url
    Some(_) -> uri.to_string(uri.Uri(..parsed, port: None))
  }
}
