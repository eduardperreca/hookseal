import gleam/bit_array
import gleeunit
import hookseal
import hookseal/calendly
import hookseal/discord
import hookseal/github
import hookseal/gitlab
import hookseal/hubspot
import hookseal/linear
import hookseal/paddle
import hookseal/shopify
import hookseal/slack
import hookseal/square
import hookseal/standard
import hookseal/standard/asymmetric
import hookseal/stripe
import hookseal/twilio
import hookseal/typeform
import hookseal/zoom

pub fn main() -> Nil {
  gleeunit.main()
}

// Vector from the Standard Webhooks / Svix docs.
const std_secret = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"

const std_body = <<"{\"test\": 2432232314}":utf8>>

fn std_headers(sig: String) {
  [
    #("webhook-id", "msg_p5jXN8AQM9LWM0D4loKWxJek"),
    #("webhook-timestamp", "1614265330"),
    #("webhook-signature", sig),
  ]
}

pub fn standard_test() {
  let sig = "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE="
  let assert Ok(s) =
    standard.sign(
      std_secret,
      "msg_p5jXN8AQM9LWM0D4loKWxJek",
      1_614_265_330,
      std_body,
    )
  assert s == sig

  // Unknown versions and extra signatures (secret rotation) are fine.
  let headers = std_headers("v1a,xxx v1,bad " <> sig)
  assert standard.verify_at(std_secret, headers, std_body, 1_614_265_330)
    == Ok(std_body)
  assert standard.verify_at(std_secret, headers, <<"{}">>, 1_614_265_330)
    == Error(hookseal.NoMatchingSignature)
  assert standard.verify_at(std_secret, headers, std_body, 1_614_265_331 + 300)
    == Error(hookseal.TimestampOutOfRange)
  assert standard.verify_at(std_secret, [], std_body, 0)
    == Error(hookseal.MissingHeader("webhook-id"))
  assert standard.verify_at("whsec_%%%", headers, std_body, 1_614_265_330)
    == Error(hookseal.InvalidSecret)
}

pub fn standard_roundtrip_test() {
  let secret = standard.generate_secret()
  let body = <<"hello":utf8>>
  let assert Ok(headers) = standard.headers(secret, "msg_1", body)
  assert standard.verify(secret, headers, body) == Ok(body)
}

pub fn stripe_test() {
  let body = <<"{\"id\":\"evt_1\"}":utf8>>
  let sig = "248a374f50f943a28b0f6ab50faf9a7e7e29b710fa26df9fb1618b9bf8ea9c9a"
  assert stripe.sign("whsec_test_secret", 1_700_000_000, body)
    == "t=1700000000,v1=" <> sig
  let headers = [#("Stripe-Signature", "t=1700000000,v0=old,v1=" <> sig)]
  assert stripe.verify_at("whsec_test_secret", headers, body, 1_700_000_100)
    == Ok(body)
  assert stripe.verify_at("whsec_other", headers, body, 1_700_000_100)
    == Error(hookseal.NoMatchingSignature)
  assert stripe.verify_at(
      "whsec_test_secret",
      [#("stripe-signature", "v1=x")],
      body,
      0,
    )
    == Error(hookseal.MalformedHeader("stripe-signature"))
}

// Vector from the GitHub docs.
pub fn github_test() {
  let body = <<"Hello, World!":utf8>>
  let sig =
    "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17"
  let headers = [#("x-hub-signature-256", sig)]
  assert github.sign("It's a Secret to Everybody", body) == sig
  assert github.verify("It's a Secret to Everybody", headers, body) == Ok(body)
  assert github.verify("wrong", headers, body)
    == Error(hookseal.NoMatchingSignature)
}

pub fn slack_test() {
  let body = <<"token=x&text=foo":utf8>>
  let sig =
    "v0=d373a1c05494ba1fb93bf766bf8e11057a51a81a8b4b5f98649a1a1534f08752"
  assert slack.sign("8f742231b10e8888abcd99yyyzzz85a5", 1_531_420_618, body)
    == sig
  let headers = [
    #("x-slack-request-timestamp", "1531420618"),
    #("x-slack-signature", sig),
  ]
  assert slack.verify_at(
      "8f742231b10e8888abcd99yyyzzz85a5",
      headers,
      body,
      1_531_420_618,
    )
    == Ok(body)
  assert slack.verify_at(
      "8f742231b10e8888abcd99yyyzzz85a5",
      headers,
      body,
      1_531_430_000,
    )
    == Error(hookseal.TimestampOutOfRange)
}

pub fn shopify_test() {
  let body = <<"{\"id\":1}":utf8>>
  let sig = "1GxccvotnkOedTjSm8S0m/VA3yAUKshyqT52ccNYHj4="
  let headers = [#("X-Shopify-Hmac-Sha256", sig)]
  assert shopify.sign("shpss_test", body) == sig
  assert shopify.verify("shpss_test", headers, body) == Ok(body)
  assert shopify.verify("shpss_other", headers, body)
    == Error(hookseal.NoMatchingSignature)
}

// Vector from the Standard Webhooks spec.
pub fn asymmetric_test() {
  let secret_key = "whsk_4uKPjji/dhB8w6GW3YYDnIMYvXcdHrvH6lidTr4Z+EY="
  let public_key = "whpk_uWKK13PfwqyOgrqT0OrWKcS2uVD7e89+oUKnkoPjx7w="
  let endpoint = "ep_2fVZdC8Kx9TR4ZoCqHWt3NnLgRb"
  let id = "msg_2KWPBgLlAfxdpx2AI54pPJ85f4W"
  let body = <<
    "{\"type\":\"contact.created\",\"timestamp\":\"2022-11-03T20:26:10.344522Z\",\"data\":{\"id\":\"1f81eb52-5198-4599-803e-771906343485\"}}":utf8,
  >>
  let sig =
    "v2a,kG9XaxZjAEpKB8KeQQb5G1Xp73YH5Rf5gxoWe7cg1kYMiyspdtZXe9w+dAwKeOurAwxfqmlOG/QR4m9s37DzAg=="

  assert asymmetric.public_key(secret_key) == Ok(public_key)
  assert asymmetric.sign(secret_key, endpoint, id, 1_674_087_231, body)
    == Ok(sig)

  let headers = [
    #("webhook-id", id),
    #("webhook-timestamp", "1674087231"),
    #(
      "webhook-signature",
      "v1,K5oZfzN95Z9UVu1EsfQmfVNQhnkZ2pj9o9NDN/H/pI4= " <> sig,
    ),
  ]
  let #(_, other_key) = asymmetric.generate_key_pair()
  // Any trusted key may match (rotation).
  assert asymmetric.verify_at(
      [other_key, public_key],
      endpoint,
      headers,
      body,
      1_674_087_231,
    )
    == Ok(body)
  // Signed for another endpoint.
  assert asymmetric.verify_at(
      [public_key],
      "ep_other",
      headers,
      body,
      1_674_087_231,
    )
    == Error(hookseal.NoMatchingSignature)
  assert asymmetric.verify_at(
      [other_key],
      endpoint,
      headers,
      body,
      1_674_087_231,
    )
    == Error(hookseal.NoMatchingSignature)
  assert asymmetric.verify_at(
      ["whpk_short"],
      endpoint,
      headers,
      body,
      1_674_087_231,
    )
    == Error(hookseal.InvalidSecret)
}

pub fn asymmetric_roundtrip_test() {
  let #(secret_key, public_key) = asymmetric.generate_key_pair()
  let body = <<"hello":utf8>>
  let assert Ok(headers) = asymmetric.headers(secret_key, "ep_1", "msg_1", body)
  assert asymmetric.verify([public_key], "ep_1", headers, body) == Ok(body)
}

// Vector from the Svix docs, with svix- headers.
pub fn svix_headers_test() {
  let body = <<"{\"event_type\":\"ping\",\"data\":{\"success\":true}}":utf8>>
  let headers = [
    #("svix-id", "msg_loFOjxBNrRLzqYUf"),
    #("svix-timestamp", "1731705121"),
    #("svix-signature", "v1,rAvfW3dJ/X/qxhsaXPOyyCGmRKsaKWcsNccKXlIktD0="),
  ]
  assert standard.verify_at(
      "whsec_plJ3nmyCDGBKInavdOK15jsl",
      headers,
      body,
      1_731_705_121,
    )
    == Ok(body)
}

// Expected values below were computed with Python's hmac module and the
// OpenSSL CLI, from each sender's documented scheme.

pub fn paddle_test() {
  let body = <<"{\"event_id\":\"evt_1\"}":utf8>>
  let sig =
    "ts=1671552777;h1=9a62cc502557c2fe7a0d0a6a9d5bd0ae459e6c77d367478d8e845c6450c71b9d"
  assert paddle.sign("pdl_ntfset_test", 1_671_552_777, body) == sig
  let headers = [#("Paddle-Signature", "ts=1671552777;h1=old;" <> sig)]
  assert paddle.verify_at("pdl_ntfset_test", headers, body, 1_671_552_780)
    == Ok(body)
  assert paddle.verify_at("pdl_ntfset_test", headers, body, 1_671_552_790)
    == Error(hookseal.TimestampOutOfRange)
}

pub fn calendly_test() {
  let body = <<"{\"event\":\"invitee.created\"}":utf8>>
  let sig =
    "t=1700000000,v1=79090e41d3aafb2ee4f4e62ea85ac5583129967f2ecfcbd4ed90ac62da5f9bd5"
  assert calendly.sign("cal_key", 1_700_000_000, body) == sig
  let headers = [#("calendly-webhook-signature", sig)]
  assert calendly.verify_at("cal_key", headers, body, 1_700_000_100) == Ok(body)
  assert calendly.verify_at("cal_key", headers, body, 1_700_000_200)
    == Error(hookseal.TimestampOutOfRange)
}

pub fn discord_test() {
  let public_key =
    "b57a1979e1f163f97c918c6b4ec1be9ccfa96d3f8e2b17b0a1756630027d475e"
  let body = <<"{\"type\":1}":utf8>>
  let sig =
    "a097f351ebe257bf34a512c11939e4534edf2cc9c75d2fab203f28902e78f387e8ee76f23dd066271243599f7cacc188e7515f0b8c561a9b8e1160ec73cf0b0d"
  let headers = [
    #("x-signature-ed25519", sig),
    #("x-signature-timestamp", "1700000000"),
  ]
  assert discord.verify(public_key, headers, body) == Ok(body)
  assert discord.verify(public_key, headers, <<"{\"type\":2}":utf8>>)
    == Error(hookseal.NoMatchingSignature)
  let bad = [#("x-signature-ed25519", "zz"), #("x-signature-timestamp", "1")]
  assert discord.verify(public_key, bad, body)
    == Error(hookseal.NoMatchingSignature)
  assert discord.verify("abc", headers, body) == Error(hookseal.InvalidSecret)
}

pub fn linear_test() {
  let body = <<"{\"action\":\"create\"}":utf8>>
  let sig = "ef286fd80de4d6809d25be74649b6f80b4c3f991d4256dd89f1595d21b3ca413"
  assert linear.sign("lin_wh_test", body) == sig
  assert linear.verify("lin_wh_test", [#("linear-signature", sig)], body)
    == Ok(body)
}

pub fn typeform_test() {
  let body = <<"{\"form_response\":{}}":utf8>>
  let sig = "sha256=fXCRE7sqrD1oMoMFkhFNE8/dsThUfuln5o4HOcXTZrs="
  assert typeform.sign("tf_secret", body) == sig
  assert typeform.verify("tf_secret", [#("Typeform-Signature", sig)], body)
    == Ok(body)
}

pub fn gitlab_test() {
  let headers = [#("X-Gitlab-Token", "glt_secret")]
  assert gitlab.verify("glt_secret", headers, <<>>) == Ok(<<>>)
  assert gitlab.verify("glt_other", headers, <<>>)
    == Error(hookseal.NoMatchingSignature)
}

pub fn zoom_test() {
  let body = <<"{\"event\":\"meeting.started\"}":utf8>>
  let sig =
    "v0=c3953ac754660851d09791f1ee937fa7f907f6854934afbf4b4ee3c1d075d0ed"
  assert zoom.sign("zoom_secret", 1_658_940_994, body) == sig
  let headers = [
    #("x-zm-request-timestamp", "1658940994"),
    #("x-zm-signature", sig),
  ]
  assert zoom.verify("zoom_secret", headers, body) == Ok(body)
  assert zoom.validation_token("zoom_secret", "qgg8vlvZRS6UYooatFL8Aw")
    == "46a324cfb7c2ec760e4cd561586a53aadb6fc7561eb8d626d6ee1b71d808b3c0"
}

// Accepted by squareup 47's verify_signature.
pub fn square_test() {
  let body = <<"{\"id\":\"evt_1\",\"note\":\"café\"}":utf8>>
  let sig = "ARArhDhG+3TDQHIJ/jf8PiDZziUWMFmYs5GTMIm9bPQ="
  let url = "https://example.com/square"
  assert square.sign("sq_key", url, body) == sig
  let headers = [#("x-square-hmacsha256-signature", sig)]
  assert square.verify("sq_key", url, headers, body) == Ok(body)
  assert square.verify("sq_key", url <> "/", headers, body)
    == Error(hookseal.NoMatchingSignature)
}

pub fn hubspot_test() {
  let body = <<"[]":utf8>>
  // HubSpot decodes %3A, %2F, ... before signing, but not other escapes.
  assert hubspot.sign("s", "POST", "https://x.com/a%3Ab%2c", 1, body)
    == hubspot.sign("s", "POST", "https://x.com/a:b,", 1, body)
  assert hubspot.sign("s", "POST", "https://x.com/a%20b", 1, body)
    != hubspot.sign("s", "POST", "https://x.com/a b", 1, body)
  let ms = 1_700_000_000_000
  let headers = [
    #(
      "x-hubspot-signature-v3",
      hubspot.sign("s", "POST", "https://x.com/h", ms, body),
    ),
    #("x-hubspot-request-timestamp", "1700000000000"),
  ]
  assert hubspot.verify_at(
      "s",
      "POST",
      "https://x.com/h",
      headers,
      body,
      1_700_000_299,
    )
    == Ok(body)
  assert hubspot.verify_at(
      "s",
      "POST",
      "https://x.com/h",
      headers,
      body,
      1_700_000_301,
    )
    == Error(hookseal.TimestampOutOfRange)
}

pub fn twilio_body_hash_test() {
  let url = "https://x.com/e?bodySHA256=00"
  let headers = [#("x-twilio-signature", twilio.sign("t", url, []))]
  assert twilio.verify("t", url, headers, <<"{}":utf8>>)
    == Error(hookseal.NoMatchingSignature)
  let headers = [
    #("x-twilio-signature", "x"),
    #("x-twilio-webhooks-signature-settings", "algorithm=MD5"),
  ]
  assert twilio.verify("t", "https://x.com", headers, <<>>)
    == Error(hookseal.MalformedHeader("x-twilio-webhooks-signature-settings"))
}

// Examples from the Standard Webhooks endpoint verification extension.
pub fn endpoint_verification_test() {
  let challenge = "0njH7N3kV5eXPB+/eh+eoA2Ahvz2JgNp0iC/BLOl6yM="
  let v1 = "v1,2WoO4Z1kjgoudcvk4PX/8LDD6FNJDEUHMtYqZpNx/FA="
  assert standard.challenge_response(std_secret, challenge) == Ok(v1)
  assert standard.verify_challenge_response(std_secret, challenge, v1)
    == Ok(Nil)
  assert standard.verify_challenge_response(
      std_secret,
      challenge,
      v1 <> " " <> v1,
    )
    == Error(hookseal.NoMatchingSignature)

  let pk = "whpk_uWKK13PfwqyOgrqT0OrWKcS2uVD7e89+oUKnkoPjx7w="
  let ep = "ep_2fVZdC8Kx9TR4ZoCqHWt3NnLgRb"
  let v2a = "v2a,t0RDFhzk7OtVzgvMsjuXnodSWuby2BVX+zPqw2/ksUk="
  assert asymmetric.challenge_response(pk, ep, challenge) == Ok(v2a)
  assert asymmetric.verify_challenge_response(pk, ep, challenge, v2a) == Ok(Nil)
  assert asymmetric.verify_challenge_response(pk, "ep_other", challenge, v2a)
    == Error(hookseal.NoMatchingSignature)

  let assert Ok(<<_:bytes-size(32)>>) =
    bit_array.base64_decode(standard.generate_challenge())
}
