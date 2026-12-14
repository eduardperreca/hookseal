import gleeunit
import hookseal
import hookseal/github
import hookseal/slack
import hookseal/standard
import hookseal/stripe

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
