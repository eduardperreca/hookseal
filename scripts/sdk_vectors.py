"""Write test/sdk_vectors_test.gleam: requests signed by each sender's own SDK.

    python -m venv .venv
    .venv/bin/pip install stripe 'standardwebhooks[asymmetric]' svix pynacl slack_sdk twilio hubspot-api-client
    .venv/bin/python scripts/sdk_vectors.py > test/sdk_vectors_test.gleam
    gleam format test
"""

from datetime import datetime, timezone
from importlib.metadata import version

import nacl.signing
import standardwebhooks
import stripe
import svix.webhooks
from hubspot.utils.signature import Signature
from slack_sdk.signature import SignatureVerifier
from twilio.request_validator import RequestValidator

TS = 1_700_000_000
WHEN = datetime.fromtimestamp(TS, timezone.utc)
BODY = '{"id":"evt_1","amount":4200,"note":"café"}'


def g(s):
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def headers(pairs):
    return "[" + ", ".join(f"#({g(k)}, {g(v)})" for k, v in pairs) + "]"


tests = []


def case(name, sdk, call):
    tests.append(f"// Signed by {sdk} {version(sdk)}.\npub fn {name}_test() {{\n  assert {call} == Ok(body)\n}}")


secret = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"
sig = standardwebhooks.Webhook(secret).sign("msg_1", WHEN, BODY)
h = headers([("webhook-id", "msg_1"), ("webhook-timestamp", str(TS)), ("webhook-signature", sig)])
case("standard", "standardwebhooks", f"standard.verify_at({g(secret)}, {h}, body, {TS})")

sig = svix.webhooks.Webhook(secret).sign("msg_1", WHEN, BODY)
h = headers([("svix-id", "msg_1"), ("svix-timestamp", str(TS)), ("svix-signature", sig)])
case("svix", "svix", f"standard.verify_at({g(secret)}, {h}, body, {TS})")

sk = "whsk_4uKPjji/dhB8w6GW3YYDnIMYvXcdHrvH6lidTr4Z+EY="
pk = "whpk_uWKK13PfwqyOgrqT0OrWKcS2uVD7e89+oUKnkoPjx7w="
sig = standardwebhooks.WebhookAsymmetricSigner(sk).sign("ep_1", "msg_1", WHEN, BODY)
h = headers([("webhook-id", "msg_1"), ("webhook-timestamp", str(TS)), ("webhook-signature", sig)])
case("asymmetric", "standardwebhooks", f"asymmetric.verify_at([{g(pk)}], \"ep_1\", {h}, body, {TS})")

sig = stripe.WebhookSignature._compute_signature(f"{TS}.{BODY}", "whsec_stripe")
h = headers([("stripe-signature", f"t={TS},v1={sig}")])
case("stripe", "stripe", f"stripe.verify_at(\"whsec_stripe\", {h}, body, {TS})")

sig = SignatureVerifier("slack_secret").generate_signature(timestamp=str(TS), body=BODY)
h = headers([("x-slack-request-timestamp", str(TS)), ("x-slack-signature", sig)])
case("slack", "slack_sdk", f"slack.verify_at(\"slack_secret\", {h}, body, {TS})")

key = nacl.signing.SigningKey(bytes(range(32)))
sig = key.sign(f"{TS}{BODY}".encode()).signature.hex()
h = headers([("x-signature-ed25519", sig), ("x-signature-timestamp", str(TS))])
case("discord", "PyNaCl", f"discord.verify({g(key.verify_key.encode().hex())}, {h}, body)")

sig = Signature.get_signature("hs_secret", BODY, "v3", "https://example.com/hooks/hubspot?portal=7", "POST", str(TS * 1000))
h = headers([("x-hubspot-signature-v3", sig), ("x-hubspot-request-timestamp", str(TS * 1000))])
case("hubspot", "hubspot-api-client", f"hubspot.verify_at(\"hs_secret\", \"POST\", \"https://example.com/hooks/hubspot?portal=7\", {h}, body, {TS})")

# Twilio: form POST, JSON with bodySHA256, port added by Twilio, SharedKey HMAC-SHA256.
v = RequestValidator("tw_token")
form = "To=%2B15551234567&From=%2B15557654321&Body=Hello+caf%C3%A9&Media=b&Media=a"
params = {"To": "+15551234567", "From": "+15557654321", "Body": "Hello café", "Media": ["b", "a"]}


class Multi(dict):
    def getall(self, k):
        x = self[k]
        return x if isinstance(x, list) else [x]


url = "https://example.com/sms?account=1"
sig = v.compute_signature(url, Multi(params))
assert v.validate(url, Multi(params), sig)
h = headers([("x-twilio-signature", sig)])
tests.append(f"""// Signed by twilio {version('twilio')}.
pub fn twilio_form_test() {{
  let form = <<{g(form)}:utf8>>
  assert twilio.verify("tw_token", {g(url)}, {h}, form) == Ok(form)
}}""")

sig = v.compute_signature("https://example.com:443/sms?account=1", Multi(params))
h = headers([("x-twilio-signature", sig)])
tests.append(f"""// Signed by twilio {version('twilio')}, with the port in the URL.
pub fn twilio_port_test() {{
  let form = <<{g(form)}:utf8>>
  assert twilio.verify("tw_token", {g(url)}, {h}, form) == Ok(form)
}}""")

json_url = "https://example.com/events?bodySHA256=" + v.compute_hash(BODY)
sig = v.compute_signature(json_url, {})
assert v.validate(json_url, BODY, sig)
h = headers([("x-twilio-signature", sig)])
case("twilio_json", "twilio", f"twilio.verify(\"tw_token\", {g(json_url)}, {h}, body)")

sig = RequestValidator("shared_secret").compute_signature(url, Multi(params), "HMAC_SHA256")
h = headers([("x-twilio-signature", sig), ("x-twilio-webhooks-signature-settings", "key=webhooks_sharedkey_1,algorithm=HMAC_SHA256")])
tests.append(f"""// Signed by twilio {version('twilio')}, with a SharedKey and HMAC-SHA256.
pub fn twilio_shared_key_test() {{
  let form = <<{g(form)}:utf8>>
  assert twilio.verify("shared_secret", {g(url)}, {h}, form) == Ok(form)
}}""")

print("""//// Generated by scripts/sdk_vectors.py: each request is signed by the
//// sender's own SDK. Do not edit by hand.

import hookseal/discord
import hookseal/hubspot
import hookseal/slack
import hookseal/standard
import hookseal/standard/asymmetric
import hookseal/stripe
import hookseal/twilio
""")
print(f"const body = <<{g(BODY)}:utf8>>\n")
print("\n\n".join(tests))
