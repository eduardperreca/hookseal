# hookseal

[![Package Version](https://img.shields.io/hexpm/v/hookseal)](https://hex.pm/packages/hookseal)
[![Hex Docs](https://img.shields.io/badge/hex-docs-ffaff3)](https://hexdocs.pm/hookseal/)

Verify the webhooks you receive and sign the ones you send. Gleam, on Erlang and JavaScript.

```gleam
import hookseal/stripe

pub fn handle(req: Request(BitArray)) {
  case stripe.verify(secret, req.headers, req.body) {
    Ok(body) -> process(body)
    Error(_) -> response.new(400)
  }
}
```

```sh
gleam add hookseal
```

## Supported senders

| Module | Headers | Replay check |
| --- | --- | --- |
| `hookseal/standard` | `webhook-id`, `webhook-timestamp`, `webhook-signature` | 5 min |
| `hookseal/stripe` | `Stripe-Signature` | 5 min |
| `hookseal/github` | `X-Hub-Signature-256` | none (GitHub sends no timestamp) |
| `hookseal/slack` | `X-Slack-Signature`, `X-Slack-Request-Timestamp` | 5 min |
| `hookseal/shopify` | `X-Shopify-Hmac-Sha256` | none (Shopify sends no timestamp) |
| `hookseal/standard/asymmetric` | same as `standard`, `v2a` Ed25519 signatures | 5 min |

[Standard Webhooks](https://www.standardwebhooks.com) covers Svix and the services built on it (Resend, Clerk, and others), and any sender that follows the spec.

Every module has the same `verify(secret, headers, body)`, except `asymmetric.verify`, which takes a list of public keys and the endpoint id instead of a secret. It takes the headers as a `List(#(String, String))`, which is what `gleam_http` and `wisp` give you, and the raw body as a `BitArray`. On success it returns the body, ready to decode. Signatures are compared in constant time.

Verify the raw bytes. If you parse the JSON and encode it again, the signature will not match.

## With wisp

```gleam
use body <- wisp.require_bit_array_body(req)
case github.verify(secret, req.headers, body) {
  Ok(body) -> handle_push(body)
  Error(_) -> wisp.response(401)
}
```

## Sending webhooks

If your service sends webhooks to customers, sign them with the Standard Webhooks spec. Your customers can then verify them with any Standard Webhooks library, in any language.

```gleam
import hookseal/standard

// Once per customer endpoint. Store it and show it to the customer.
let secret = standard.generate_secret()

// Per delivery. The id must stay the same across retries.
let assert Ok(headers) = standard.headers(secret, "msg_2Lq9", body)
```

With a shared secret, anyone who can verify can also sign. If that matters, use asymmetric signatures: one key pair per environment, and each customer gets the public key plus an endpoint id.

```gleam
import hookseal/standard/asymmetric

// Once. Keep the secret key on your side.
let #(secret_key, public_key) = asymmetric.generate_key_pair()

// Per delivery. The endpoint id is not sent: the customer already has it.
let assert Ok(headers) =
  asymmetric.headers(secret_key, endpoint_id: "ep_7Hd2", id: "msg_2Lq9", body:)

// On the customer's side.
asymmetric.verify([public_key], endpoint_id: "ep_7Hd2", headers:, body:)
```

To rotate keys, call `asymmetric.sign` with the old and the new key, put both results in `webhook-signature` separated by a space, and have customers trust both public keys until the switch is done.

## Testing your handler

Each module has a `sign` that produces the header value the sender would send, so you can test your endpoint without the real service:

```gleam
let header = stripe.sign(secret, timestamp: 1_700_000_000, body:)
```

`verify_at` takes the current time as an argument, so you can test the timestamp check too.

## Errors

```gleam
pub type Error {
  MissingHeader(name: String)
  MalformedHeader(name: String)
  InvalidSecret
  TimestampOutOfRange
  NoMatchingSignature
}
```

Respond with 400 or 401 and do not echo the reason to the caller.

## License

MIT
