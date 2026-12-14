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

| Sender | Module | Replay window |
| --- | --- | --- |
| [Standard Webhooks](https://www.standardwebhooks.com): Svix, Resend, Clerk, GitLab signing tokens, and any sender that follows the spec | `hookseal/standard` | 5 min |
| Standard Webhooks with Ed25519 (`v2a`) signatures | `hookseal/standard/asymmetric` | 5 min |
| Stripe | `hookseal/stripe` | 5 min |
| GitHub | `hookseal/github` | none, no timestamp sent |
| Slack | `hookseal/slack` | 5 min |
| Shopify | `hookseal/shopify` | none, no timestamp sent |
| Paddle Billing | `hookseal/paddle` | 5 s, as in Paddle's SDKs |
| Discord interactions | `hookseal/discord` | none documented |
| Linear | `hookseal/linear` | check `webhookTimestamp` in the body |
| Calendly | `hookseal/calendly` | 3 min |
| Zoom | `hookseal/zoom` | none documented |
| Typeform | `hookseal/typeform` | none, no timestamp sent |
| GitLab secret tokens | `hookseal/gitlab` | none, no timestamp sent |

`standard` reads both the `webhook-` headers of the spec and the `svix-` headers that Svix-based senders use.

Every module has the same `verify(secret, headers, body)`. Discord takes your application's public key instead of a secret, and `asymmetric` takes a list of public keys plus an endpoint id. Headers are a `List(#(String, String))`, which is what `gleam_http` and `wisp` give you, and the body is the raw `BitArray`. On success `verify` returns the body, ready to decode. HMAC signatures are compared in constant time.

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

The modules for HMAC senders have a `sign` that produces the header value the sender would send, so you can test your endpoint without the real service:

```gleam
let header = stripe.sign(secret, timestamp: 1_700_000_000, body:)
```

For senders with a replay window, `verify_at` takes the current time as an argument, so you can test the timestamp check too.

Zoom also needs a response to its endpoint URL validation: `zoom.validation_token(secret, plain_token)` gives the `encryptedToken`.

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
