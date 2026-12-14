# wisp_receiver

A [wisp](https://hexdocs.pm/wisp/) server that verifies Stripe and GitHub webhooks with hookseal.

```sh
STRIPE_WEBHOOK_SECRET=whsec_... GITHUB_WEBHOOK_SECRET=... gleam run
```

It listens on port 8000 and accepts `POST /webhooks/stripe` and `POST /webhooks/github`. Valid requests get 200; a bad signature, a missing header or a replayed Stripe event gets 401, and the reason is logged.

To try it with real events, forward them with the Stripe CLI:

```sh
stripe listen --forward-to localhost:8000/webhooks/stripe
```
