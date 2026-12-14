# Changelog

## 0.3.0

- `standard` accepts the `svix-` headers sent by Svix, Resend and Clerk. Before, their webhooks failed with `MissingHeader`.
- New senders: Paddle, Calendly, Discord, Linear, Typeform, Zoom, GitLab secret tokens.
- `zoom.validation_token` for Zoom's endpoint URL validation.

## 0.2.0

- Shopify.
- Standard Webhooks asymmetric signatures (`v2a`, Ed25519) in `hookseal/standard/asymmetric`.
- Tests run on the JavaScript target in CI.

## 0.1.0

- Standard Webhooks, Stripe, GitHub and Slack.
