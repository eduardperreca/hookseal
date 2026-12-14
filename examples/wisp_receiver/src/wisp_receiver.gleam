//// A wisp server that receives Stripe and GitHub webhooks.
////
////     STRIPE_WEBHOOK_SECRET=whsec_... GITHUB_WEBHOOK_SECRET=... gleam run

import envoy
import gleam/bit_array
import gleam/erlang/process
import gleam/http
import gleam/int
import gleam/string
import hookseal/github
import hookseal/stripe
import mist
import wisp.{type Request, type Response}
import wisp/wisp_mist

pub fn main() {
  wisp.configure_logger()
  let assert Ok(stripe_secret) = envoy.get("STRIPE_WEBHOOK_SECRET")
  let assert Ok(github_secret) = envoy.get("GITHUB_WEBHOOK_SECRET")

  let assert Ok(_) =
    handle(_, stripe_secret, github_secret)
    |> wisp_mist.handler(wisp.random_string(64))
    |> mist.new
    |> mist.port(8000)
    |> mist.start

  process.sleep_forever()
}

fn handle(
  req: Request,
  stripe_secret: String,
  github_secret: String,
) -> Response {
  use <- wisp.log_request(req)
  use <- wisp.require_method(req, http.Post)
  // Verify the raw bytes, before any JSON parsing.
  use body <- wisp.require_bit_array_body(req)

  let verified = case wisp.path_segments(req) {
    ["webhooks", "stripe"] ->
      Ok(stripe.verify(stripe_secret, req.headers, body))
    ["webhooks", "github"] ->
      Ok(github.verify(github_secret, req.headers, body))
    _ -> Error(Nil)
  }

  case verified {
    Ok(Ok(body)) -> {
      // Decode and handle the event here.
      wisp.log_info(
        "verified " <> int.to_string(bit_array.byte_size(body)) <> " bytes",
      )
      wisp.ok()
    }
    Ok(Error(error)) -> {
      // Log the reason, but do not send it back.
      wisp.log_warning("rejected webhook: " <> string.inspect(error))
      wisp.response(401)
    }
    Error(Nil) -> wisp.not_found()
  }
}
