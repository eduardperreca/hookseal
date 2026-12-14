//// [GitLab](https://docs.gitlab.com/user/project/integrations/webhooks/)
//// secret tokens: the token is sent as is in `X-Gitlab-Token`, with no
//// signature over the body.
////
//// GitLab now recommends signing tokens instead, which follow Standard
//// Webhooks: verify those with `hookseal/standard`.

import gleam/crypto
import gleam/result
import hookseal.{type Error}

/// Check the `X-Gitlab-Token` header against your token. Returns the body.
pub fn verify(
  token token: String,
  headers headers: List(#(String, String)),
  body body: BitArray,
) -> Result(BitArray, Error) {
  use value <- result.try(hookseal.header(headers, "x-gitlab-token"))
  case crypto.secure_compare(<<token:utf8>>, <<value:utf8>>) {
    True -> Ok(body)
    False -> Error(hookseal.NoMatchingSignature)
  }
}
