-module(hookseal_ffi).
-export([ed25519_sign/2, ed25519_verify/3, ed25519_public_key/1]).

ed25519_sign(Seed, Msg) ->
    crypto:sign(eddsa, none, Msg, [Seed, ed25519]).

ed25519_verify(Pub, Msg, Sig) ->
    try crypto:verify(eddsa, none, Msg, Sig, [Pub, ed25519])
    catch _:_ -> false
    end.

ed25519_public_key(Seed) ->
    {Pub, _} = crypto:generate_key(eddsa, ed25519, Seed),
    Pub.
