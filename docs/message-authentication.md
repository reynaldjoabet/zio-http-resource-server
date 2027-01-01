# Message authentication

Message authentication lets a receiver check that someone with the expected key produced a
message and that the protected parts have stayed intact. **Which parts are protected matters.**
This server verifies a DPoP proof on each protected request. The proof leaves the request body
and query parameters outside its signature.

Message authentication does not hide the content. That is the job of encryption.

## Four words that are easy to mix up

| Word | The question it answers | Example in this server |
| --- | --- | --- |
| Authenticity | Did this really come from who it says? | The authorization server signed the access token, not an attacker |
| Integrity | Was it changed on the way? | If one character of the token changes, the signature no longer fits |
| Confidentiality | Can others read it? | TLS hides the request on its way |
| Authorization | Is the caller allowed to do this? | The route requires the scope `profile:read`, and the token has it |

Authenticity and integrity go together. If someone could change a message unnoticed, nobody could say
that it still comes from the original sender. That is why a MAC or a signature gives both at once.

## Are we authenticating the message or the sender?

In cryptography, **authenticity** is a property, while **authentication** is the process of verifying
that property. An access token is authentic if the authorization server really made it. This server
authenticates the token by checking its signature.

Whether we authenticate the message or the sender is a separate question. The distinction matters
because the person who delivers a message may be different from the person who created it.

- **Message authentication** checks the message's origin and integrity. Did it come from the
  claimed source, and are the protected parts intact?
- **Entity authentication** checks the identity of the party taking part in an exchange.
  Is the person or service communicating with us now who they claim to be?

Suppose Alice signs a document and Bob forwards it a year later. If you trust the link between
Alice and her signing key, you can still verify her signature on the document. That signature
alone cannot tell you who forwarded the document or whether Alice is online now.

The same distinction applies to access tokens. A stolen token can still carry a valid signature
from the authorization server. To check that the caller holds the private key bound to the token,
this server also requires a fresh DPoP proof and rejects reuse of the same proof.

## How it works

With a shared secret key:

1. The sender computes a short tag from the message and the key: `tag = MAC(key, message)`.
2. The sender sends the message and the tag.
3. The receiver computes the tag again with the same key and compares the two. If they differ, it
   refuses the message.

Without the key, an attacker cannot make a valid tag for a changed message. A digital signature
gives the same protection with a key pair, so the receiver never holds the key that signs.

Compare tags in constant time, with `MessageDigest.isEqual` on the bytes. `==` on strings can stop
at the first difference, so the time it takes can leak how much of the tag was right. An attacker
could use that to guess a valid tag piece by piece.

| Method | Key | Detects changes | Shows who sent it |
| --- | --- | --- | --- |
| Hash (SHA-256) | None | Only accidental ones, because an attacker can compute a new hash | No |
| MAC (HMAC-SHA256, AES-CMAC) | One shared secret | Yes | Only that it was someone with the secret |
| Signature (ES256, PS256) | The private key signs, the public key verifies | Yes | The holder of the private key, and others can verify it too |

Authenticated encryption, such as AES-GCM, hides the content and authenticates it in one step.
It takes a key, a nonce and the message, and gives back the encrypted message and a tag, usually of
16 bytes. This nonce is a number that must never be used twice with the same key. It is not the DPoP
nonce described below.

## How a tag travels

A tag is only a few bytes, and a JWT is one of several formats that can carry it. The format is a
separate choice from the protection:

| Where | How the tag or signature travels |
| --- | --- |
| TLS 1.3 | At the end of each encrypted record, as raw bytes |
| This server's DPoP nonce | 8 bytes of time and a 32-byte HMAC tag, together in base64url. It is not a JWT |
| Signed requests to Amazon S3 | An HMAC in the `Authorization` header or the query string |
| Signed JWT (JWS) | The last part of `header.payload.signature` |
| Encrypted JWT (JWE) | The last part of `header.encryptedKey.iv.ciphertext.tag` |

Access tokens and DPoP proofs are signed JWTs. Nobody can change them unnoticed, but anyone who gets
one can read it. TLS is what hides them on the way.

## A payment example

Imagine an application built on this library accepts `POST /payments` with this JSON body.

```json
{
  "amount": 100,
  "currency": "USD",
  "recipient": "Alice"
}
```

If the amount changes to `10000` between a TLS-terminating proxy and the application, the method,
target path and access token can all stay the same. Checking the DPoP proof alone cannot detect
that change. A signature covering a digest of the original body would let the application detect
it before processing the payment.

This is how DPoP is meant to work, not a gap in this server.
[RFC 9449, section 11.7](https://www.rfc-editor.org/rfc/rfc9449.html#section-11.7) calls leaving out
the body and the general headers "an intentional design decision intended to keep DPoP simple to use",
and says that TLS gives enough protection in many setups.

## What this server checks

| Mechanism | What the receiver can verify |
| --- | --- |
| Access token signature | The issuer signed the JWT claims, including the binding to the client's key. |
| [DPoP proof](https://www.rfc-editor.org/rfc/rfc9449.html#section-4.3) | The holder of that key signed a proof matching the HTTP method, target URI without query or fragment, and access token hash. |
| Server nonce | A server holding the shared nonce key authenticated the issuance time with HMAC-SHA256. The server also checks the nonce age. |
| Replay protection | The proof's key thumbprint and proof ID (`jti`) have not already been recorded within the replay window. PostgreSQL shares this check across replicas. |

The authorization server signs access tokens, and this server verifies them with public keys, so it
can verify tokens but never create them. With a MAC such as `HS256`, every server that verifies
tokens could also forge them.

The [proof verifier](../src/main/scala/resourceserver/service/dpop/DpopProofVerifier.scala)
checks the client's digital signature using a public key. The
[nonce service](../src/main/scala/resourceserver/service/dpop/DpopNonceService.scala)
uses a [message authentication code](https://www.rfc-editor.org/rfc/rfc2104.html) (MAC).
It compares the tag with `MessageDigest.isEqual`.
Every server with the shared secret can both create and verify a nonce. A client can reuse a
valid nonce across distinct proofs. Each proof must have its own ID.

TLS protects confidentiality and integrity on each connection, usually with AES-GCM or
ChaCha20-Poly1305. That protection ends where TLS ends. In this deployment the proxy
terminates TLS, so the proxy-to-application connection needs its own protection. Restrict access
to the server as described in [Deploying](../README.md#deploying).

## Replay

A valid proof that somebody copies is still valid, so a signature alone does not stop it from being
sent again. [RFC 9449, section 11.1](https://www.rfc-editor.org/rfc/rfc9449.html#section-11.1)
describes two defenses. They apply to resource servers as well as authorization servers, and each
server checks the proofs that it receives itself.

| Defense | RFC 9449 | This server |
| --- | --- | --- |
| Accept a proof only for a limited time | Required | 60 seconds by default, and up to 10 seconds ahead of the server's clock |
| Accept each proof only once, by storing its `jti` | Optional, because servers without shared state may not be able to | Always |

This server stores a SHA-256 hash of the key thumbprint and the `jti`, never the proof itself. The
thumbprint is included so that one client cannot use up the `jti` of another. The entry is kept until
the proof has expired, plus a margin of one minute.

- **The check and the write are one step.** PostgreSQL inserts the hash only if it is not there yet.
  If the same proof arrives many times at once, one request is accepted. With a read followed by a
  write, two of them could pass.
- **All replicas must share the store.** With `PROOF_STORE=memory` each server only knows the proofs
  it has seen itself, so use it with a single server. A restart forgets them.
- **If the store cannot be reached, the request gets 503.** It is never accepted without the check.

Other products also store an identifier of each used proof:

- **Duende's JwtBearer library**, which protects APIs as this server does, keeps a hash of the `jti` in
  a cache. Several servers need a shared cache, such as Redis. It reads first and writes afterwards.
- **Keycloak** does it for the proofs sent to Keycloak itself, in one step. That does not protect
  your API: a proof sent to this server never passes through Keycloak.

This describes the source of Keycloak 26.8.2 and the `main` branch of Duende in January 2027.

## When a route needs a signed body

The library does not currently verify HTTP message signatures. For a route that must verify the
exact content sent by a client across intermediaries, an application could adopt
[HTTP Message Signatures](https://www.rfc-editor.org/rfc/rfc9421.html) together with
[`Content-Digest`](https://www.rfc-editor.org/rfc/rfc9530.html#section-2).

1. Agree on the required signed components. Include the method, target, content type, content
   digest and any query parameters or headers that affect the operation.
2. Verify the signature with a key trusted for the authenticated client. Enforce the required
   components and freshness rules. Account for any URL rewriting at the proxy.
3. Recompute the digest over the received content and compare it with the signed digest before
   acting on the body. A digest alone can be replaced along with the content.
4. Check authorization and enforce payment idempotency separately. A valid signature can be
   replayed, and a client can submit the same payment twice with two fresh proofs.
