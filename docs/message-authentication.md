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
  It is also called **data origin authentication**: checking that a piece of data was really made by
  the holder of a certain key. "Origin" means who made the data, not who delivered it or which
  network address it came from.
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

## ID tokens are for the client, not for this server

An ID token tells a client who logged in. It comes from OpenID Connect, and is not for calling an API:

| | ID token | Access token |
| --- | --- | --- |
| Who reads it | The client, such as the backend of a web application | The API, such as this server |
| What it says | Who the user is, and when and how they logged in | What the caller may do |
| Audience (`aud`) | The client's ID | The API |

**This server refuses an ID token**, because it accepts only tokens of the type `at+jwt`. Otherwise a token that
shows who logged in could be used to call the API. The server reads the user from `sub` in the access token.

With FAPI 2.0, a client gets an ID token like this:

1. It asks for the scope `openid` in its pushed authorization request, and can add a `nonce`.
2. The user logs in, and the browser brings back only a code.
3. The client sends the code to the token endpoint. The answer has the access token and the ID token.
4. The client [checks the ID token](https://openid.net/specs/openid-connect-core-1_0.html#IDTokenValidation):
   the issuer, the audience, the expiry, and the `nonce` if it sent one. It knows the user by `iss` and `sub`
   together, because another issuer can use the same `sub`.

A client needs one only to know who the user is, or how they logged in. FAPI 2.0
[requires OpenID Connect](https://openid.net/specs/fapi-security-profile-2_0-final.html#section-5.3.2.3) only for
that. Leave it out when a client only calls an API, or when two services talk to each other.

In FAPI 1.0, an ID token could go through the browser, where it can end up in the history or in a log. So it
sometimes had to be encrypted (JWE). In FAPI 2.0 it goes straight to the client inside TLS, and that reason is
gone. Encrypting it is still useful to hide it from a proxy that ends TLS. Against traffic that is recorded now
and read later, it is as safe as that TLS connection: see layer 1 in the next section.

## What FAPI 2.0 relies on, and what could break it

The steps of FAPI 2.0 (signed requests, tokens bound to a key, PKCE) have no known break. What ages is the
cryptography under them. It has three layers, and each ages differently. This is the state of 1 January 2027:

| Layer | What FAPI 2.0 requires | Against a quantum computer | Risk today |
| --- | --- | --- | --- |
| 1. Connections (TLS) | TLS 1.2 or later, set up as in [BCP 195](https://www.rfc-editor.org/info/bcp195) | The key exchange is safe with `X25519MLKEM768` ([RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html)), in TLS 1.3 only. Certificates are still signed with RSA or ECDSA | Traffic recorded now could be read later. This matters for data that stays secret for years, and less for tokens that soon expire |
| 2. Signed JWTs: access tokens, DPoP proofs, client assertions | PS256, ES256 or EdDSA with Ed25519 | Not safe. ML-DSA would be, and FAPI 2.0 does not allow it yet | Who computes a private key can sign as its owner. ES256 and Ed25519 come first: see the next section |
| 3. Random values and hashes: authorization codes, refresh tokens, PKCE, key thumbprints | At least 128 bits of randomness, and S256 for PKCE | No known practical attack | Low. A broken curve does not help to guess a random value or to reverse SHA-256 |

What this means for this server:

- **Connections from clients** end at the reverse proxy. `deploy/nginx.conf` and `deploy/haproxy.cfg` set no
  curves, so with OpenSSL 3.5 or later they use `X25519MLKEM768` with every client that offers it. They refuse
  TLS 1.2, which will [never get post-quantum cryptography](https://www.rfc-editor.org/rfc/rfc9851.html).
- **To see how many clients use it**, add the key exchange to the proxy's access log:
  `"tls_group":"$ssl_curve"` in the `log_format` of nginx, or `%(tls_group)[ssl_fc_curve]` in the `log-format`
  of HAProxy. It says `X25519MLKEM768`, or for example `X25519` for a client that does not offer it.
- **The connection from the proxy to the server** is plain HTTP, so none of this protects it. Who can record
  traffic inside that network can read access tokens and answers today, without a quantum computer. Encrypt it, for
  example with a service mesh or with WireGuard between the nodes, as `deploy/deployment.yml` says. Then
  check its key exchange too: [WireGuard](https://www.wireguard.com/protocol/) uses Curve25519, which a quantum
  computer could break, unless you also give it a pre-shared key. `deploy/network-policy.yml` limits who can
  connect, and encrypts nothing. A CDN in front of the proxy adds one more connection to check.
- **Connections to the authorization server** use Java's TLS. The Java version in our `Dockerfile` offers
  `X25519MLKEM768` first, and it is used if the other side supports it.
- **Access tokens** are signed JWTs here, also when introspection is on. So they belong to layer 2, not to
  layer 3.
- **Only TLS 1.3 is used**, by the image and by both proxy examples. This is our own rule: FAPI 2.0 also allows
  TLS 1.2, and [RFC 9852](https://www.rfc-editor.org/rfc/rfc9852.html) requires 1.3 only for new protocols. A
  client, authorization server or database without TLS 1.3 cannot connect.

### Layer 1 has three parts of its own

[RFC 9846](https://www.rfc-editor.org/rfc/rfc9846.html) replaced RFC 8446 as the definition of TLS 1.3 in July
2026. It is a small update with the same version number, and the two work together. TLS 1.3 chooses three things
separately, and each gets its post-quantum version at its own time:

| Part of TLS 1.3 | Used now | Post-quantum version | What an attacker with a quantum computer could do |
| --- | --- | --- | --- |
| Key exchange: agrees on a secret for this connection | X25519, P-256 | **Ready.** `X25519MLKEM768` is a standard ([RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html)), and on by default here | Read traffic that was recorded earlier. So this part comes first |
| Certificate: proves who the server is | RSA, ECDSA | **Not ready.** ML-DSA certificates have a standard ([RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html)). Their [use in TLS](https://datatracker.ietf.org/doc/draft-ietf-tls-mldsa/) is approved and not published yet, and [public certificate authorities](https://cabforum.org/working-groups/server/baseline-requirements/requirements/) may use only RSA and ECDSA keys | Pretend to be the server, from then on. Not read earlier traffic |
| Encryption of the data, with the keys from the first part | AES-GCM, ChaCha20-Poly1305 | **Not needed.** NIST expects [AES-128 to stay secure for decades](https://csrc.nist.gov/projects/post-quantum-cryptography/faqs) | Nothing practical |

Each part has its own messages when a connection starts
([RFC 9846, section 2](https://www.rfc-editor.org/rfc/rfc9846.html#section-2)):

1. **Key exchange:** `ClientHello` and `ServerHello` agree on the shared secret, with the extensions
   `supported_groups` and `key_share`. Anyone on the way can read these two, and so see which key exchange is used.
2. **Certificate:** `Certificate` is public, so sending it proves nothing. `CertificateVerify` is the proof: a
   signature over the handshake with the private key. With mutual TLS, the server first sends
   `CertificateRequest`, and the client then sends the same two messages.
3. **Encryption:** everything after `ServerHello` is encrypted, the certificate included. `Finished` is a MAC over
   the whole handshake. Application data has keys of its own.

For a FAPI 2.0 deployment, this means:

- **Key exchange** is work for whoever runs the proxy, not for the API. Both sides have to support it, and each
  connection on the way has its own.
- **Certificates** cannot change until the certificate authorities and the clients do. They also get larger: a
  simple test certificate takes about 350 bytes with P-256, 750 with RSA and 3,900 with ML-DSA-44, and a server
  sends more than one. Until then, renew them automatically, so that changing them later is easy.
- **Early data (0-RTT)** stays off. With it, a client that connected before sends data in its first message, before
  the new key exchange. That data
  [can be replayed, and read later if the older key leaks](https://www.rfc-editor.org/rfc/rfc9846.html#section-2.3).
  It is off by default: do not set `ssl_early_data` in nginx or `allow-0rtt` in HAProxy, and check your CDN. This
  server would refuse a replayed DPoP proof, but that should not be the only defense.
- **Someone who can pretend to be the server** sees access tokens. DPoP stops them from making new requests with a
  token, but not from reading or changing the requests and answers that pass through them.

## Which signature algorithm to use

**Use PS256, and stop using ES256 and Ed25519.** This is the state of 1 January 2027:

| Algorithm | Allowed by FAPI 2.0 | [NIST](https://csrc.nist.gov/projects/crypto-transitions) |
| --- | --- | --- |
| PS256 (RSA) | Yes | Deprecated after 2028, planned to end after 2032 |
| ES256 (P-256) | Yes | Deprecated now, and not for new signatures after 2027 |
| Ed25519 | Yes | Deprecated now, and not for new signatures after 2027 |
| ML-DSA | No | Recommended |

In December 2026, AI companies told the US government about new weaknesses in some cryptography that is in use.
How the attacks work is not public. The government
[did not see an immediate and widespread threat](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities),
but NIST then moved its dates forward. They bind only US federal agencies, and are good advice for others.

It matters most for the key of the authorization server. Its public key is there for everybody, and is often used
for months. Who can compute the private key from it can make an access token for any user, however short the tokens
live. To move to PS256, with RSA keys of 3072 bits:

1. Let the authorization server sign access tokens with PS256. Once the last other token has expired, set
   `ACCESS_TOKEN_ALGORITHMS=PS256`.
2. Change `CLIENT_PRIVATE_KEY` to an RSA key, and register its public key at the authorization server.
3. Let the clients sign their DPoP proofs with PS256. Then set `DPOP_ALGORITHMS=PS256`. Clients read in the
   metadata and in the `WWW-Authenticate` header which algorithms are accepted.

## Signatures that quantum computers cannot forge

A large enough quantum computer could compute the private key of an ES256, PS256 or Ed25519 key pair from
its public key, and then sign anything. ML-DSA is made to withstand that, and NIST is still confident in it after
the findings of December 2026. It is defined in [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), and
[RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html) says how to use it in JWTs.

**This server does not accept it yet.** The FAPI 2.0 Security Profile does not allow it, and the authorization
server, the clients and the library that reads the tokens have to support it as well.

There are three versions. The digits are the size of the grid of numbers that the algorithm works with.
A stronger one is also larger:

| Algorithm | Grid | At least as hard to break as | Signature | Public key |
| --- | --- | --- | --- | --- |
| ES256, for comparison | | Not safe from quantum computers | 64 bytes | 64 bytes |
| ML-DSA-44 | 4 × 4 | Finding two inputs with the same SHA-256 hash (category 2) | 2,420 bytes | 1,312 bytes |
| ML-DSA-65 | 6 × 5 | Finding an AES-192 key (category 3) | 3,309 bytes | 1,952 bytes |
| ML-DSA-87 | 8 × 7 | Finding an AES-256 key (category 5) | 4,627 bytes | 2,592 bytes |

A DPoP proof holds a signature and a public key, both in base64url. So with ML-DSA-44 it would take about
5 KB. This server accepts 16 KB for all headers together, the access token included.

`kty` in a JSON Web Key is the type of the key. This server uses `EC`, `RSA` and `OKP`. ML-DSA has the type
`AKP`, for "Algorithm Key Pair":

```json
{ "kty": "AKP", "alg": "ML-DSA-44", "pub": "unH59k4Ru..." }
```

- `alg` is optional for the other types, and required for `AKP`. So the key itself says which algorithm it
  is for.
- `alg` is also part of the key's thumbprint, which the other types do not have. An access token that is
  bound to such a key (`cnf.jkt`) is therefore bound to the algorithm too.
- The private key has one more field, `priv`. It must never be in a public key, such as the one in a DPoP
  proof.
