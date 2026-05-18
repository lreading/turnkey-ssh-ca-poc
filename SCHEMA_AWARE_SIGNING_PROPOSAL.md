## Schema-Aware Signing: Verification Over Trust

This POC proves Turnkey can custody an OpenSSH CA key and sign JIT certificates without exposing private key material.

It also identifies a policy gap in raw payload signing: Turnkey can authorize use of the CA key, but policy cannot verify the contents of the OpenSSH certificate request such as Unix user, principals, certificate options, validity window, etc.

The whitepaper correctly identifies that signing requests without any validation or context about what is being decrypted or signed only requires a downstream compromise, not a compromise of the key material itself. In this use-case, Turnkey is protecting the key, but not yet verifying the full signing perimeter for this workflow.

Schema-aware signing would close that gap. With a typed schema such as `turnkey.openssh.user_cert.v1`, Turnkey policy could inspect the certificate fields before signing and enforce authorization inside Turnkey’s trusted policy boundary.

Private keys remain protected. Certificate contents become policy-verifiable. JIT access decisions move from broker-enforced trust to Turnkey-enforced verification.

## Types / Primitives

One possible primitive could extend raw payload signing with a typed schema:

```json
{
  "type": "ACTIVITY_TYPE_SIGN_RAW_PAYLOAD_V2",
  "parameters": {
    "signWith": "ssh-prod-user-ca",
    "payloadSchema": "turnkey.openssh.user_cert.v1",
    "payload": "<unsigned canonical openssh cert blob>",
    "encoding": "PAYLOAD_ENCODING_HEXADECIMAL",
    "hashFunction": "HASH_FUNCTION_NO_OP"
  }
}
```

The `payloadSchema` field is not specific to OpenSSH user certificates. It represents a broader pattern that could extend to other structured signing use cases. A typed schema allows Turnkey’s policy engine to become payload-aware, similar to how existing blockchain transaction contexts expose structured transaction details to policy.

The `turnkey.openssh.user_cert.v1` schema could expose fields such as:

```text
ssh.cert.type <USER | HOST>
ssh.cert.key_id
ssh.cert.serial
ssh.cert.public_key
ssh.cert.public_key_fingerprint
ssh.cert.principals[]
ssh.cert.valid_after
ssh.cert.valid_before
ssh.cert.valid_duration_seconds
ssh.cert.critical_options
ssh.cert.extensions
ssh.cert.signature_key
ssh.cert.signing_ca
```

With this schema, policies could evaluate the previously opaque payload and enforce certificate authorization semantics inside Turnkey’s trusted policy boundary. For example:

```text
ssh.cert.type == 'USER'
ssh.cert.principals.count() == 1
ssh.cert.principals[0] != 'root'
ssh.cert.principals[0] in requester.allowed_unix_users
ssh.cert.valid_duration_seconds <= 900
ssh.cert.critical_options.source_address in requester.allowed_source_cidrs
ssh.cert.signing_ca.tags.contains('prod')
```

## Future `payloadSchema` Candidates

This model could apply to other well-defined cryptographic signing formats where policy needs to verify what is being signed before a key is used.

| Payload Schema                      | Format                                          | Common Use Case                                         | Policy-Relevant Fields                                                                        |
| ----------------------------------- | ----------------------------------------------- | ------------------------------------------------------- | --------------------------------------------------------------------------------------------- |
| `turnkey.openssh.host_cert.v1`      | OpenSSH host certificate                        | Server identity and trusted host enrollment             | host principals, hostname, environment, TTL, CA key                                           |
| `turnkey.x509.csr.v1`               | PKCS#10 CSR → X.509 certificate                 | Internal TLS, mTLS, and workload certificate issuance   | subject, SANs, EKUs, key usage, validity, issuing CA                                          |
| `turnkey.kubernetes.csr.v1`         | Kubernetes `CertificateSigningRequest`          | Kubernetes user, node, or workload certificate issuance | username, groups, signerName, usages, subject, SANs, TTL                                      |
| `turnkey.saml2.assertion.v1`        | SAML 2.0 assertion with XML Signature           | Enterprise federation and SSO assertions                | subject, audience, recipient, attributes, session duration, issuer cert                       |
| `turnkey.jwt.v1` / `turnkey.jws.v1` | JWT / JWS                                       | Signed identity or service authorization tokens         | issuer, subject, audience, scopes, claims, expiration, signing key                            |
| `turnkey.sigstore.bundle.v1`        | Sigstore bundle / Fulcio-style certificate flow | Artifact, container, or release signing                 | artifact digest, repo, issuer, subject identity, certificate chain, transparency log metadata |

The broader design goal is to preserve Turnkey’s existing developer experience while reducing the amount of security-critical trust placed in application-specific brokers.

