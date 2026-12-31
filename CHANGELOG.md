## v1.4.10 (Released 2026-12-31)

BUG FIXES

- Keep the position of the element when xmlenc.EncryptElementInPlace or xmlenc.DecryptElementInPlace replaces it ([#188](https://github.com/moov-io/signedxml/pull/188)).
- Ignore whitespace in SignatureValue and DigestValue when validating signatures ([#190](https://github.com/moov-io/signedxml/pull/190)).

## v1.4.9 (Released 2026-12-29)

BUILD

- Update github.com/russellhaering/goxmldsig to v1.6.2 ([#184](https://github.com/moov-io/signedxml/pull/184)).

## v1.4.8 (Released 2026-12-24)

BUILD

- Update github.com/sirosfoundation/go-cryptoutil to v0.15.0 ([#183](https://github.com/moov-io/signedxml/pull/183)).

## v1.4.7 (Released 2026-12-17)

BEHAVIOR CHANGES

- `ValidateReferences` now returns `nil` references when the signature check fails. Before, it returned the references together with the error. The returned references are only valid when the error is `nil`, so callers should always check `err` ([#181](https://github.com/moov-io/signedxml/pull/181)).
- Report DSA signatures as an unsupported algorithm instead of a signature mismatch ([#179](https://github.com/moov-io/signedxml/pull/179)).

BUILD

- Update github.com/sirosfoundation/go-cryptoutil to v0.14.0 ([#180](https://github.com/moov-io/signedxml/pull/180)).
- Correct algorithm tables, README examples, and the changelog ([#178](https://github.com/moov-io/signedxml/pull/178)).

## v1.4.6 (Released 2026-12-17)

BUILD

- fix: update module golang.org/x/crypto to v0.62.0 (#176)
- fix: update module github.com/sirosfoundation/go-cryptoutil to v0.12.0 (#176) and to v0.13.0 (#177)

## v1.4.5 (Released 2026-12-15)

IMPROVEMENTS

- fix: return the XML parse error from a transform in signedxml, instead of ignoring it (#174)
- fix: reject a KeySize or HKDF KeyLength in xmlenc that is not an integer. Before, non-numeric text was read as 0, and text such as `128abc` was read as 128 (#174)

## v1.4.4 (Released 2026-12-10)

IMPROVEMENTS

- fix: compute reference digests in the namespace context of the element (#170)

BEHAVIOR CHANGES

- A Reference with two or more canonicalization transforms now fails with "signedxml: multiple canonicalization transforms are not supported".
- The enveloped-signature transform is now a no-op when the node-set has no Signature element. Before, it failed with "signedxml: unable to find Signature node".
- The references that `ValidateReferences` returns now include namespace declarations from ancestor elements. With inclusive canonicalization, or with no canonicalization transform, the returned reference includes the inherited namespace declarations. With exclusive canonicalization, it includes only the namespaces that the fragment uses, plus the prefixes in an `InclusiveNamespaces` `PrefixList`. With inclusive C14N 1.0, or with no canonicalization transform, the returned reference also includes `xml:*` attributes that the element inherits from its ancestors.
- Signer digests can change for `#id` references whose element inherits namespace declarations from its ancestors. This can happen with no transforms, with only the enveloped-signature transform, with inclusive C14N 1.0 or 1.1, and with exclusive C14N. Digests can also change when the element inherits `xml:*` attributes, such as `xml:lang`, with no transforms, with only the enveloped-signature transform, or with inclusive C14N 1.0. Documents that signedxml signed before this release for such an element can fail validation.
- During validation, transforms now run in the order declared in the Reference.
- For same-document references (`""` or `#id`), a c14n transform with comments now removes comments before the digest is computed.

## v1.4.3 (Released 2026-11-19)

IMPROVEMENTS

- fix: return an error instead of a panic when a digest hash is not available, and when `Sign` uses a signature hash that is not available (#162)
- fix: remove the RIPEMD-160 digest mapping, which was never registered (#162)
- docs: fix README examples, algorithm lists, the xmlenc import path, and changelog entries (#163)

## v1.4.2 (Released 2026-10-26)

IMPROVEMENTS

- fix: bound InclusiveNamespaces PrefixList during exclusive c14n (#156)
- fix: cap SignedInfo references and skip redundant document copies (#154)

## v1.4.1 (Released 2026-08-26)

IMPROVEMENTS

- fix: exclusive canonicalization now updates in-scope prefixes incrementally instead of copying the full prefix map at every node

BUILD

- security: enable weekly scanners and a Dependabot cooldown

## v1.4.0 (Released 2026-08-18)

ADDITIONS

- feat: add SetCryptoExtensions for Brainpool certificates and signatures (#125)
- feat: look up signature references by ID, Id, or id (#123)

## v1.3.1 (Released 2026-08-13)

ADDITIONS

- feat: introduce NewValidatorFromDoc

IMPROVEMENTS

- fix: don't panic on quoted Reference URIs

## v1.3.0 (Released 2026-04-02)

ADDITIONS

- feat: add the xmlenc package for XML Encryption 1.1
- feat: support RSA-PSS (RSASSA-PSS) signature algorithms
- feat: support Ed25519 (eddsa-ed25519) signatures
- fix: leverage the crypto.Signer interface

IMPROVEMENTS

- fix: verify ECDSA signatures in the raw r||s form used by XML DSig
- fix: pass InclusiveNamespaces from CanonicalizationMethod to ProcessElement
- fix: handle C14N for both inline and transformed references

## v1.2.5 (Released 2026-01-06)

IMPROVEMENTS

- chore: fix module name

## v1.2.4 (Released 2026-01-06)

IMPROVEMENTS

- fix: retain CDATA during signing
- fix: validation for XAdES signatures

## v1.2.3 (Released 2025-03-20)

IMPROVEMENTS

- fix: verify type casting

BUILD

- chore(deps): update dependency go to v1.24.1 (#72)
- fix(deps): update module github.com/beevik/etree to v1.5.0 (#68)

## v1.2.2 (Released 2024-06-10)

IMPROVEMENTS

- fix: allow no Transforms when signing
- fix: removed XML declaration before signature operations
- examples: run 3.6 in tests

BUILD

- fix(deps): update module github.com/beevik/etree to v1.4.0

## v1.2.1 (Released 2024-03-20)

IMPROVEMENTS

- fix: handle adjacent comments during canonicalization
- feat: support http://www.w3.org/TR/2001/REC-xml-c14n-20010315

## v1.2.0 (Released 2024-02-19)

ADDITIONS

- signer: add convenience method for creating a signer given an already built etree.Document

IMPROVEMENTS

- fix: support Signature element on the root level

BUILD

- build: use latest stable Go release
- fix(deps): update module github.com/beevik/etree to v1.3.0
- fix(deps): update module github.com/smartystreets/goconvey to v1.8.1

## v1.1.1 (Released 2023-06-08)

IMPROVEMENTS

- Preserve CDATA text when signing a document
- Typo in TestEnvelopedSignatureProcess

## v1.1.0 (Released 2023-05-30)

IMPROVEMENTS

- feat: replace Validate() with ValidateReferences()
- meta: use moov-io/infra Go linter script in CI

## v1.0.0 (Released 2023-04-21)

This is the first tagged release of the `moov-io/signedxml` package. It was previously released `ma314smith/signedxml` but has been moved over to the Moov.io Github organization.
