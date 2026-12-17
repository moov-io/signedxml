package signedxml

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"os"
	"strings"
	"testing"
)

func loadTestRSAKeyAndCert(t *testing.T) (*rsa.PrivateKey, *x509.Certificate) {
	t.Helper()
	pemString, err := os.ReadFile("./testdata/rsa.crt")
	if err != nil {
		t.Fatal(err)
	}
	pemBlock, _ := pem.Decode(pemString)
	if pemBlock == nil {
		t.Fatal("unable to decode testdata/rsa.crt")
	}
	cert, err := x509.ParseCertificate(pemBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}

	b64Bytes, err := os.ReadFile("./testdata/rsa.key.b64")
	if err != nil {
		t.Fatal(err)
	}
	pemString, err = base64.StdEncoding.DecodeString(string(b64Bytes))
	if err != nil {
		t.Fatal(err)
	}
	pemBlock, _ = pem.Decode(pemString)
	if pemBlock == nil {
		t.Fatal("unable to decode testdata/rsa.key.b64")
	}
	key, err := x509.ParsePKCS1PrivateKey(pemBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return key, cert
}

// TestValidateReferencesReturnsNilOnSignatureFailure checks that
// ValidateReferences returns no references when the reference digests match
// but the signature does not verify with the trusted certificate.
func TestValidateReferencesReturnsNilOnSignatureFailure(t *testing.T) {
	key, cert := loadTestRSAKeyAndCert(t)

	xml, err := os.ReadFile("./testdata/nosignature.xml")
	if err != nil {
		t.Fatal(err)
	}
	signer, err := NewSigner(string(xml))
	if err != nil {
		t.Fatal(err)
	}
	signed, err := signer.Sign(key)
	if err != nil {
		t.Fatal(err)
	}

	// Positive case: the document signed by the trusted key validates and
	// returns its reference.
	v, err := NewValidator(signed)
	if err != nil {
		t.Fatal(err)
	}
	v.Certificates = []x509.Certificate{*cert}
	refs, err := v.ValidateReferences()
	if err != nil {
		t.Fatalf("expected valid signature, got: %v", err)
	}
	if len(refs) != 1 {
		t.Fatalf("expected 1 reference, got %d", len(refs))
	}

	// Change the signed content and sign the changed document again with a
	// different key, so the digests match but the signature does not verify
	// with the trusted certificate.
	changed := strings.Replace(signed, `<saml:Issuer Format="urn:oasis:names:tc:SAML:2.0:nameid-format:entity">Test</saml:Issuer>
    <samlp:Status>`, `<saml:Issuer Format="urn:oasis:names:tc:SAML:2.0:nameid-format:entity">Changed</saml:Issuer>
    <samlp:Status>`, 1)
	if changed == signed {
		t.Fatal("test setup: content was not changed")
	}
	otherKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer, err = NewSigner(changed)
	if err != nil {
		t.Fatal(err)
	}
	resigned, err := signer.Sign(otherKey)
	if err != nil {
		t.Fatal(err)
	}

	v, err = NewValidator(resigned)
	if err != nil {
		t.Fatal(err)
	}
	v.Certificates = []x509.Certificate{*cert}
	refs, err = v.ValidateReferences()
	if err == nil {
		t.Fatal("expected a signature verification error")
	}
	if !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("expected a signature mismatch error, got: %v", err)
	}
	if refs != nil {
		t.Fatalf("expected nil references when signature validation fails, got %d", len(refs))
	}
}

// TestValidateReferencesReturnsNilOnInvalidSignatureValue checks that an
// existing signed document with a modified SignatureValue returns no references.
func TestValidateReferencesReturnsNilOnInvalidSignatureValue(t *testing.T) {
	xml, err := os.ReadFile("./testdata/invalid-signature-signature-value.xml")
	if err != nil {
		t.Fatal(err)
	}
	v, err := NewValidator(string(xml))
	if err != nil {
		t.Fatal(err)
	}
	refs, err := v.ValidateReferences()
	if err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("expected a signature mismatch error, got: %v", err)
	}
	if refs != nil {
		t.Fatalf("expected nil references when signature validation fails, got %d", len(refs))
	}
}
