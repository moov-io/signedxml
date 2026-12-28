package signedxml

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"fmt"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
)

func generateTestCertAndKey(t *testing.T, cn string) (*rsa.PrivateKey, *x509.Certificate, string) {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	return key, cert, base64.StdEncoding.EncodeToString(der)
}

func signatureTemplate(refURI, certB64 string) string {
	return fmt.Sprintf(`<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">`+
		`<ds:SignedInfo>`+
		`<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>`+
		`<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>`+
		`<ds:Reference URI="#%s">`+
		`<ds:Transforms>`+
		`<ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>`+
		`<ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>`+
		`</ds:Transforms>`+
		`<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>`+
		`<ds:DigestValue></ds:DigestValue>`+
		`</ds:Reference>`+
		`</ds:SignedInfo>`+
		`<ds:SignatureValue></ds:SignatureValue>`+
		`<ds:KeyInfo><ds:X509Data><ds:X509Certificate>%s</ds:X509Certificate></ds:X509Data></ds:KeyInfo>`+
		`</ds:Signature>`, refURI, certB64)
}

func buildDualSignedSAMLResponse(certB64 string) string {
	const respID = "_resp1"
	const assertID = "_assert1"
	return fmt.Sprintf(
		`<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="%s" Version="2.0" Destination="https://sp.example.com/acs">`+
			`<saml:Issuer>https://idp.example.com</saml:Issuer>`+
			`%s`+
			`<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>`+
			`<saml:Assertion ID="%s" Version="2.0">`+
			`<saml:Issuer>https://idp.example.com</saml:Issuer>`+
			`%s`+
			`<saml:Subject><saml:NameID>alice@example.com</saml:NameID></saml:Subject>`+
			`</saml:Assertion>`+
			`</samlp:Response>`,
		respID,
		signatureTemplate(respID, certB64),
		assertID,
		signatureTemplate(assertID, certB64),
	)
}

func TestMultiSignature_SAMLResponseAndAssertionRoundtrip(t *testing.T) {
	priv, cert, certB64 := generateTestCertAndKey(t, "multi-sig-idp")
	template := buildDualSignedSAMLResponse(certB64)

	signer, err := NewSigner(template)
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	signed, err := signer.Sign(priv)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	// Validate both signatures together.
	validator, err := NewValidator(signed)
	if err != nil {
		t.Fatalf("NewValidator: %v", err)
	}
	validator.Certificates = []x509.Certificate{*cert}
	refs, err := validator.ValidateAllReferences()
	if err != nil {
		t.Fatalf("ValidateAllReferences: %v", err)
	}
	if len(refs) != 2 {
		t.Fatalf("got %d validated references, want 2", len(refs))
	}
	if !strings.Contains(refs[0], `ID="_resp1"`) {
		t.Errorf("first ref should be Response, got: %.80s", refs[0])
	}
	if !strings.Contains(refs[1], `ID="_assert1"`) {
		t.Errorf("second ref should be Assertion, got: %.80s", refs[1])
	}

	// Existing ValidateReferences still validates the outer Response signature.
	outerValidator, err := NewValidator(signed)
	if err != nil {
		t.Fatalf("NewValidator (outer): %v", err)
	}
	outerValidator.Certificates = []x509.Certificate{*cert}
	outerRefs, err := outerValidator.ValidateReferences()
	if err != nil {
		t.Fatalf("ValidateReferences (outer): %v", err)
	}
	if len(outerRefs) != 1 || !strings.Contains(outerRefs[0], `ID="_resp1"`) {
		t.Fatalf("expected outer Response ref, got %d refs", len(outerRefs))
	}

	// Extracting the Assertion standalone proves its signature only removed its
	// own enveloped Signature element (not the enclosing Response signature).
	doc := etree.NewDocument()
	if err := doc.ReadFromString(signed); err != nil {
		t.Fatalf("parse signed doc: %v", err)
	}
	assertion := doc.FindElement("//Assertion")
	if assertion == nil {
		t.Fatal("Assertion element not found")
	}
	assertionCopy := assertion.Copy()
	assertionCopy.CreateAttr("xmlns:saml", "urn:oasis:names:tc:SAML:2.0:assertion")
	assertDoc := etree.NewDocument()
	assertDoc.SetRoot(assertionCopy)
	assertXML, err := assertDoc.WriteToString()
	if err != nil {
		t.Fatalf("serialize assertion: %v", err)
	}

	assertValidator, err := NewValidator(assertXML)
	if err != nil {
		t.Fatalf("NewValidator (assertion): %v", err)
	}
	assertValidator.Certificates = []x509.Certificate{*cert}
	assertRefs, err := assertValidator.ValidateReferences()
	if err != nil {
		t.Fatalf("ValidateReferences (assertion standalone): %v", err)
	}
	if len(assertRefs) != 1 || !strings.Contains(assertRefs[0], `ID="_assert1"`) {
		t.Fatalf("expected standalone Assertion ref, got %d refs", len(assertRefs))
	}
}

func TestMultiSignature_TamperDetection(t *testing.T) {
	priv, cert, certB64 := generateTestCertAndKey(t, "multi-sig-tamper")
	signer, err := NewSigner(buildDualSignedSAMLResponse(certB64))
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	signed, err := signer.Sign(priv)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	cases := []struct {
		name   string
		mutate func(doc *etree.Document)
	}{
		{
			name: "assertion text modified",
			mutate: func(doc *etree.Document) {
				doc.FindElement("//NameID").SetText("mallory@example.com")
			},
		},
		{
			name: "response attribute outside assertion modified",
			mutate: func(doc *etree.Document) {
				doc.Root().SelectAttr("Destination").Value = "https://evil.example.com/acs"
			},
		},
		{
			name: "assertion SignatureValue modified",
			mutate: func(doc *etree.Document) {
				sigs := doc.FindElements("//Signature")
				sv := sigs[1].SelectElement("SignatureValue")
				sv.SetText(flipBase64Char(sv.Text()))
			},
		},
		{
			name: "response SignatureValue modified",
			mutate: func(doc *etree.Document) {
				sigs := doc.FindElements("//Signature")
				sv := sigs[0].SelectElement("SignatureValue")
				sv.SetText(flipBase64Char(sv.Text()))
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doc := etree.NewDocument()
			if err := doc.ReadFromString(signed); err != nil {
				t.Fatalf("parse signed doc: %v", err)
			}
			tc.mutate(doc)
			validator := NewValidatorFromDoc(doc)
			validator.Certificates = []x509.Certificate{*cert}
			refs, err := validator.ValidateAllReferences()
			if err == nil {
				t.Fatalf("expected error for %s, got nil (refs=%d)", tc.name, len(refs))
			}
			if refs != nil {
				t.Fatalf("expected nil refs on error, got %d", len(refs))
			}
		})
	}
}

func flipBase64Char(s string) string {
	b := []byte(s)
	if len(b) == 0 {
		return "A"
	}
	if b[0] == 'A' {
		b[0] = 'B'
	} else {
		b[0] = 'A'
	}
	return string(b)
}

func TestMultiSignature_ThreeSignatures(t *testing.T) {
	priv, cert, certB64 := generateTestCertAndKey(t, "multi-sig-three")
	template := fmt.Sprintf(
		`<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_resp3" Version="2.0">`+
			`%s`+
			`<saml:Assertion ID="_a1" Version="2.0">%s<saml:Subject><saml:NameID>one</saml:NameID></saml:Subject></saml:Assertion>`+
			`<saml:Assertion ID="_a2" Version="2.0">%s<saml:Subject><saml:NameID>two</saml:NameID></saml:Subject></saml:Assertion>`+
			`</samlp:Response>`,
		signatureTemplate("_resp3", certB64),
		signatureTemplate("_a1", certB64),
		signatureTemplate("_a2", certB64),
	)

	signer, err := NewSigner(template)
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	signed, err := signer.Sign(priv)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	validator, err := NewValidator(signed)
	if err != nil {
		t.Fatalf("NewValidator: %v", err)
	}
	validator.Certificates = []x509.Certificate{*cert}
	refs, err := validator.ValidateAllReferences()
	if err != nil {
		t.Fatalf("ValidateAllReferences: %v", err)
	}
	if len(refs) != 3 {
		t.Fatalf("got %d refs, want 3", len(refs))
	}
}

func TestMultiSignature_ValidateAllReferencesOnTestdataSAML(t *testing.T) {
	xmlBytes, err := os.ReadFile("./testdata/valid-saml.xml")
	if err != nil {
		t.Fatalf("read valid-saml.xml: %v", err)
	}
	validator, err := NewValidator(string(xmlBytes))
	if err != nil {
		t.Fatalf("NewValidator: %v", err)
	}
	refs, err := validator.ValidateAllReferences()
	if err != nil {
		t.Fatalf("ValidateAllReferences: %v", err)
	}
	if len(refs) != 2 {
		t.Fatalf("got %d validated references, want 2", len(refs))
	}
}
