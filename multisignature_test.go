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
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/require"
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
	signed, err := signer.SignAll(priv)
	if err != nil {
		t.Fatalf("SignAll: %v", err)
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
	signed, err := signer.SignAll(priv)
	if err != nil {
		t.Fatalf("SignAll: %v", err)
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
	signed, err := signer.SignAll(priv)
	if err != nil {
		t.Fatalf("SignAll: %v", err)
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

type identityTransform struct{}

func (identityTransform) ProcessElement(inputXML *etree.Element, _ string) (string, error) {
	doc := etree.NewDocument()
	doc.SetRoot(inputXML.Copy())
	return doc.WriteToString()
}

func (identityTransform) ProcessDocument(doc *etree.Document, _ string) (string, error) {
	return doc.WriteToString()
}

func (identityTransform) Process(inputXML string, _ string) (string, error) {
	return inputXML, nil
}

func TestMultiSignature_PrecedingIdentityTransformPreservesSignatureTarget(t *testing.T) {
	const identityURI = "urn:example:identity-transform"
	CanonicalizationAlgorithms[identityURI] = identityTransform{}
	t.Cleanup(func() {
		delete(CanonicalizationAlgorithms, identityURI)
	})

	priv, cert, certB64 := generateTestCertAndKey(t, "multi-sig-identity")
	tpl := buildDualSignedSAMLResponse(certB64)
	tpl = strings.ReplaceAll(
		tpl,
		`<ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>`,
		`<ds:Transform Algorithm="`+identityURI+`"/><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>`,
	)

	signer, err := NewSigner(tpl)
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	signed, err := signer.SignAll(priv)
	if err != nil {
		t.Fatalf("SignAll: %v", err)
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
	if len(refs) != 2 {
		t.Fatalf("got %d refs, want 2", len(refs))
	}
}

func TestMultiSignature_PointerEnvelopedSignatureTransform(t *testing.T) {
	prev := CanonicalizationAlgorithms[envelopedSignatureAlgorithmURI]
	CanonicalizationAlgorithms[envelopedSignatureAlgorithmURI] = &EnvelopedSignature{}
	t.Cleanup(func() {
		CanonicalizationAlgorithms[envelopedSignatureAlgorithmURI] = prev
	})

	priv, cert, certB64 := generateTestCertAndKey(t, "multi-sig-ptr")
	signer, err := NewSigner(buildDualSignedSAMLResponse(certB64))
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	signed, err := signer.SignAll(priv)
	if err != nil {
		t.Fatalf("SignAll: %v", err)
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
	if len(refs) != 2 {
		t.Fatalf("got %d refs, want 2", len(refs))
	}
}

func TestMultiSignature_SameDepthDependencyOrdering(t *testing.T) {
	priv, cert, certB64 := generateTestCertAndKey(t, "multi-sig-deps")
	template := fmt.Sprintf(
		`<root ID="r"><holder>%s</holder><item ID="i">%s</item></root>`,
		signatureTemplate("r", certB64),
		signatureTemplate("i", certB64),
	)

	signer, err := NewSigner(template)
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	signed, err := signer.SignAll(priv)
	if err != nil {
		t.Fatalf("SignAll: %v", err)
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
	if len(refs) != 2 {
		t.Fatalf("got %d refs, want 2", len(refs))
	}
}

func TestMultiSignature_NestedCountersignature(t *testing.T) {
	priv, cert, certB64 := generateTestCertAndKey(t, "counter-signature")
	counter := strings.Replace(signatureTemplate("outer-value", certB64),
		`<ds:Transform Algorithm="`+envelopedSignatureAlgorithmURI+`"/>`, "", 1)
	outer := strings.Replace(signatureTemplate("doc", certB64),
		"<ds:SignatureValue>", `<ds:SignatureValue Id="outer-value">`, 1)
	outer = strings.Replace(outer, "</ds:Signature>",
		"<ds:Object>"+counter+"</ds:Object></ds:Signature>", 1)

	signer, err := NewSigner(`<doc ID="doc"><data>hello</data>` + outer + `</doc>`)
	require.NoError(t, err)
	signed, err := signer.SignAll(priv)
	require.NoError(t, err)

	validator, err := NewValidator(signed)
	require.NoError(t, err)
	validator.Certificates = []x509.Certificate{*cert}
	results, err := validator.ValidateAllSignatures()
	require.NoError(t, err)
	require.Len(t, results, 2)
	for _, result := range results {
		require.Len(t, result.References, 1)
	}
}

func TestMultiSignature_CyclicDependencyRejected(t *testing.T) {
	priv, _, certB64 := generateTestCertAndKey(t, "multi-sig-cycle")
	template := fmt.Sprintf(
		`<root ID="r">%s%s</root>`,
		signatureTemplate("r", certB64),
		signatureTemplate("r", certB64),
	)

	signer, err := NewSigner(template)
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	if _, err := signer.SignAll(priv); err == nil {
		t.Fatal("expected cyclic dependency error, got nil")
	} else if !strings.Contains(err.Error(), "cyclic digest dependency") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestMultiSignature_MissingSignatureValueReturnsError(t *testing.T) {
	priv, _, certB64 := generateTestCertAndKey(t, "multi-sig-missing-val")
	inner := strings.Replace(signatureTemplate("_assert1", certB64), "<ds:SignatureValue></ds:SignatureValue>", "", 1)
	template := fmt.Sprintf(
		`<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_resp1" Version="2.0">`+
			`%s<saml:Assertion ID="_assert1" Version="2.0">%s</saml:Assertion></samlp:Response>`,
		signatureTemplate("_resp1", certB64),
		inner,
	)

	signer, err := NewSigner(template)
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	if _, err := signer.SignAll(priv); err == nil {
		t.Fatal("expected error for missing SignatureValue, got nil")
	} else if !strings.Contains(err.Error(), "SignatureValue") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestMultiSignature_CachedDiscoveryDoesNotSuppressRediscovery(t *testing.T) {
	priv, cert, certB64 := generateTestCertAndKey(t, "multi-sig-cache")
	signer, err := NewSigner(buildDualSignedSAMLResponse(certB64))
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	signed, err := signer.SignAll(priv)
	if err != nil {
		t.Fatalf("SignAll: %v", err)
	}

	// Validator: calling ValidateReferences first must not restrict a subsequent ValidateAllReferences.
	validator, err := NewValidator(signed)
	if err != nil {
		t.Fatalf("NewValidator: %v", err)
	}
	validator.Certificates = []x509.Certificate{*cert}
	if _, err := validator.ValidateReferences(); err != nil {
		t.Fatalf("ValidateReferences: %v", err)
	}
	allRefs, err := validator.ValidateAllReferences()
	if err != nil {
		t.Fatalf("ValidateAllReferences after ValidateReferences: %v", err)
	}
	if len(allRefs) != 2 {
		t.Fatalf("got %d refs after prior ValidateReferences, want 2", len(allRefs))
	}

	// Signer: signing a single-signature doc via NewSignerFromDoc must not suppress
	// discovering a second signature added later to the same doc.
	doc := etree.NewDocument()
	if err := doc.ReadFromString(fmt.Sprintf(`<root><a ID="a">%s</a></root>`, signatureTemplate("a", certB64))); err != nil {
		t.Fatalf("ReadFromString: %v", err)
	}
	s, err := NewSignerFromDoc(doc)
	if err != nil {
		t.Fatalf("NewSignerFromDoc: %v", err)
	}
	if _, err := s.Sign(priv); err != nil {
		t.Fatalf("first Sign: %v", err)
	}

	bDoc := etree.NewDocument()
	if err := bDoc.ReadFromString(fmt.Sprintf(`<b ID="b">%s</b>`, signatureTemplate("b", certB64))); err != nil {
		t.Fatalf("ReadFromString b: %v", err)
	}
	doc.Root().AddChild(bDoc.Root())

	resigned, err := s.SignAll(priv)
	if err != nil {
		t.Fatalf("second SignAll: %v", err)
	}
	v2, err := NewValidator(resigned)
	if err != nil {
		t.Fatalf("NewValidator (resigned): %v", err)
	}
	v2.Certificates = []x509.Certificate{*cert}
	refs, err := v2.ValidateAllReferences()
	if err != nil {
		t.Fatalf("ValidateAllReferences (resigned): %v", err)
	}
	if len(refs) != 2 {
		t.Fatalf("got %d refs after re-signing doc with added signature, want 2", len(refs))
	}
}

func TestMultiSignature_PerSignatureCertsAndStaleCertCleanup(t *testing.T) {
	privA, certA, certAB64 := generateTestCertAndKey(t, "signer-a")
	privB, certB, certBB64 := generateTestCertAndKey(t, "signer-b")

	docA, err := NewSigner(fmt.Sprintf(`<a ID="a">%s</a>`, signatureTemplate("a", certAB64)))
	if err != nil {
		t.Fatalf("NewSigner A: %v", err)
	}
	signedA, err := docA.Sign(privA)
	if err != nil {
		t.Fatalf("Sign A: %v", err)
	}

	docB, err := NewSigner(fmt.Sprintf(`<b ID="b">%s</b>`, signatureTemplate("b", certBB64)))
	if err != nil {
		t.Fatalf("NewSigner B: %v", err)
	}
	signedB, err := docB.Sign(privB)
	if err != nil {
		t.Fatalf("Sign B: %v", err)
	}

	combined := `<root>` + signedA + signedB + `</root>`
	validator, err := NewValidator(combined)
	if err != nil {
		t.Fatalf("NewValidator: %v", err)
	}
	results, err := validator.ValidateAllSignatures()
	if err != nil {
		t.Fatalf("ValidateAllSignatures: %v", err)
	}
	if len(results) != 2 {
		t.Fatalf("got %d ValidatedSignature entries, want 2", len(results))
	}
	if !results[0].SigningCert.Equal(certA) {
		t.Errorf("first signature cert mismatch: got %q, want %q", results[0].SigningCert.Subject.CommonName, certA.Subject.CommonName)
	}
	if !results[1].SigningCert.Equal(certB) {
		t.Errorf("second signature cert mismatch: got %q, want %q", results[1].SigningCert.Subject.CommonName, certB.Subject.CommonName)
	}
	certs := validator.SigningCerts()
	if len(certs) != 2 || !certs[0].Equal(certA) || !certs[1].Equal(certB) {
		t.Fatalf("SigningCerts mismatch: got %d certs", len(certs))
	}

	// If the second signature fails before validateSignature (missing DigestValue),
	// both SigningCert and SigningCerts must be cleared.
	badDoc := etree.NewDocument()
	if err := badDoc.ReadFromString(combined); err != nil {
		t.Fatalf("parse combined: %v", err)
	}
	sigs := badDoc.FindElements("//Signature")
	ref := sigs[1].FindElement("./SignedInfo/Reference")
	ref.RemoveChild(ref.SelectElement("DigestValue"))

	badValidator := NewValidatorFromDoc(badDoc)
	if _, err := badValidator.ValidateAllReferences(); err == nil {
		t.Fatal("expected error for missing DigestValue in second signature, got nil")
	}
	if !reflect.ValueOf(badValidator.SigningCert()).IsZero() {
		t.Fatal("expected SigningCert to be cleared after failed ValidateAllReferences")
	}
	if badValidator.SigningCerts() != nil {
		t.Fatalf("expected SigningCerts to be nil after failure, got %d", len(badValidator.SigningCerts()))
	}
}

func TestMultiSignature_SignKeepsExistingSignature(t *testing.T) {
	idpKey, idpCert, idpCertB64 := generateTestCertAndKey(t, "idp")
	proxyKey, proxyCert, proxyCertB64 := generateTestCertAndKey(t, "proxy")

	assertionSigner, err := NewSigner(`<Assertion ID="a">` + signatureTemplate("a", idpCertB64) + `<User>alice</User></Assertion>`)
	if err != nil {
		t.Fatalf("NewSigner assertion: %v", err)
	}
	assertion, err := assertionSigner.Sign(idpKey)
	if err != nil {
		t.Fatalf("Sign assertion: %v", err)
	}

	proxySigner, err := NewSigner(`<Response ID="r">` + signatureTemplate("r", proxyCertB64) + assertion + `</Response>`)
	if err != nil {
		t.Fatalf("NewSigner proxy: %v", err)
	}
	out, err := proxySigner.Sign(proxyKey)
	if err != nil {
		t.Fatalf("Sign proxy: %v", err)
	}

	vProxy, err := NewValidator(out)
	if err != nil {
		t.Fatalf("NewValidator proxy: %v", err)
	}
	vProxy.Certificates = []x509.Certificate{*proxyCert}
	if _, err := vProxy.ValidateReferences(); err != nil {
		t.Fatalf("ValidateReferences proxy: %v", err)
	}

	start, end := strings.Index(out, "<Assertion"), strings.Index(out, "</Response>")
	vIDP, err := NewValidator(out[start:end])
	if err != nil {
		t.Fatalf("NewValidator idp: %v", err)
	}
	vIDP.Certificates = []x509.Certificate{*idpCert}
	if _, err := vIDP.ValidateReferences(); err != nil {
		t.Fatalf("ValidateReferences idp: %v", err)
	}
}

func TestMultiSignature_SignIgnoresUnrelatedSignatureElement(t *testing.T) {
	key, cert, certB64 := generateTestCertAndKey(t, "unrelated-sig")
	tpl := `<Doc ID="r">` + signatureTemplate("r", certB64) + `<Form><Signature>John Doe</Signature></Form></Doc>`

	s1, err := NewSigner(tpl)
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	out1, err := s1.Sign(key)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	v1, err := NewValidator(out1)
	if err != nil {
		t.Fatalf("NewValidator: %v", err)
	}
	v1.Certificates = []x509.Certificate{*cert}
	if _, err := v1.ValidateReferences(); err != nil {
		t.Fatalf("ValidateReferences: %v", err)
	}

	s2, err := NewSigner(tpl)
	if err != nil {
		t.Fatalf("NewSigner (SignAll): %v", err)
	}
	out2, err := s2.SignAll(key)
	if err != nil {
		t.Fatalf("SignAll: %v", err)
	}
	v2, err := NewValidator(out2)
	if err != nil {
		t.Fatalf("NewValidator (SignAll): %v", err)
	}
	v2.Certificates = []x509.Certificate{*cert}
	refs, err := v2.ValidateAllReferences()
	if err != nil {
		t.Fatalf("ValidateAllReferences: %v", err)
	}
	if len(refs) != 1 {
		t.Fatalf("got %d refs, want 1 (ignoring unrelated <Signature>)", len(refs))
	}
}

func TestMultiSignature_CarriageReturnRoundTrip(t *testing.T) {
	key, cert, certB64 := generateTestCertAndKey(t, "cr-roundtrip")

	cases := []struct {
		name     string
		template string
		check    func(t *testing.T, signed string)
	}{
		{
			name:     "escaped CR in text",
			template: `<Doc ID="r">` + signatureTemplate("r", certB64) + `<Note>line 1&#xD;&#xA;line 2</Note></Doc>`,
		},
		{
			name:     "escaped CR in attribute",
			template: `<Doc ID="r" note="line 1&#xD;&#xA;line 2">` + signatureTemplate("r", certB64) + `<Note>ok</Note></Doc>`,
		},
		{
			name:     "raw CRLF in text",
			template: `<Doc ID="r">` + signatureTemplate("r", certB64) + "<Note>line 1\r\nline 2</Note></Doc>",
		},
		{
			name:     "raw CRLF in comment",
			template: `<Doc ID="r">` + signatureTemplate("r", certB64) + "<!-- line 1\r\nline 2 --><Note>ok</Note></Doc>",
			check: func(t *testing.T, signed string) {
				t.Helper()
				if strings.Contains(signed, "<!-- line 1&#xD;") {
					t.Fatalf("comment must not contain literal &#xD; entity: %s", signed)
				}
			},
		},
		{
			name:     "raw CRLF in processing instruction",
			template: `<Doc ID="r">` + signatureTemplate("r", certB64) + "<?pi line1\r\nline2?><Note>ok</Note></Doc>",
		},
		{
			name:     "raw CRLF in CDATA",
			template: `<Doc ID="r">` + signatureTemplate("r", certB64) + "<Note><![CDATA[line 1\r\nline 2]]></Note></Doc>",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, err := NewSigner(tc.template)
			if err != nil {
				t.Fatalf("NewSigner: %v", err)
			}
			out, err := s.Sign(key)
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}
			if tc.check != nil {
				tc.check(t, out)
			}
			v, err := NewValidator(out)
			if err != nil {
				t.Fatalf("NewValidator: %v", err)
			}
			v.Certificates = []x509.Certificate{*cert}
			if _, err := v.ValidateReferences(); err != nil {
				t.Fatalf("ValidateReferences (%s): %v", tc.name, err)
			}
		})
	}

	t.Run("multi-signature escaped CR in text", func(t *testing.T) {
		dualTpl := strings.Replace(buildDualSignedSAMLResponse(certB64), "alice@example.com", "alice&#xD;&#xA;example.com", 1)
		ms, err := NewSigner(dualTpl)
		if err != nil {
			t.Fatalf("NewSigner (dual CR): %v", err)
		}
		dualOut, err := ms.SignAll(key)
		if err != nil {
			t.Fatalf("SignAll (dual CR): %v", err)
		}
		mv, err := NewValidator(dualOut)
		if err != nil {
			t.Fatalf("NewValidator (dual CR): %v", err)
		}
		mv.Certificates = []x509.Certificate{*cert}
		refs, err := mv.ValidateAllReferences()
		if err != nil {
			t.Fatalf("ValidateAllReferences (dual CR): %v", err)
		}
		if len(refs) != 2 {
			t.Fatalf("got %d refs, want 2", len(refs))
		}
	})
}

func TestMultiSignature_SignAllRejectsNonDSigOnlySignature(t *testing.T) {
	key, _, certB64 := generateTestCertAndKey(t, "non-dsig-only")
	nonDSig := strings.Replace(
		signatureTemplate("r", certB64),
		`xmlns:ds="http://www.w3.org/2000/09/xmldsig#"`,
		`xmlns:ds="urn:business"`,
		1,
	)
	nonDSig = strings.Replace(nonDSig, "<ds:SignatureValue></ds:SignatureValue>", "<ds:SignatureValue>keep</ds:SignatureValue>", 1)
	tpl := `<Doc ID="r">` + nonDSig + `<Data>hello</Data></Doc>`

	signer, err := NewSigner(tpl)
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	if _, err := signer.SignAll(key); err == nil {
		t.Fatal("expected error when no XML-DSig Signature element exists, got nil")
	} else if !strings.Contains(err.Error(), "XML-DSig") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestMultiSignature_ConsecutiveEnvelopedTransforms(t *testing.T) {
	priv, cert, certB64 := generateTestCertAndKey(t, "multi-sig-dup-env")
	tpl := strings.ReplaceAll(
		buildDualSignedSAMLResponse(certB64),
		`<ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>`,
		`<ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>`,
	)

	signer, err := NewSigner(tpl)
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	signed, err := signer.SignAll(priv)
	if err != nil {
		t.Fatalf("SignAll: %v", err)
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
	if len(refs) != 2 {
		t.Fatalf("got %d refs, want 2", len(refs))
	}
}

func TestMultiSignature_ReferenceToSiblingMutableAndImmutableElements(t *testing.T) {
	priv, cert, certB64 := generateTestCertAndKey(t, "multi-sig-sibling-inner")

	// The bundle, not the document root, declares the ds prefix used by
	// both signatures. Referencing a method must work in either order.
	const ns = "http://www.w3.org/2000/09/xmldsig#"
	inherited := func(id string) string {
		sig := strings.Replace(signatureTemplate(id, certB64), ` xmlns:ds="`+ns+`"`, "", 1)
		return strings.Replace(sig, `<ds:Transform Algorithm="`+ns+`enveloped-signature"/>`, "", 1)
	}
	referrer := inherited("method")
	target := strings.Replace(inherited("payload"), "<ds:SignatureMethod ", `<ds:SignatureMethod ID="method" `, 1)
	for _, tc := range []struct{ name, signatures string }{
		{"inherited prefix with reference first", referrer + target},
		{"inherited prefix with target first", target + referrer},
	} {
		t.Run(tc.name, func(t *testing.T) {
			xml := `<root xmlns:ds="urn:document"><bundle xmlns:ds="` + ns + `">` +
				`<payload ID="payload">hello</payload>` + tc.signatures + `</bundle></root>`
			signer, err := NewSigner(xml)
			require.NoError(t, err)
			signed, err := signer.SignAll(priv)
			require.NoError(t, err)

			doc := etree.NewDocument()
			require.NoError(t, doc.ReadFromString(signed))
			methods := doc.FindElements("//SignatureMethod")
			require.Len(t, methods, 2)
			for _, method := range methods {
				require.Equal(t, ns, method.NamespaceURI())
			}
			validator, err := NewValidator(signed)
			require.NoError(t, err)
			validator.Certificates = []x509.Certificate{*cert}
			refs, err := validator.ValidateAllReferences()
			require.NoError(t, err)
			require.Len(t, refs, 2)
		})
	}

	t.Run("explicit signature uses the document prefix without signing its siblings", func(t *testing.T) {
		xml := `<root xmlns:ds="` + ns + `"><payload ID="payload">hello</payload>` +
			signatureTemplate("payload", certB64) + `</root>`
		signer, err := NewSigner(xml)
		require.NoError(t, err)
		require.NoError(t, signer.SetSignature(inherited("payload")))
		_, err = signer.SignAll(priv)
		require.NoError(t, err)
		require.Equal(t, ns, signer.signedInfo.NamespaceURI())
		selected := signer.signature.SelectElement("SignatureValue")
		untouched := signer.xml.FindElement("//SignatureValue")
		require.NotNil(t, selected)
		require.NotNil(t, untouched)
		require.NotEmpty(t, selected.Text())
		require.Empty(t, untouched.Text())
	})

	t.Run("reference to sibling SignatureValue orders target first", func(t *testing.T) {
		sigA := strings.Replace(
			signatureTemplate("svb", certB64),
			`<ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>`,
			``,
			1,
		)
		sigB := strings.Replace(
			signatureTemplate("payload", certB64),
			`<ds:SignatureValue></ds:SignatureValue>`,
			`<ds:SignatureValue Id="svb"></ds:SignatureValue>`,
			1,
		)
		tpl := `<root>` + sigA + `<payload Id="payload">` + sigB + `<data>hello</data></payload></root>`

		signer, err := NewSigner(tpl)
		if err != nil {
			t.Fatalf("NewSigner: %v", err)
		}
		signed, err := signer.SignAll(priv)
		if err != nil {
			t.Fatalf("SignAll: %v", err)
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
		if len(refs) != 2 {
			t.Fatalf("got %d refs, want 2", len(refs))
		}
	})

	t.Run("mutual references to sibling KeyInfo avoid false cycle", func(t *testing.T) {
		sigA := strings.Replace(
			strings.Replace(signatureTemplate("kib", certB64), `<ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>`, ``, 1),
			`<ds:KeyInfo>`,
			`<ds:KeyInfo Id="kia">`,
			1,
		)
		sigB := strings.Replace(
			strings.Replace(signatureTemplate("kia", certB64), `<ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>`, ``, 1),
			`<ds:KeyInfo>`,
			`<ds:KeyInfo Id="kib">`,
			1,
		)
		tpl := `<root>` + sigA + sigB + `</root>`

		signer, err := NewSigner(tpl)
		if err != nil {
			t.Fatalf("NewSigner: %v", err)
		}
		signed, err := signer.SignAll(priv)
		if err != nil {
			t.Fatalf("SignAll: %v", err)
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
		if len(refs) != 2 {
			t.Fatalf("got %d refs, want 2", len(refs))
		}
	})

	t.Run("mutual references to sibling SignatureMethod avoid false cycle", func(t *testing.T) {
		sigA := strings.Replace(
			strings.Replace(signatureTemplate("smb", certB64), `<ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>`, ``, 1),
			`<ds:SignatureMethod `,
			`<ds:SignatureMethod Id="sma" `,
			1,
		)
		sigB := strings.Replace(
			strings.Replace(signatureTemplate("sma", certB64), `<ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>`, ``, 1),
			`<ds:SignatureMethod `,
			`<ds:SignatureMethod Id="smb" `,
			1,
		)
		tpl := `<root>` + sigA + sigB + `</root>`

		signer, err := NewSigner(tpl)
		if err != nil {
			t.Fatalf("NewSigner: %v", err)
		}
		signed, err := signer.SignAll(priv)
		if err != nil {
			t.Fatalf("SignAll: %v", err)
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
		if len(refs) != 2 {
			t.Fatalf("got %d refs, want 2", len(refs))
		}
	})

	t.Run("reference to sibling SignedInfo orders target first", func(t *testing.T) {
		sigA := strings.Replace(
			signatureTemplate("sib", certB64),
			`<ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>`,
			``,
			1,
		)
		sigB := strings.Replace(
			signatureTemplate("payload", certB64),
			`<ds:SignedInfo>`,
			`<ds:SignedInfo Id="sib">`,
			1,
		)
		tpl := `<root>` + sigA + `<payload Id="payload">` + sigB + `<data>hello</data></payload></root>`

		signer, err := NewSigner(tpl)
		if err != nil {
			t.Fatalf("NewSigner: %v", err)
		}
		signed, err := signer.SignAll(priv)
		if err != nil {
			t.Fatalf("SignAll: %v", err)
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
		if len(refs) != 2 {
			t.Fatalf("got %d refs, want 2", len(refs))
		}
	})
}
