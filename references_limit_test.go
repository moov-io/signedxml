package signedxml

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"strings"
	"testing"

	"github.com/beevik/etree"
)

func testRSACertificate(t *testing.T) x509.Certificate {
	t.Helper()
	pemString, err := os.ReadFile("./testdata/rsa.crt")
	if err != nil {
		t.Fatal(err)
	}
	pemBlock, _ := pem.Decode(pemString)
	cert, err := x509.ParseCertificate(pemBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return *cert
}

func dummyReference(uri string) string {
	return `<Reference URI="` + uri + `">` +
		`<DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"></DigestMethod>` +
		`<DigestValue>AAAA</DigestValue></Reference>`
}

func envelopeWithReferences(refs string) string {
	return `<root><t ID="r"/>` +
		`<Signature xmlns="http://www.w3.org/2000/09/xmldsig#"><SignedInfo>` +
		`<CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></CanonicalizationMethod>` +
		`<SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"></SignatureMethod>` +
		refs +
		`</SignedInfo><SignatureValue>AAAA</SignatureValue></Signature></root>`
}

func validateEnvelope(t *testing.T, xml string) error {
	t.Helper()
	v, err := NewValidator(xml)
	if err != nil {
		t.Fatal(err)
	}
	v.Certificates = []x509.Certificate{testRSACertificate(t)}
	_, err = v.ValidateReferences()
	return err
}

func TestValidateReferencesRejectsTooManyReferences(t *testing.T) {
	var b strings.Builder
	for i := 0; i < maxReferences+1; i++ {
		b.WriteString(dummyReference("#r"))
	}
	err := validateEnvelope(t, envelopeWithReferences(b.String()))
	if err == nil {
		t.Fatal("expected error when SignedInfo exceeds the reference limit")
	}
	if !strings.Contains(err.Error(), "exceeds the limit") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestValidateReferencesAllowsMaxReferences(t *testing.T) {
	var b strings.Builder
	for i := 0; i < maxReferences; i++ {
		b.WriteString(dummyReference("#r"))
	}
	err := validateEnvelope(t, envelopeWithReferences(b.String()))
	if err == nil {
		t.Fatal("expected digest mismatch inside the allowed reference count")
	}
	if strings.Contains(err.Error(), "exceeds the limit") {
		t.Fatalf("limit should not apply at %d references: %v", maxReferences, err)
	}
	if !strings.Contains(err.Error(), "Calculated digest") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestValidateReferencesNoTransformHash(t *testing.T) {
	// C14N 1.0 Rec of <t ID="r"></t> as hashed by calculateHashFromElement.
	const digest = "ixhGe5n3PBxjM/iIthV0pYIGaC4FapSE1VhzetMbPAk="
	ref := `<Reference URI="#r">` +
		`<DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"></DigestMethod>` +
		`<DigestValue>` + digest + `</DigestValue></Reference>`
	err := validateEnvelope(t, envelopeWithReferences(ref))
	if err == nil {
		t.Fatal("expected signature failure after a matching digest")
	}
	if !strings.Contains(err.Error(), "signature does not match") {
		t.Fatalf("expected signature check after digest match, got: %v", err)
	}
}

func TestSameDocumentOmitsComments(t *testing.T) {
	cases := []struct {
		uri  string
		want bool
	}{
		{uri: "", want: true},
		{uri: "#r", want: true},
		{uri: "#xpointer(id('r'))", want: false},
		{uri: "#XPointer(id('r'))", want: false},
		{uri: "cid:foo", want: false},
	}
	for _, tc := range cases {
		if got := sameDocumentOmitsComments(tc.uri); got != tc.want {
			t.Fatalf("sameDocumentOmitsComments(%q)=%v, want %v", tc.uri, got, tc.want)
		}
	}
}

func TestDigestReferenceOmitsCommentsOnShortnameWithCommentsC14N(t *testing.T) {
	xml := `<root><t ID="r"><!--note--><v/></t>` +
		`<Signature xmlns="http://www.w3.org/2000/09/xmldsig#"><SignedInfo>` +
		`<CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></CanonicalizationMethod>` +
		`<SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"></SignatureMethod>` +
		`<Reference URI="#r"><Transforms>` +
		`<Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#WithComments"></Transform>` +
		`</Transforms>` +
		`<DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"></DigestMethod>` +
		`<DigestValue>AAAA</DigestValue></Reference>` +
		`</SignedInfo><SignatureValue>AAAA</SignatureValue></Signature></root>`
	v, err := NewValidator(xml)
	if err != nil {
		t.Fatal(err)
	}
	v.Certificates = []x509.Certificate{testRSACertificate(t)}
	if err := v.loadValuesFromXML(); err != nil {
		t.Fatal(err)
	}
	ref := v.signedInfo.FindElement("./Reference")
	if ref == nil {
		t.Fatal("missing Reference")
	}
	got, _, err := v.digestReference(ref)
	if err != nil {
		t.Fatal(err)
	}

	wantDoc := etree.NewDocument()
	if err := wantDoc.ReadFromString(`<t ID="r"><v/></t>`); err != nil {
		t.Fatal(err)
	}
	wantCanon, err := ExclusiveCanonicalization{WithComments: true}.ProcessElement(wantDoc.Root(), "")
	if err != nil {
		t.Fatal(err)
	}
	want, err := calculateHashFromString(ref, wantCanon)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("shortname digest included comments: got %s, want %s (canonical %q)", got, want, wantCanon)
	}

	commentDoc := etree.NewDocument()
	if err := commentDoc.ReadFromString(`<t ID="r"><!--note--><v/></t>`); err != nil {
		t.Fatal(err)
	}
	kept, err := ExclusiveCanonicalization{WithComments: true}.ProcessElement(commentDoc.Root(), "")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(kept, "<!--note-->") {
		t.Fatalf("standalone WithComments dropped comments: %q", kept)
	}
	commentDigest, err := calculateHashFromString(ref, kept)
	if err != nil {
		t.Fatal(err)
	}
	if got == commentDigest {
		t.Fatal("digest matched WithComments output that still contains the comment")
	}
}

type dumpUnusedPrefix struct{}

func (dumpUnusedPrefix) ProcessElement(el *etree.Element, transformXML string) (string, error) {
	doc := etree.NewDocument()
	doc.SetRoot(el.Copy())
	return dumpUnusedPrefix{}.ProcessDocument(doc, transformXML)
}

func (dumpUnusedPrefix) ProcessDocument(doc *etree.Document, transformXML string) (string, error) {
	val := "absent"
	if root := doc.Root(); root != nil {
		for _, a := range root.Attr {
			if a.Space == "xmlns" && a.Key == "u" {
				val = a.Value
				break
			}
		}
	}
	return `<result>` + val + `</result>`, nil
}

func (dumpUnusedPrefix) Process(inputXML string, transformXML string) (string, error) {
	doc := etree.NewDocument()
	doc.ReadSettings.PreserveCData = true
	if err := doc.ReadFromString(inputXML); err != nil {
		return "", err
	}
	return dumpUnusedPrefix{}.ProcessDocument(doc, transformXML)
}

func TestDigestReferencePreservesTransformOrder(t *testing.T) {
	const customAlgo = "http://example.com/dump-unused-prefix"
	CanonicalizationAlgorithms[customAlgo] = dumpUnusedPrefix{}
	t.Cleanup(func() { delete(CanonicalizationAlgorithms, customAlgo) })

	xml := `<env xmlns:u="urn:u"><t ID="r">x</t></env>`
	doc := etree.NewDocument()
	if err := doc.ReadFromString(xml); err != nil {
		t.Fatal(err)
	}

	digest := func(first, second string) string {
		t.Helper()
		refXML := `<Reference URI="">` +
			`<Transforms>` +
			`<Transform Algorithm="` + first + `"></Transform>` +
			`<Transform Algorithm="` + second + `"></Transform>` +
			`</Transforms>` +
			`<DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"></DigestMethod>` +
			`<DigestValue>AAAA</DigestValue></Reference>`
		refDoc := etree.NewDocument()
		if err := refDoc.ReadFromString(refXML); err != nil {
			t.Fatal(err)
		}
		v := Validator{signatureData: signatureData{xml: doc}}
		got, _, err := v.digestReference(refDoc.Root())
		if err != nil {
			t.Fatal(err)
		}
		return got
	}

	exc := "http://www.w3.org/2001/10/xml-exc-c14n#"
	c14nThenCustom := digest(exc, customAlgo)
	customThenC14N := digest(customAlgo, exc)
	if c14nThenCustom == customThenC14N {
		t.Fatal("exclusive C14N before a custom transform must not match custom then exclusive C14N")
	}

	ref := etree.NewElement("Reference")
	ref.CreateElement("DigestMethod").CreateAttr("Algorithm", "http://www.w3.org/2001/04/xmlenc#sha256")
	resultDoc := etree.NewDocument()
	if err := resultDoc.ReadFromString(`<result>absent</result>`); err != nil {
		t.Fatal(err)
	}
	wantC14NThenCustom, err := calculateHashFromElement(ref, resultDoc.Root())
	if err != nil {
		t.Fatal(err)
	}
	if c14nThenCustom != wantC14NThenCustom {
		t.Fatalf("c14n-then-custom got %s, want %s", c14nThenCustom, wantC14NThenCustom)
	}

	wantCustomThenC14N, err := ExclusiveCanonicalization{}.Process(`<result>urn:u</result>`, "")
	if err != nil {
		t.Fatal(err)
	}
	wantCustomThenC14NHash, err := calculateHashFromString(ref, wantCustomThenC14N)
	if err != nil {
		t.Fatal(err)
	}
	if customThenC14N != wantCustomThenC14NHash {
		t.Fatalf("custom-then-c14n got %s, want %s (canonical %q)", customThenC14N, wantCustomThenC14NHash, wantCustomThenC14N)
	}
}

func TestDigestReferenceC14NThenEnvelopedOnFragment(t *testing.T) {
	exc := "http://www.w3.org/2001/10/xml-exc-c14n#"
	env := "http://www.w3.org/2000/09/xmldsig#enveloped-signature"
	digest := func(first, second string) string {
		t.Helper()
		ref := `<Reference URI="#r"><Transforms>` +
			`<Transform Algorithm="` + first + `"></Transform>` +
			`<Transform Algorithm="` + second + `"></Transform>` +
			`</Transforms>` +
			`<DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"></DigestMethod>` +
			`<DigestValue>AAAA</DigestValue></Reference>`
		v, err := NewValidator(envelopeWithReferences(ref))
		if err != nil {
			t.Fatal(err)
		}
		v.Certificates = []x509.Certificate{testRSACertificate(t)}
		if err := v.loadValuesFromXML(); err != nil {
			t.Fatal(err)
		}
		el := v.signedInfo.FindElement("./Reference")
		if el == nil {
			t.Fatal("missing Reference")
		}
		got, _, err := v.digestReference(el)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	c14nThenEnv := digest(exc, env)
	envThenC14N := digest(env, exc)
	if c14nThenEnv != envThenC14N {
		t.Fatalf("c14n-then-enveloped %s, enveloped-then-c14n %s", c14nThenEnv, envThenC14N)
	}
}

func TestDigestReferenceRejectsMultipleC14NTransforms(t *testing.T) {
	ref := `<Reference URI="#r"><Transforms>` +
		`<Transform Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315"></Transform>` +
		`<Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></Transform>` +
		`</Transforms>` +
		`<DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"></DigestMethod>` +
		`<DigestValue>AAAA</DigestValue></Reference>`
	err := validateEnvelope(t, envelopeWithReferences(ref))
	if err == nil {
		t.Fatal("expected error for multiple c14n transforms")
	}
	if !strings.Contains(err.Error(), "multiple canonicalization transforms") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestSignRejectsTooManyReferences(t *testing.T) {
	var b strings.Builder
	for i := 0; i < maxReferences+1; i++ {
		b.WriteString(dummyReference("#r"))
	}
	signer, err := NewSigner(envelopeWithReferences(b.String()))
	if err != nil {
		t.Fatal(err)
	}
	_, err = signer.Sign(nil)
	if err == nil {
		t.Fatal("expected error when SignedInfo exceeds the reference limit")
	}
	if !strings.Contains(err.Error(), "exceeds the limit") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestCloneIfSameDetachesLiveDocument(t *testing.T) {
	v, err := NewValidator(envelopeWithReferences(dummyReference("")))
	if err != nil {
		t.Fatal(err)
	}
	v.Certificates = []x509.Certificate{testRSACertificate(t)}
	if err := v.loadValuesFromXML(); err != nil {
		t.Fatal(err)
	}
	ref := v.signedInfo.FindElement("./Reference")
	if ref == nil {
		t.Fatal("missing Reference")
	}
	if referenceRequiresDocumentCopy(ref) {
		t.Fatal("empty-URI dummy ref should not require a working copy")
	}

	out, err := v.getReferencedXML(ref, v.xml)
	if err != nil {
		t.Fatal(err)
	}
	if out != v.xml {
		t.Fatal("empty URI should return the input document")
	}

	detached := cloneIfSame(v.xml, out)
	if detached == v.xml {
		t.Fatal("cloneIfSame must not return the live validator document")
	}
	detached.Root().CreateAttr("x", "1")
	if v.xml.Root().SelectAttrValue("x", "") == "1" {
		t.Fatal("mutating the returned document leaked into validator xml")
	}
}

func referencedFragment(t *testing.T, xml string) string {
	t.Helper()
	v, err := NewValidator(xml)
	if err != nil {
		t.Fatal(err)
	}
	v.Certificates = []x509.Certificate{testRSACertificate(t)}
	if err := v.loadValuesFromXML(); err != nil {
		t.Fatal(err)
	}
	ref := v.signedInfo.FindElement("./Reference")
	if ref == nil {
		t.Fatal("missing Reference")
	}
	doc, err := v.getReferencedXML(ref, v.xml)
	if err != nil {
		t.Fatal(err)
	}
	out, err := doc.WriteToString()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestGetReferencedXMLOmitsUnsignedXMLAttrsOnExclusiveC14N(t *testing.T) {
	xml := `<p:root xmlns:p="urn:p" xml:lang="fr"><t ID="r"/>` +
		`<Signature xmlns="http://www.w3.org/2000/09/xmldsig#"><SignedInfo>` +
		`<CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></CanonicalizationMethod>` +
		`<SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"></SignatureMethod>` +
		`<Reference URI="#r"><Transforms>` +
		`<Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></Transform>` +
		`</Transforms>` +
		`<DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"></DigestMethod>` +
		`<DigestValue>AAAA</DigestValue></Reference>` +
		`</SignedInfo><SignatureValue>AAAA</SignatureValue></Signature></p:root>`
	out := referencedFragment(t, xml)
	if strings.Contains(out, "xml:lang") {
		t.Fatalf("exclusive fragment must not inherit unsigned xml:lang: %s", out)
	}
	if strings.Contains(out, `xmlns:p="urn:p"`) {
		t.Fatalf("exclusive fragment must not inherit unused prefix: %s", out)
	}
}

func TestGetReferencedXMLCopiesUtilizedPrefixOnExclusiveC14N(t *testing.T) {
	xml := `<p:root xmlns:p="urn:p" xmlns:unused="urn:u"><p:t ID="r"/>` +
		`<Signature xmlns="http://www.w3.org/2000/09/xmldsig#"><SignedInfo>` +
		`<CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></CanonicalizationMethod>` +
		`<SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"></SignatureMethod>` +
		`<Reference URI="#r"><Transforms>` +
		`<Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></Transform>` +
		`</Transforms>` +
		`<DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"></DigestMethod>` +
		`<DigestValue>AAAA</DigestValue></Reference>` +
		`</SignedInfo><SignatureValue>AAAA</SignatureValue></Signature></p:root>`
	out := referencedFragment(t, xml)
	if !strings.Contains(out, `xmlns:p="urn:p"`) {
		t.Fatalf("exclusive fragment should keep utilized prefix: %s", out)
	}
	if strings.Contains(out, `xmlns:unused`) {
		t.Fatalf("exclusive fragment must not inherit unused prefix: %s", out)
	}
}

func TestGetReferencedXMLCopiesDefaultNSOnUnprefixedExclusiveC14N(t *testing.T) {
	xml := `<root xmlns="urn:one" xmlns:unused="urn:u"><t ID="r"/>` +
		`<Signature xmlns="http://www.w3.org/2000/09/xmldsig#"><SignedInfo>` +
		`<CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></CanonicalizationMethod>` +
		`<SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"></SignatureMethod>` +
		`<Reference URI="#r"><Transforms>` +
		`<Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></Transform>` +
		`</Transforms>` +
		`<DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"></DigestMethod>` +
		`<DigestValue>AAAA</DigestValue></Reference>` +
		`</SignedInfo><SignatureValue>AAAA</SignatureValue></Signature></root>`
	out := referencedFragment(t, xml)
	if !strings.Contains(out, `xmlns="urn:one"`) {
		t.Fatalf("exclusive unprefixed fragment should keep utilized default NS: %s", out)
	}
	if strings.Contains(out, `xmlns:unused`) {
		t.Fatalf("exclusive fragment must not inherit unused prefix: %s", out)
	}
}

func TestDigestReferenceCoversInheritedDefaultNSOnExclusiveC14N(t *testing.T) {
	digest := func(defaultNS string) string {
		t.Helper()
		xml := `<root xmlns="` + defaultNS + `"><t ID="r"/>` +
			`<Signature xmlns="http://www.w3.org/2000/09/xmldsig#"><SignedInfo>` +
			`<CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></CanonicalizationMethod>` +
			`<SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"></SignatureMethod>` +
			`<Reference URI="#r"><Transforms>` +
			`<Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></Transform>` +
			`</Transforms>` +
			`<DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"></DigestMethod>` +
			`<DigestValue>AAAA</DigestValue></Reference>` +
			`</SignedInfo><SignatureValue>AAAA</SignatureValue></Signature></root>`
		v, err := NewValidator(xml)
		if err != nil {
			t.Fatal(err)
		}
		v.Certificates = []x509.Certificate{testRSACertificate(t)}
		if err := v.loadValuesFromXML(); err != nil {
			t.Fatal(err)
		}
		ref := v.signedInfo.FindElement("./Reference")
		if ref == nil {
			t.Fatal("missing Reference")
		}
		got, _, err := v.digestReference(ref)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	one := digest("urn:one")
	two := digest("urn:two")
	if one == two {
		t.Fatal("exclusive digest must cover inherited default namespace")
	}
}

func TestGetReferencedXMLCopiesPrefixListOnExclusiveC14N(t *testing.T) {
	xml := `<p:root xmlns:p="urn:p" xmlns:xsd="urn:xsd"><p:t ID="r"/>` +
		`<Signature xmlns="http://www.w3.org/2000/09/xmldsig#"><SignedInfo>` +
		`<CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></CanonicalizationMethod>` +
		`<SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"></SignatureMethod>` +
		`<Reference URI="#r"><Transforms>` +
		`<Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#">` +
		`<InclusiveNamespaces xmlns="http://www.w3.org/2001/10/xml-exc-c14n#" PrefixList="xsd"></InclusiveNamespaces>` +
		`</Transform>` +
		`</Transforms>` +
		`<DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"></DigestMethod>` +
		`<DigestValue>AAAA</DigestValue></Reference>` +
		`</SignedInfo><SignatureValue>AAAA</SignatureValue></Signature></p:root>`
	out := referencedFragment(t, xml)
	if !strings.Contains(out, `xmlns:p="urn:p"`) {
		t.Fatalf("exclusive fragment should keep utilized prefix: %s", out)
	}
	if !strings.Contains(out, `xmlns:xsd="urn:xsd"`) {
		t.Fatalf("exclusive fragment should keep PrefixList prefix: %s", out)
	}
}

func TestGetReferencedXMLCopiesXMLAttrsOnInclusiveC14N(t *testing.T) {
	xml := `<p:root xmlns:p="urn:p" xml:lang="fr"><t ID="r"/>` +
		`<Signature xmlns="http://www.w3.org/2000/09/xmldsig#"><SignedInfo>` +
		`<CanonicalizationMethod Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315"></CanonicalizationMethod>` +
		`<SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"></SignatureMethod>` +
		`<Reference URI="#r">` +
		`<DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"></DigestMethod>` +
		`<DigestValue>AAAA</DigestValue></Reference>` +
		`</SignedInfo><SignatureValue>AAAA</SignatureValue></Signature></p:root>`
	out := referencedFragment(t, xml)
	if !strings.Contains(out, `xml:lang="fr"`) {
		t.Fatalf("inclusive fragment should inherit xml:lang: %s", out)
	}
	if !strings.Contains(out, `xmlns:p="urn:p"`) {
		t.Fatalf("inclusive fragment should keep in-scope prefix: %s", out)
	}
}

func TestReferenceRequiresDocumentCopy(t *testing.T) {
	cases := []struct {
		name string
		xml  string
		want bool
	}{
		{
			name: "no transforms",
			xml:  `<Reference URI="#r"><DigestValue>AAAA</DigestValue></Reference>`,
			want: false,
		},
		{
			name: "c14n only",
			xml: `<Reference URI="#r"><Transforms>` +
				`<Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></Transform>` +
				`</Transforms></Reference>`,
			want: false,
		},
		{
			name: "enveloped signature",
			xml: `<Reference URI="#r"><Transforms>` +
				`<Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"></Transform>` +
				`<Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></Transform>` +
				`</Transforms></Reference>`,
			want: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doc, err := parseXML(tc.xml)
			if err != nil {
				t.Fatal(err)
			}
			got := referenceRequiresDocumentCopy(doc.Root())
			if got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}
