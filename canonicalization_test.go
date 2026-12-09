package signedxml

import (
	"fmt"
	"strings"
	"testing"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
)

func TestC14N11ProcessElementInheritsAncestorNamespaces(t *testing.T) {
	cases := []struct {
		name  string
		input string
		path  string
		want  string
	}{
		{
			name:  "inherited prefixes and default namespace",
			input: `<root xmlns="urn:d" xmlns:p="urn:p"><p:target/></root>`,
			path:  "//p:target",
			want:  `<p:target xmlns="urn:d" xmlns:p="urn:p"></p:target>`,
		},
		{
			name:  "own declaration wins over ancestor",
			input: `<a:root xmlns:a="urn:a" xmlns:b="urn:b-outer" xmlns="urn:default"><a:child xmlns:b="urn:b-inner" b:attr="1"><leaf/></a:child></a:root>`,
			path:  "//a:child",
			want:  `<a:child xmlns="urn:default" xmlns:a="urn:a" xmlns:b="urn:b-inner" b:attr="1"><leaf></leaf></a:child>`,
		},
		{
			name:  "undeclared default namespace is not rendered",
			input: `<root xmlns="urn:d"><mid xmlns=""><target/></mid></root>`,
			path:  "//target",
			want:  `<target></target>`,
		},
		{
			name:  "root element without ancestors",
			input: `<a:root xmlns:a="urn:a"><a:child/></a:root>`,
			path:  "/a:root",
			want:  `<a:root xmlns:a="urn:a"><a:child></a:child></a:root>`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doc := etree.NewDocument()
			if err := doc.ReadFromString(tc.input); err != nil {
				t.Fatal(err)
			}
			el := doc.FindElement(tc.path)
			if el == nil {
				t.Fatalf("missing %s", tc.path)
			}
			before, err := doc.WriteToString()
			if err != nil {
				t.Fatal(err)
			}

			got, err := CanonicalizationAlgorithms[dsig.CanonicalXML11AlgorithmId.String()].ProcessElement(el, "")
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}

			after, err := doc.WriteToString()
			if err != nil {
				t.Fatal(err)
			}
			if after != before {
				t.Fatalf("input document was modified: %q", after)
			}
		})
	}
}

func TestC14N10KeepsOwnDeclarationsOverAncestors(t *testing.T) {
	cases := []struct {
		name  string
		input string
		want  string
	}{
		{
			name:  "own default namespace, prefix and xml:lang win",
			input: `<root xmlns="urn:outer" xmlns:p="urn:p-outer" xml:lang="en"><a xmlns="urn:inner" xmlns:p="urn:p-inner" Id="x" xml:lang="fr"><p:b/></a></root>`,
			want:  `<a xmlns="urn:inner" xmlns:p="urn:p-inner" Id="x" xml:lang="fr"><p:b></p:b></a>`,
		},
		{
			name:  "inherits absent namespaces and xml attributes",
			input: `<root xmlns="urn:outer" xmlns:p="urn:p-outer" xml:lang="en" xml:space="preserve"><a Id="x"><p:b/></a></root>`,
			want:  `<a xmlns="urn:outer" xmlns:p="urn:p-outer" Id="x" xml:lang="en" xml:space="preserve"><p:b></p:b></a>`,
		},
		{
			name:  "nearest ancestor xml attribute wins",
			input: `<root xml:lang="en"><mid xml:lang="de"><a Id="x"/></mid></root>`,
			want:  `<a Id="x" xml:lang="de"></a>`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doc := etree.NewDocument()
			if err := doc.ReadFromString(tc.input); err != nil {
				t.Fatal(err)
			}
			el := doc.FindElement("//[@Id='x']")
			if el == nil {
				t.Fatal("missing element with Id x")
			}
			before, err := doc.WriteToString()
			if err != nil {
				t.Fatal(err)
			}

			got, err := CanonicalizationAlgorithms[dsig.CanonicalXML10RecAlgorithmId.String()].ProcessElement(el, "")
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Fatalf("ProcessElement got %q, want %q", got, tc.want)
			}

			ref := etree.NewElement("Reference")
			ref.CreateElement("DigestMethod").CreateAttr("Algorithm", "http://www.w3.org/2001/04/xmlenc#sha256")
			digest, err := calculateHashFromElement(ref, el)
			if err != nil {
				t.Fatal(err)
			}
			wantDigest, err := calculateHashFromString(ref, tc.want)
			if err != nil {
				t.Fatal(err)
			}
			if digest != wantDigest {
				t.Fatalf("calculateHashFromElement got %s, want %s", digest, wantDigest)
			}

			after, err := doc.WriteToString()
			if err != nil {
				t.Fatal(err)
			}
			if after != before {
				t.Fatalf("input document was modified: %q", after)
			}
		})
	}
}

func TestWithAncestorNamespacesIgnoresPrefixedXmlnsLocalName(t *testing.T) {
	doc := etree.NewDocument()
	if err := doc.ReadFromString(`<root xmlns="urn:d"><a xmlns:foo="urn:foo" foo:xmlns="not-ns" Id="x"/></root>`); err != nil {
		t.Fatal(err)
	}
	el := doc.FindElement("//a")
	if el == nil {
		t.Fatal("missing a")
	}
	got, err := CanonicalizationAlgorithms[dsig.CanonicalXML11AlgorithmId.String()].ProcessElement(el, "")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, `xmlns="urn:d"`) {
		t.Fatalf("default namespace should still be inherited: %q", got)
	}
}

func TestWithAncestorNamespacesOmitsReservedXMLPrefix(t *testing.T) {
	doc := etree.NewDocument()
	if err := doc.ReadFromString(`<root xmlns:xml="http://www.w3.org/XML/1998/namespace" xmlns:p="urn:p"><p:target ID="r"/></root>`); err != nil {
		t.Fatal(err)
	}
	el := doc.FindElement("//p:target")
	if el == nil {
		t.Fatal("missing p:target")
	}
	got, err := CanonicalizationAlgorithms[dsig.CanonicalXML10RecAlgorithmId.String()].ProcessElement(el, "")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(got, "xmlns:xml") {
		t.Fatalf("reserved xml prefix must not be emitted: %q", got)
	}
	if !strings.Contains(got, `xmlns:p="urn:p"`) {
		t.Fatalf("ordinary inherited prefix should still be emitted: %q", got)
	}
}

func TestInclusiveC14NAncestorNamespaceLimit(t *testing.T) {
	var sb strings.Builder
	sb.WriteString(`<root`)
	for i := 0; i <= maxInScopeNamespaces; i++ {
		fmt.Fprintf(&sb, ` xmlns:p%d="urn:%d"`, i, i)
	}
	sb.WriteString(`><a Id="x"/></root>`)

	doc := etree.NewDocument()
	if err := doc.ReadFromString(sb.String()); err != nil {
		t.Fatal(err)
	}
	el := doc.FindElement("//a")
	if el == nil {
		t.Fatal("missing a")
	}

	algos := []string{
		dsig.CanonicalXML10RecAlgorithmId.String(),
		dsig.CanonicalXML11AlgorithmId.String(),
	}
	for _, algo := range algos {
		t.Run(algo, func(t *testing.T) {
			_, err := CanonicalizationAlgorithms[algo].ProcessElement(el, "")
			if err == nil {
				t.Fatal("expected error when exceeding in-scope namespace limit")
			}
			if !strings.Contains(err.Error(), "in-scope namespaces") {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}
