package signedxml

import (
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
