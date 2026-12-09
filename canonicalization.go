package signedxml

import (
	"fmt"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
)

type c14N10RecCanonicalizer struct {
	WithComments bool
}

func (c *c14N10RecCanonicalizer) ProcessElement(inputXML *etree.Element, transformXML string) (outputXML string, err error) {
	transformedXML, err := c.processElement(inputXML, transformXML)
	if err != nil {
		return "", err
	}
	return transformedXML, nil
}

func (c *c14N10RecCanonicalizer) ProcessDocument(doc *etree.Document, transformXML string) (outputXML string, err error) {

	transformedXML, err := c.processElement(doc.Root(), transformXML)
	if err != nil {
		return "", err
	}
	return transformedXML, nil
}

func (c c14N10RecCanonicalizer) Process(inputXML string, transformXML string) (outputXML string, err error) {
	doc := etree.NewDocument()
	doc.ReadSettings.PreserveCData = true
	err = doc.ReadFromString(inputXML)
	if err != nil {
		return "", err
	}
	return c.ProcessDocument(doc, transformXML)
}

func (c *c14N10RecCanonicalizer) processElement(inputXML *etree.Element, transformXML string) (outputXML string, err error) {
	var canon dsig.Canonicalizer
	if c.WithComments {
		canon = dsig.MakeC14N10WithCommentsCanonicalizer()
	} else {
		canon = dsig.MakeC14N10RecCanonicalizer()
	}

	el, err := withInheritedContext(inputXML)
	if err != nil {
		return "", err
	}
	out, err := canon.Canonicalize(el)
	if err != nil {
		return "", err
	}
	return string(out), nil
}

type c14N11Canonicalizer struct {
	WithComments bool
}

func (c *c14N11Canonicalizer) ProcessElement(inputXML *etree.Element, transformXML string) (outputXML string, err error) {
	transformedXML, err := c.processElement(inputXML, transformXML)
	if err != nil {
		return "", err
	}
	return transformedXML, nil
}

func (c *c14N11Canonicalizer) ProcessDocument(doc *etree.Document, transformXML string) (outputXML string, err error) {

	transformedXML, err := c.processElement(doc.Root(), transformXML)
	if err != nil {
		return "", err
	}
	return transformedXML, nil
}

func (c c14N11Canonicalizer) Process(inputXML string, transformXML string) (outputXML string, err error) {
	doc := etree.NewDocument()
	doc.ReadSettings.PreserveCData = true
	err = doc.ReadFromString(inputXML)
	if err != nil {
		return "", err
	}
	return c.ProcessDocument(doc, transformXML)
}

func (c *c14N11Canonicalizer) processElement(inputXML *etree.Element, transformXML string) (outputXML string, err error) {
	var canon dsig.Canonicalizer
	if c.WithComments {
		canon = dsig.MakeC14N11WithCommentsCanonicalizer()
	} else {
		canon = dsig.MakeC14N11Canonicalizer()
	}

	el, err := withAncestorNamespaces(inputXML)
	if err != nil {
		return "", err
	}
	out, err := canon.Canonicalize(el)
	if err != nil {
		return "", err
	}
	return string(out), nil
}

func withAncestorNamespaces(el *etree.Element) (*etree.Element, error) {
	namespaces := collectAncestorNamespaces(el)
	if len(namespaces) > maxInScopeNamespaces {
		return nil, fmt.Errorf("signedxml: inclusive canonicalization exceeded %d in-scope namespaces", maxInScopeNamespaces)
	}
	if len(namespaces) == 0 {
		return el, nil
	}
	out := el.Copy()
	for prefix, uri := range namespaces {
		if prefix == "xml" {
			continue
		}
		space, key := "", "xmlns"
		if prefix != "" {
			space, key = "xmlns", prefix
		}
		if hasExactAttr(out, space, key) {
			continue
		}
		if prefix == "" {
			out.CreateAttr("xmlns", uri)
		} else {
			out.CreateAttr("xmlns:"+prefix, uri)
		}
	}
	return out, nil
}

func withInheritedContext(el *etree.Element) (*etree.Element, error) {
	if el.Parent() == nil {
		return el, nil
	}
	out, err := withAncestorNamespaces(el)
	if err != nil {
		return nil, err
	}
	if out == el {
		out = el.Copy()
	}
	copyAbsentXMLAttrs(el, out)
	return out, nil
}

func copyAbsentXMLAttrs(src, dst *etree.Element) {
	for current := src.Parent(); current != nil; current = current.Parent() {
		for _, attr := range current.Attr {
			if attr.Space == "xml" && !hasExactAttr(dst, "xml", attr.Key) {
				dst.CreateAttr("xml:"+attr.Key, attr.Value)
			}
		}
	}
}

func hasExactAttr(el *etree.Element, space, key string) bool {
	for _, attr := range el.Attr {
		if attr.Space == space && attr.Key == key {
			return true
		}
	}
	return false
}
