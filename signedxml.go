// Package signedxml transforms and validates signedxml documents
package signedxml

import (
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
)

// envelopedSignatureAlgorithmURI is the XML DSig transform URI for removing
// the enclosing Signature element before computing a reference digest.
const envelopedSignatureAlgorithmURI = "http://www.w3.org/2000/09/xmldsig#enveloped-signature"

// envelopedSignatureMarkerAttr temporarily tags the current Signature element
// inside a copied document when a transform runs before enveloped-signature.
const envelopedSignatureMarkerAttr = "signedxml-enveloped-target"

// maxReferences caps SignedInfo Reference elements processed during
// validation and signing. Legitimate SAML/WS-Federation and XAdES
// documents use a handful of references; this bound rejects adversarial
// input that would otherwise deep-copy the document once per reference.
const maxReferences = 32

func init() {
	hashAlgorithms = map[string]crypto.Hash{
		"http://www.w3.org/2001/04/xmldsig-more#md5":    crypto.MD5,
		"http://www.w3.org/2000/09/xmldsig#sha1":        crypto.SHA1,
		"http://www.w3.org/2001/04/xmldsig-more#sha224": crypto.SHA224,
		"http://www.w3.org/2001/04/xmlenc#sha256":       crypto.SHA256,
		"http://www.w3.org/2001/04/xmldsig-more#sha384": crypto.SHA384,
		"http://www.w3.org/2001/04/xmlenc#sha512":       crypto.SHA512,
	}

	signatureAlgorithms = map[string]x509.SignatureAlgorithm{
		"http://www.w3.org/2001/04/xmldsig-more#rsa-md2":      x509.MD2WithRSA,
		"http://www.w3.org/2001/04/xmldsig-more#rsa-md5":      x509.MD5WithRSA,
		"http://www.w3.org/2000/09/xmldsig#rsa-sha1":          x509.SHA1WithRSA,
		"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256":   x509.SHA256WithRSA,
		"http://www.w3.org/2001/04/xmldsig-more#rsa-sha384":   x509.SHA384WithRSA,
		"http://www.w3.org/2001/04/xmldsig-more#rsa-sha512":   x509.SHA512WithRSA,
		"http://www.w3.org/2000/09/xmldsig#dsa-sha1":          x509.DSAWithSHA1,
		"http://www.w3.org/2000/09/xmldsig#dsa-sha256":        x509.DSAWithSHA256,
		"http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha1":   x509.ECDSAWithSHA1,
		"http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256": x509.ECDSAWithSHA256,
		"http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384": x509.ECDSAWithSHA384,
		"http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512": x509.ECDSAWithSHA512,
		// RSA-PSS (RSASSA-PSS) algorithms - RFC 6931 Section 2.3.10
		"http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1": x509.SHA256WithRSAPSS,
		"http://www.w3.org/2007/05/xmldsig-more#sha384-rsa-MGF1": x509.SHA384WithRSAPSS,
		"http://www.w3.org/2007/05/xmldsig-more#sha512-rsa-MGF1": x509.SHA512WithRSAPSS,
		// Ed25519 (EdDSA) algorithms - RFC 9231 Section 2.3.1, eDelivery AS4 2.0
		"http://www.w3.org/2021/04/xmldsig-more#eddsa-ed25519": x509.PureEd25519,
	}

	CanonicalizationAlgorithms = map[string]CanonicalizationAlgorithm{
		"http://www.w3.org/2000/09/xmldsig#enveloped-signature": EnvelopedSignature{},
		"http://www.w3.org/2001/10/xml-exc-c14n#":               ExclusiveCanonicalization{},
		"http://www.w3.org/2001/10/xml-exc-c14n#WithComments":   ExclusiveCanonicalization{WithComments: true},
		dsig.CanonicalXML11AlgorithmId.String():                 &c14N11Canonicalizer{},
		dsig.CanonicalXML11WithCommentsAlgorithmId.String():     &c14N11Canonicalizer{WithComments: true},
		dsig.CanonicalXML10RecAlgorithmId.String():              &c14N10RecCanonicalizer{},
		dsig.CanonicalXML10WithCommentsAlgorithmId.String():     &c14N10RecCanonicalizer{WithComments: true},
	}
}

// CanonicalizationAlgorithm defines an interface for processing an XML
// document into a standard format.
//
// If any child elements are in the Transform node, the entire transform node
// will be passed to the Process method through the transformXML parameter as an
// XML string. This is necessary for transforms that need additional processing
// data, like XPath (http://www.w3.org/TR/xmldsig-core/#sec-XPath). If there are
// no child elements in Transform (or CanonicalizationMethod), then an empty
// string will be passed through.
type CanonicalizationAlgorithm interface {
	// ProcessElement is called to transform an XML Element within an XML Document
	// using the implementing algorithm
	ProcessElement(inputXML *etree.Element, transformXML string) (outputXML string, err error)

	// ProcessDocument is called to transform an XML Document using the implementing
	// algorithm.
	ProcessDocument(doc *etree.Document, transformXML string) (outputXML string, err error)

	// Process is called to transform a string containing XML text using the implementing
	// algorithm. The inputXML parameter should contain a complete XML Document. It is not
	// correct to use this function on XML fragments. Retained for backward comparability.
	// Use ProcessElement or ProcessDocument if possible.
	Process(inputXML string, transformXML string) (outputXML string, err error)
}

// CanonicalizationAlgorithms maps the CanonicalizationMethod or
// Transform Algorithm URIs to a type that implements the
// CanonicalizationAlgorithm interface.
//
// Implementations are provided for the following transforms:
//
//	http://www.w3.org/2000/09/xmldsig#enveloped-signature (EnvelopedSignature)
//	http://www.w3.org/TR/2001/REC-xml-c14n-20010315 (C14N 1.0)
//	http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments (C14N 1.0 WithComments)
//	http://www.w3.org/2001/10/xml-exc-c14n# (ExclusiveCanonicalization)
//	http://www.w3.org/2001/10/xml-exc-c14n#WithComments (ExclusiveCanonicalizationWithComments)
//	http://www.w3.org/2006/12/xml-c14n11 (C14N 1.1)
//	http://www.w3.org/2006/12/xml-c14n11#WithComments (C14N 1.1 WithComments)
//
// Custom implementations can be added to the map
var CanonicalizationAlgorithms map[string]CanonicalizationAlgorithm
var hashAlgorithms map[string]crypto.Hash
var signatureAlgorithms map[string]x509.SignatureAlgorithm

// rsaPSSHashAlgorithms maps RSA-PSS signature algorithms to their corresponding
// hash functions. Used by both signer and validator.
var rsaPSSHashAlgorithms = map[x509.SignatureAlgorithm]crypto.Hash{
	x509.SHA256WithRSAPSS: crypto.SHA256,
	x509.SHA384WithRSAPSS: crypto.SHA384,
	x509.SHA512WithRSAPSS: crypto.SHA512,
}

// signatureData provides options for verifying a signed XML document
type signatureData struct {
	xml               *etree.Document
	signature         *etree.Element
	explicitSignature bool
	signedInfo        *etree.Element
	sigValue          string
	sigAlgorithm      x509.SignatureAlgorithm
	canonAlgorithm    CanonicalizationAlgorithm
	canonTransform    string // InclusiveNamespaces or other transform content from CanonicalizationMethod
	refIDAttribute    string
}

// SetSignature can be used to assign an external signature for the XML doc
// that Validator will verify
func (s *signatureData) SetSignature(sig string) error {
	doc := etree.NewDocument()
	doc.ReadSettings.PreserveCData = true
	err := doc.ReadFromString(sig)
	if err != nil {
		s.signature = nil
		s.explicitSignature = false
		return err
	}
	s.signature = doc.Root()
	s.explicitSignature = s.signature != nil
	return nil
}

func (s *signatureData) envelopedSignatures() []*etree.Element {
	if s.xml == nil {
		return nil
	}
	var sigs []*etree.Element
	for _, sig := range s.xml.FindElements("//Signature") {
		if sig.NamespaceURI() == dsig.Namespace {
			sigs = append(sigs, sig)
		}
	}
	return sigs
}

func (s *signatureData) parseEnvelopedSignature() error {
	if sigs := s.envelopedSignatures(); len(sigs) > 0 {
		s.signature = sigs[0]
		return nil
	}
	sig := s.xml.FindElement("//Signature")
	if sig != nil {
		s.signature = sig
	} else {
		return errors.New("signedxml: Unable to find a unique signature element " +
			"in the xml document. The signature must either be enveloped in the " +
			"xml doc or assigned with SetSignature")
	}
	return nil
}

func (s *signatureData) parseSignedInfo() error {
	s.signedInfo = nil
	s.signedInfo = s.signature.SelectElement("SignedInfo")
	if s.signedInfo == nil {
		return errors.New("signedxml: unable to find SignedInfo element")
	}

	// move the Signature level namespace down to SignedInfo so that the signature
	// value will match up, while preserving existing attributes
	if s.signedInfo.Space != "" {
		attr := s.signature.SelectAttr(s.signedInfo.Space)
		if attr != nil && !hasExactAttr(s.signedInfo, "xmlns", s.signedInfo.Space) {
			// Prepend the namespace attribute while keeping existing attributes
			existingAttrs := s.signedInfo.Attr
			s.signedInfo.Attr = append([]etree.Attr{*attr}, existingAttrs...)
		}
	} else {
		attr := s.signature.SelectAttr("xmlns")
		if attr != nil && !hasExactAttr(s.signedInfo, "", "xmlns") {
			// Prepend the namespace attribute while keeping existing attributes
			existingAttrs := s.signedInfo.Attr
			s.signedInfo.Attr = append([]etree.Attr{*attr}, existingAttrs...)
		}
	}

	// Copy SignedInfo xmlns: into itself if it does not exist and is defined as a root attribute
	root := s.xml.Root()

	if root != nil {
		sigNS := root.SelectAttr("xmlns:" + s.signedInfo.Space)
		if sigNS != nil {
			if s.signedInfo.SelectAttr("xmlns:"+s.signedInfo.Space) == nil {
				s.signedInfo.CreateAttr("xmlns:"+s.signedInfo.Space, sigNS.Value)
			}
		}
	}

	return nil
}

func (s *signatureData) parseSigValue() error {
	s.sigValue = ""
	sigValueElement := s.signature.SelectElement("SignatureValue")
	if sigValueElement != nil {
		s.sigValue = sigValueElement.Text()
		return nil
	}
	return errors.New("signedxml: unable to find SignatureValue")
}

func (s *signatureData) parseSigAlgorithm() error {
	s.sigAlgorithm = x509.UnknownSignatureAlgorithm
	sigMethod := s.signedInfo.SelectElement("SignatureMethod")

	var sigAlgoURI string
	if sigMethod == nil {
		return errors.New("signedxml: Unable to find SignatureMethod element")
	}

	sigAlgoURI = sigMethod.SelectAttrValue("Algorithm", "")
	if sigAlgoURI == "" {
		return errors.New("signedxml: Unable to find Algorithm in " +
			"SignatureMethod element")
	}

	sigAlgo, ok := signatureAlgorithms[sigAlgoURI]
	if ok {
		s.sigAlgorithm = sigAlgo
		return nil
	}

	return errors.New("signedxml: Unsupported Algorithm " + sigAlgoURI + " in " +
		"SignatureMethod")
}

func (s *signatureData) parseCanonAlgorithm() error {
	s.canonAlgorithm = nil
	s.canonTransform = ""
	canonMethod := s.signedInfo.SelectElement("CanonicalizationMethod")

	var canonAlgoURI string
	if canonMethod == nil {
		return errors.New("signedxml: Unable to find CanonicalizationMethod element")
	}

	canonAlgoURI = canonMethod.SelectAttrValue("Algorithm", "")
	if canonAlgoURI == "" {
		return errors.New("signedxml: Unable to find Algorithm in " +
			"CanonicalizationMethod element")
	}

	// Extract any child content (e.g., InclusiveNamespaces) for exc-c14n
	if canonMethod.ChildElements() != nil && len(canonMethod.ChildElements()) > 0 {
		tDoc := etree.NewDocument()
		tDoc.SetRoot(canonMethod.Copy())
		transformContent, err := tDoc.WriteToString()
		if err != nil {
			return err
		}
		s.canonTransform = transformContent
	}

	canonAlgo, ok := CanonicalizationAlgorithms[canonAlgoURI]
	if ok {
		s.canonAlgorithm = canonAlgo
		return nil
	}

	return errors.New("signedxml: Unsupported Algorithm " + canonAlgoURI + " in " +
		"CanonicalizationMethod")
}

// referenceRequiresDocumentCopy reports whether this Reference may mutate a
// working copy of the whole document (for example enveloped-signature).
// Canonicalization transforms operate on an element copy and do not need
// the full tree cloned first.
func referenceRequiresDocumentCopy(ref *etree.Element) bool {
	transforms := ref.SelectElement("Transforms")
	if transforms == nil {
		return false
	}
	for _, transform := range transforms.SelectElements("Transform") {
		algo := transform.SelectAttrValue("Algorithm", "")
		if algo != "" && !strings.Contains(algo, "c14n") {
			return true
		}
	}
	return false
}

func cloneIfSame(orig, doc *etree.Document) *etree.Document {
	if doc == orig {
		return orig.Copy()
	}
	return doc
}

func elementIndexPath(root, target *etree.Element) ([]int, bool) {
	if root == nil || target == nil {
		return nil, false
	}
	var rev []int
	for cur := target; cur != root; {
		parent := cur.Parent()
		if parent == nil {
			return nil, false
		}
		idx := -1
		for i, child := range parent.ChildElements() {
			if child == cur {
				idx = i
				break
			}
		}
		if idx < 0 {
			return nil, false
		}
		rev = append(rev, idx)
		cur = parent
	}
	for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
		rev[i], rev[j] = rev[j], rev[i]
	}
	return rev, true
}

func elementByIndexPath(root *etree.Element, path []int) *etree.Element {
	cur := root
	for _, idx := range path {
		if cur == nil {
			return nil
		}
		children := cur.ChildElements()
		if idx < 0 || idx >= len(children) {
			return nil
		}
		cur = children[idx]
	}
	return cur
}

func elementDepth(el *etree.Element) int {
	depth := 0
	for cur := el.Parent(); cur != nil; cur = cur.Parent() {
		depth++
	}
	return depth
}

func isAncestorOrSelf(ancestor, node *etree.Element) bool {
	if ancestor == nil || node == nil {
		return false
	}
	for cur := node; cur != nil; cur = cur.Parent() {
		if cur == ancestor {
			return true
		}
	}
	return false
}

func isDefaultEnvelopedSignature(algo CanonicalizationAlgorithm) bool {
	switch a := algo.(type) {
	case EnvelopedSignature:
		return true
	case *EnvelopedSignature:
		return a != nil
	default:
		return false
	}
}

func hasLaterDefaultEnveloped(transforms []*etree.Element) bool {
	for _, transform := range transforms {
		if transform.SelectAttrValue("Algorithm", "") == envelopedSignatureAlgorithmURI &&
			isDefaultEnvelopedSignature(CanonicalizationAlgorithms[envelopedSignatureAlgorithmURI]) {
			return true
		}
	}
	return false
}

func randomMarkerToken() (string, error) {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf[:]), nil
}

func removeAttrFromTree(root *etree.Element, attrKey, attrVal string) {
	if root == nil || attrVal == "" {
		return
	}
	if attr := root.SelectAttr(attrKey); attr != nil && attr.Value == attrVal {
		root.RemoveAttr(attrKey)
	}
	for _, child := range root.ChildElements() {
		removeAttrFromTree(child, attrKey, attrVal)
	}
}

func (s *signatureData) digestReference(ref *etree.Element) (string, *etree.Document, error) {
	doc := s.xml
	if referenceRequiresDocumentCopy(ref) {
		doc = s.xml.Copy()
	}

	var sigPath []int
	var hasSigPath bool
	if s.signature != nil && s.xml != nil && s.xml.Root() != nil {
		sigPath, hasSigPath = elementIndexPath(s.xml.Root(), s.signature)
	}
	treeIntact := true

	var transforms []*etree.Element
	if t := ref.SelectElement("Transforms"); t != nil {
		transforms = t.SelectElements("Transform")
	}

	var markerToken string
	var sigInsideRef bool
	if hasSigPath && len(transforms) > 1 && hasLaterDefaultEnveloped(transforms[1:]) {
		if origRef, err := s.findReferencedElement(ref, s.xml); err == nil {
			sigInsideRef = isAncestorOrSelf(origRef, s.signature)
		}
		if sigInCopy := elementByIndexPath(doc.Root(), sigPath); sigInCopy != nil {
			token, err := randomMarkerToken()
			if err != nil {
				return "", nil, err
			}
			markerToken = token
			sigInCopy.CreateAttr(envelopedSignatureMarkerAttr, markerToken)
			defer func() {
				if doc != nil && markerToken != "" {
					removeAttrFromTree(doc.Root(), envelopedSignatureMarkerAttr, markerToken)
				}
			}()
		}
	}

	sawC14N := false
	removedCurrent := false
	for i, transform := range transforms {
		algo := transform.SelectAttrValue("Algorithm", "")
		if strings.Contains(algo, "c14n") {
			if sawC14N {
				return "", nil, fmt.Errorf("signedxml: multiple canonicalization transforms are not supported")
			}
			sawC14N = true
			if markerToken != "" && !hasLaterDefaultEnveloped(transforms[i+1:]) {
				removeAttrFromTree(doc.Root(), envelopedSignatureMarkerAttr, markerToken)
			}
			canonicalXML, err := s.canonicalizeReferencedElement(ref, doc, transform)
			if err != nil {
				return "", nil, err
			}
			if i == len(transforms)-1 {
				digest, err := calculateHashFromString(ref, canonicalXML)
				return digest, doc, err
			}
			next := etree.NewDocument()
			next.ReadSettings.PreserveCData = true
			if err := next.ReadFromString(canonicalXML); err != nil {
				return "", nil, err
			}
			doc = next
			treeIntact = false
			continue
		}
		// Remove only the signature currently being processed so sibling and
		// nested Signature elements remain covered (W3C XML-DSig 6.6.4).
		if algo == envelopedSignatureAlgorithmURI && hasSigPath && isDefaultEnvelopedSignature(CanonicalizationAlgorithms[algo]) {
			if removedCurrent {
				continue
			}
			if treeIntact {
				sigInDoc := elementByIndexPath(doc.Root(), sigPath)
				if sigInDoc != nil && sigInDoc.Parent() != nil {
					sigInDoc.Parent().RemoveChild(sigInDoc)
					removedCurrent = true
				}
				treeIntact = false
				continue
			}
			if markerToken != "" {
				if sigInDoc := findElementByAttr(doc.Root(), envelopedSignatureMarkerAttr, markerToken); sigInDoc != nil {
					if sigInDoc.Parent() != nil {
						sigInDoc.Parent().RemoveChild(sigInDoc)
					}
					removedCurrent = true
					continue
				}
				if !sigInsideRef || doc.FindElement("//Signature") == nil {
					continue
				}
				return "", nil, errors.New("signedxml: unable to locate current signature after preceding transforms")
			}
		}
		var err error
		doc, err = processTransform(transform, doc, ALL_TRANSFORMS)
		if err != nil {
			return "", nil, err
		}
		treeIntact = false
	}

	if markerToken != "" {
		removeAttrFromTree(doc.Root(), envelopedSignatureMarkerAttr, markerToken)
	}
	refElement, err := s.findReferencedElement(ref, doc)
	if err != nil {
		return "", nil, err
	}
	digest, err := calculateHashFromElement(ref, refElement)
	return digest, doc, err
}

func (s *signatureData) canonicalizeReferencedElement(ref *etree.Element, doc *etree.Document, transform *etree.Element) (string, error) {
	refElement, err := s.findReferencedElement(ref, doc)
	if err != nil {
		return "", err
	}

	// Same-document "" and #id URIs omit comments before transforms
	// (XML DSig Reference Processing Model). WithComments c14n of that
	// node-set therefore cannot reintroduce original comments. Standalone
	// CanonicalizationAlgorithm.ProcessElement is unchanged.
	hashElement := refElement
	if sameDocumentOmitsComments(ref.SelectAttrValue("URI", "")) &&
		canonTransformKeepsComments(transform) {
		work := doc.Copy()
		hashElement, err = s.findReferencedElement(ref, work)
		if err != nil {
			return "", err
		}
		stripComments(hashElement)
	}

	transformAlgoURI := transform.SelectAttrValue("Algorithm", "")
	canonAlgo, ok := CanonicalizationAlgorithms[transformAlgoURI]
	if !ok {
		return "", fmt.Errorf("signedxml: unsupported c14n algorithm: %s", transformAlgoURI)
	}

	var transformContent string
	if transform.ChildElements() != nil {
		tDoc := etree.NewDocument()
		tDoc.SetRoot(transform.Copy())
		transformContent, err = tDoc.WriteToString()
		if err != nil {
			return "", err
		}
	}

	return canonAlgo.ProcessElement(hashElement, transformContent)
}

func (s *signatureData) getReferencedXML(reference *etree.Element, inputDoc *etree.Document) (outputDoc *etree.Document, err error) {
	uri := reference.SelectAttrValue("URI", "")
	uri = strings.Replace(uri, "#", "", 1)
	// populate doc with the referenced xml from the Reference URI
	if uri == "" {
		return inputDoc, nil
	}

	e, err := s.findReferencedElement(reference, inputDoc)
	if err != nil {
		return nil, errors.New("signedxml: unable to find refereced xml")
	}

	algo := firstC14NAlgorithm(reference)
	var el *etree.Element
	if c14nIsExclusive(algo) {
		el, err = withUtilizedNamespaces(e, exclusiveInclusivePrefixes(reference))
	} else {
		el, err = withAncestorNamespaces(e)
	}
	if err != nil {
		return nil, err
	}
	if el == e {
		el = e.Copy()
	}
	// Inclusive C14N 1.0 authenticates inherited xml:*. Exclusive C14N and
	// this library's C14N 1.1 path do not, so those attributes stay off the
	// returned fragment.
	if c14nInheritsXMLAttrs(algo) {
		copyAbsentXMLAttrs(e, el)
	}
	outputDoc = etree.NewDocument()
	outputDoc.SetRoot(el)
	return outputDoc, nil
}

func firstC14NAlgorithm(ref *etree.Element) string {
	transforms := ref.SelectElement("Transforms")
	if transforms == nil {
		return ""
	}
	for _, transform := range transforms.SelectElements("Transform") {
		algo := transform.SelectAttrValue("Algorithm", "")
		if strings.Contains(algo, "c14n") {
			return algo
		}
	}
	return ""
}

func c14nInheritsXMLAttrs(algo string) bool {
	if algo == "" {
		return true
	}
	return strings.Contains(algo, "REC-xml-c14n-20010315")
}

// sameDocumentOmitsComments reports whether XML DSig dereferencing of uri
// yields a node-set with comments removed. Empty URI and bare-name #id
// fragments omit comments; an xpointer() fragment keeps them.
func sameDocumentOmitsComments(uri string) bool {
	if uri == "" {
		return true
	}
	if !strings.HasPrefix(uri, "#") {
		return false
	}
	frag := uri[1:]
	return !strings.HasPrefix(strings.ToLower(frag), "xpointer(")
}

func canonTransformKeepsComments(transform *etree.Element) bool {
	if transform == nil {
		return false
	}
	return strings.Contains(transform.SelectAttrValue("Algorithm", ""), "WithComments")
}

func stripComments(el *etree.Element) {
	kept := el.Child[:0]
	for _, tok := range el.Child {
		switch c := tok.(type) {
		case *etree.Comment:
			continue
		case *etree.Element:
			stripComments(c)
		}
		kept = append(kept, tok)
	}
	for i := len(kept); i < len(el.Child); i++ {
		el.Child[i] = nil
	}
	el.Child = kept
}

func c14nIsExclusive(algo string) bool {
	return strings.Contains(algo, "xml-exc-c14n")
}

func exclusiveInclusivePrefixes(ref *etree.Element) map[string]struct{} {
	transforms := ref.SelectElement("Transforms")
	if transforms == nil {
		return nil
	}
	for _, transform := range transforms.SelectElements("Transform") {
		algo := transform.SelectAttrValue("Algorithm", "")
		if !strings.Contains(algo, "xml-exc-c14n") {
			continue
		}
		incl := transform.SelectElement("InclusiveNamespaces")
		if incl == nil {
			return nil
		}
		set, err := parseInclusivePrefixList(incl.SelectAttrValue("PrefixList", ""))
		if err != nil {
			return nil
		}
		return set
	}
	return nil
}

func utilizedNamespacePrefixes(el *etree.Element) map[string]struct{} {
	used := make(map[string]struct{})
	var walk func(*etree.Element)
	walk = func(n *etree.Element) {
		if n.Space != "" {
			used[n.Space] = struct{}{}
		} else {
			used[""] = struct{}{}
		}
		for _, attr := range n.Attr {
			if attr.Space != "" && attr.Space != "xmlns" && attr.Space != "xml" {
				used[attr.Space] = struct{}{}
			}
		}
		for _, child := range n.ChildElements() {
			walk(child)
		}
	}
	walk(el)
	return used
}

func withUtilizedNamespaces(el *etree.Element, extra map[string]struct{}) (*etree.Element, error) {
	namespaces := collectAncestorNamespaces(el)
	if len(namespaces) > maxInScopeNamespaces {
		return nil, fmt.Errorf("signedxml: exclusive canonicalization exceeded %d in-scope namespaces", maxInScopeNamespaces)
	}
	used := utilizedNamespacePrefixes(el)
	for prefix := range extra {
		if prefix == "#default" {
			used[""] = struct{}{}
			continue
		}
		if prefix == "xml" {
			continue
		}
		used[prefix] = struct{}{}
	}
	needed := false
	for prefix := range used {
		if _, ok := namespaces[prefix]; !ok {
			continue
		}
		space, key := "", "xmlns"
		if prefix != "" {
			space, key = "xmlns", prefix
		}
		if !hasExactAttr(el, space, key) {
			needed = true
			break
		}
	}
	if !needed {
		return el, nil
	}
	out := el.Copy()
	for prefix := range used {
		if prefix == "xml" {
			continue
		}
		uri, ok := namespaces[prefix]
		if !ok {
			continue
		}
		if prefix == "" {
			if hasExactAttr(out, "", "xmlns") {
				continue
			}
			out.CreateAttr("xmlns", uri)
		} else {
			if hasExactAttr(out, "xmlns", prefix) {
				continue
			}
			out.CreateAttr("xmlns:"+prefix, uri)
		}
	}
	return out, nil
}

// findReferencedElement finds the element referenced by the URI attribute,
// returning it in its original context (not copied). This is needed for
// proper C14N canonicalization which requires the element's namespace context.
func (s *signatureData) findReferencedElement(reference *etree.Element, inputDoc *etree.Document) (*etree.Element, error) {
	uri := reference.SelectAttrValue("URI", "")
	uri = strings.Replace(uri, "#", "", 1)

	if uri == "" {
		return inputDoc.Root(), nil
	}

	// Try the common XML ID attribute casings used in signatures.
	// SetReferenceIDAttribute overrides the list when callers need a custom name.
	attrs := []string{"ID", "Id", "id"}
	if s.refIDAttribute != "" {
		attrs = []string{s.refIDAttribute}
	}
	for _, attr := range attrs {
		if e := findElementByAttr(inputDoc.Root(), attr, uri); e != nil {
			return e, nil
		}
	}

	// SAML v1.1 Assertions use AssertionID
	if e := findElementByAttr(inputDoc.Root(), "AssertionID", uri); e != nil {
		return e, nil
	}

	return nil, errors.New("signedxml: unable to find referenced xml element")
}

// findElementByAttr returns the first element with a matching attribute name
// and value. Values are compared directly instead of interpolating them into
// an etree path, which panics on quotes.
func findElementByAttr(root *etree.Element, attrName, attrValue string) *etree.Element {
	if root == nil {
		return nil
	}

	space, key := "", attrName
	if i := strings.IndexByte(attrName, ':'); i >= 0 {
		space, key = attrName[:i], attrName[i+1:]
	}

	if elementHasAttr(root, space, key, attrValue) {
		return root
	}
	for _, child := range root.ChildElements() {
		if found := findElementByAttr(child, attrName, attrValue); found != nil {
			return found
		}
	}
	return nil
}

func elementHasAttr(e *etree.Element, space, key, value string) bool {
	for _, a := range e.Attr {
		// Empty space matches any namespace, matching etree path [@attr='val'].
		if (space == "" || space == a.Space) && a.Key == key && a.Value == value {
			return true
		}
	}
	return false
}

func getCertFromPEMString(pemString string) (*x509.Certificate, error) {
	// The X509Certificate element contains base64-encoded DER certificate data
	certPEM := fmt.Sprintf("-----BEGIN CERTIFICATE-----\n%s\n-----END CERTIFICATE-----",
		pemString)

	pemBlock, _ := pem.Decode([]byte(certPEM))
	if pemBlock == nil {
		return &x509.Certificate{}, errors.New("Could not parse Certificate PEM")
	}
	if pemBlock.Type != "CERTIFICATE" {
		return &x509.Certificate{}, fmt.Errorf("unexpected PEM block %v", pemBlock.Type)
	}

	cert, err := x509.ParseCertificate(pemBlock.Bytes)
	return cert, err
}

const ALL_TRANSFORMS string = ""

func processTransform(transform *etree.Element,
	docIn *etree.Document, onlyIfContains string) (docOut *etree.Document, err error) {

	transformAlgoURI := transform.SelectAttrValue("Algorithm", "")
	if transformAlgoURI == "" {
		return nil, errors.New("signedxml: unable to find Algorithm in Transform")
	}

	if onlyIfContains == "" || strings.Contains(transformAlgoURI, onlyIfContains) {

		transformAlgo, ok := CanonicalizationAlgorithms[transformAlgoURI]
		if !ok {
			return nil, fmt.Errorf("signedxml: unable to find matching transform"+
				"algorithm for %s in CanonicalizationAlgorithms", transformAlgoURI)
		}

		var transformContent string

		if transform.ChildElements() != nil {
			tDoc := etree.NewDocument()
			tDoc.SetRoot(transform.Copy())
			transformContent, err = tDoc.WriteToString()
			if err != nil {
				return nil, err
			}
		}

		docString, err := transformAlgo.ProcessDocument(docIn, transformContent)
		if err != nil {
			return nil, err
		}

		docOut = etree.NewDocument()
		docOut.ReadSettings.PreserveCData = true
		if err := docOut.ReadFromString(docString); err != nil {
			return nil, err
		}
	} else {
		docOut = docIn
	}

	return docOut, nil
}

// requireAvailableHash returns an error when the hash is known but not
// linked into this Go build.
func requireAvailableHash(h crypto.Hash) error {
	if !h.Available() {
		return fmt.Errorf("signedxml: hash algorithm %s is not available", h)
	}
	return nil
}

// getDigestAlgorithm extracts the digest hash algorithm from a Reference element.
func getDigestAlgorithm(reference *etree.Element) (crypto.Hash, error) {
	digestMethodElement := reference.SelectElement("DigestMethod")
	if digestMethodElement == nil {
		return 0, errors.New("signedxml: unable to find DigestMethod")
	}

	digestMethodURI := digestMethodElement.SelectAttrValue("Algorithm", "")
	if digestMethodURI == "" {
		return 0, errors.New("signedxml: unable to find Algorithm in DigestMethod")
	}

	digestAlgo, ok := hashAlgorithms[digestMethodURI]
	if !ok {
		return 0, fmt.Errorf("signedxml: unable to find matching hash"+
			"algorithm for %s in hashAlgorithms", digestMethodURI)
	}
	if err := requireAvailableHash(digestAlgo); err != nil {
		return 0, err
	}
	return digestAlgo, nil
}

// calculateHashFromString calculates the digest of an already-canonicalized XML string.
// This is used when c14n transforms have been applied and produced a canonical string.
func calculateHashFromString(reference *etree.Element, xmlString string) (string, error) {
	digestAlgo, err := getDigestAlgorithm(reference)
	if err != nil {
		return "", err
	}

	h := digestAlgo.New()
	h.Write([]byte(xmlString))
	d := h.Sum(nil)
	calculatedValue := base64.StdEncoding.EncodeToString(d)

	return calculatedValue, nil
}

// calculateHashRaw calculates the digest of a document without applying any
// canonicalization. This is used when transforms have already been applied
// (including any c14n transforms) and the document contains the canonical form.
func calculateHashRaw(reference *etree.Element, doc *etree.Document) (string, error) {
	digestAlgo, err := getDigestAlgorithm(reference)
	if err != nil {
		return "", err
	}

	// Serialize the document as-is. The transforms have already produced
	// the canonical form, so we just need to hash it.
	doc.WriteSettings.CanonicalEndTags = true
	doc.WriteSettings.CanonicalText = true
	doc.WriteSettings.CanonicalAttrVal = true

	docBytes, err := doc.WriteToBytes()
	if err != nil {
		return "", fmt.Errorf("signedxml: serialization failed: %w", err)
	}

	h := digestAlgo.New()
	h.Write(docBytes)
	d := h.Sum(nil)
	calculatedValue := base64.StdEncoding.EncodeToString(d)

	return calculatedValue, nil
}

// calculateHashFromElement calculates the digest of an element while it remains
// in its original document context. This preserves the element's namespace context
// which is essential for proper C14N canonicalization with inherited namespaces.
func calculateHashFromElement(reference *etree.Element, element *etree.Element) (string, error) {
	// Inclusive C14N 1.0 via ProcessElement, which copies ancestor xmlns*
	// and xml:* onto a parentless element without replacing local ones.
	canon, ok := CanonicalizationAlgorithms[dsig.CanonicalXML10RecAlgorithmId.String()]
	if !ok {
		return "", errors.New("signedxml: missing inclusive C14N 1.0 algorithm")
	}
	canonicalXML, err := canon.ProcessElement(element, "")
	if err != nil {
		return "", fmt.Errorf("signedxml: canonicalization failed: %w", err)
	}
	return calculateHashFromString(reference, canonicalXML)
}

// removeXMLDeclaration searches for and removes the XML declaration processing instruction.
func removeXMLDeclaration(doc *etree.Document) {
	for _, t := range doc.Child {
		if p, ok := t.(*etree.ProcInst); ok && p.Target == "xml" {
			doc.RemoveChild(p)
			break
		}
	}

	// Remove CharData right after removing the XML declaration
	for _, t2 := range doc.Child {
		if p2, ok := t2.(*etree.CharData); ok {
			doc.RemoveChild(p2)
		}
	}
}

// parseXML parses an XML string into an etree.Document and removes the XML declaration if present.
func parseXML(xml string) (*etree.Document, error) {
	doc := etree.NewDocument()
	doc.ReadSettings.PreserveCData = true
	if err := doc.ReadFromString(xml); err != nil {
		return nil, err
	}

	removeXMLDeclaration(doc)

	return doc, nil
}
