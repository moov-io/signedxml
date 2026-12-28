package signedxml

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/beevik/etree"
)

var signingAlgorithms map[x509.SignatureAlgorithm]cryptoHash

func init() {
	signingAlgorithms = map[x509.SignatureAlgorithm]cryptoHash{
		// MD2 not supported
		// x509.MD2WithRSA: cryptoHash{algorithm: "rsa", hash: crypto.MD2},
		x509.MD5WithRSA:    {algorithm: "rsa", hash: crypto.MD5},
		x509.SHA1WithRSA:   {algorithm: "rsa", hash: crypto.SHA1},
		x509.SHA256WithRSA: {algorithm: "rsa", hash: crypto.SHA256},
		x509.SHA384WithRSA: {algorithm: "rsa", hash: crypto.SHA384},
		x509.SHA512WithRSA: {algorithm: "rsa", hash: crypto.SHA512},
		// RSA-PSS (RSASSA-PSS) algorithms
		x509.SHA256WithRSAPSS: {algorithm: "rsa-pss", hash: crypto.SHA256},
		x509.SHA384WithRSAPSS: {algorithm: "rsa-pss", hash: crypto.SHA384},
		x509.SHA512WithRSAPSS: {algorithm: "rsa-pss", hash: crypto.SHA512},
		// Ed25519 (EdDSA) - RFC 9231, eDelivery AS4 2.0
		// Ed25519 is "pure" - it signs data directly without pre-hashing
		x509.PureEd25519: {algorithm: "ed25519", hash: 0},
		// DSA not supported
		// x509.DSAWithSHA1:  cryptoHash{algorithm: "dsa", hash: crypto.SHA1},
		// x509.DSAWithSHA256:cryptoHash{algorithm: "dsa", hash: crypto.SHA256},
		// Golang ECDSA support is lacking, can't seem to load private keys
		// x509.ECDSAWithSHA1:   cryptoHash{algorithm: "ecdsa", hash: crypto.SHA1},
		// x509.ECDSAWithSHA256: cryptoHash{algorithm: "ecdsa", hash: crypto.SHA256},
		// x509.ECDSAWithSHA384: cryptoHash{algorithm: "ecdsa", hash: crypto.SHA384},
		// x509.ECDSAWithSHA512: cryptoHash{algorithm: "ecdsa", hash: crypto.SHA512},
	}
}

type cryptoHash struct {
	algorithm string
	hash      crypto.Hash
}

// Signer provides options for signing an XML document
type Signer struct {
	signatureData
	privateKey crypto.Signer
}

// NewSigner returns a *Signer for the XML provided
func NewSigner(xml string) (*Signer, error) {
	doc, err := parseXML(xml)
	if err != nil {
		return nil, err
	}
	return NewSignerFromDoc(doc)
}

// NewSignerFromDoc returns a *Signer for the Document provided
func NewSignerFromDoc(doc *etree.Document) (*Signer, error) {
	s := &Signer{signatureData: signatureData{xml: doc}}
	return s, nil
}

// Sign populates the XML digest and signature based on the parameters present and privateKey given.
// When multiple enveloped Signature elements are present and SetSignature has not been called,
// they are signed from deepest (innermost) to shallowest (outermost) so outer digests cover
// populated inner signatures.
// SignedInfo may contain at most 32 Reference elements.
func (s *Signer) Sign(privateKey crypto.Signer) (string, error) {
	s.privateKey = privateKey

	if s.signature != nil {
		if err := s.signCurrentSignature(); err != nil {
			return "", err
		}
	} else {
		sigs := s.xml.FindElements("//Signature")
		switch len(sigs) {
		case 0:
			if err := s.parseEnvelopedSignature(); err != nil {
				return "", err
			}
		case 1:
			s.signature = sigs[0]
			if err := s.signCurrentSignature(); err != nil {
				s.signature = nil
				return "", err
			}
		default:
			ordered := make([]*etree.Element, len(sigs))
			copy(ordered, sigs)
			sort.SliceStable(ordered, func(i, j int) bool {
				return elementDepth(ordered[i]) > elementDepth(ordered[j])
			})
			for _, sig := range ordered {
				s.signature = sig
				if err := s.signCurrentSignature(); err != nil {
					s.signature = nil
					return "", err
				}
			}
			s.signature = nil
		}
	}

	xml, err := s.xml.WriteToString()
	if err != nil {
		return "", err
	}
	return xml, nil
}

func (s *Signer) signCurrentSignature() error {
	if err := s.parseSignedInfo(); err != nil {
		return err
	}
	if err := s.parseSigAlgorithm(); err != nil {
		return err
	}
	if err := s.parseCanonAlgorithm(); err != nil {
		return err
	}
	if err := s.setDigest(); err != nil {
		return err
	}
	return s.setSignature()
}

// SetReferenceIDAttribute set the referenceIDAttribute
func (s *Signer) SetReferenceIDAttribute(refIDAttribute string) {
	s.signatureData.refIDAttribute = refIDAttribute
}

func (s *Signer) setDigest() (err error) {
	references := s.signedInfo.FindElements("./Reference")
	if len(references) > maxReferences {
		return fmt.Errorf("signedxml: SignedInfo contains %d Reference elements, which exceeds the limit of %d", len(references), maxReferences)
	}
	for _, ref := range references {
		// Skip external references like cid: URIs (used for MIME attachments in WS-Security).
		// These have pre-computed digests and use transforms we don't implement.
		uri := ref.SelectAttrValue("URI", "")
		if strings.HasPrefix(uri, "cid:") {
			continue
		}

		calculatedValue, _, err := s.digestReference(ref)
		if err != nil {
			return err
		}

		digestValueElement := ref.SelectElement("DigestValue")
		if digestValueElement == nil {
			return errors.New("signedxml: unable to find DigestValue")
		}
		digestValueElement.SetText(calculatedValue)
	}
	return nil
}

// P11SignerOpts implements crypto.SignerOpts for use with crypto.Signer
// implementations (e.g. PKCS#11/HSM signers).
type P11SignerOpts struct {
	Hash crypto.Hash
}

func (o *P11SignerOpts) HashFunc() crypto.Hash { return o.Hash }

func (s *Signer) setSignature() error {
	canonSignedInfo, err := s.canonAlgorithm.ProcessElement(s.signedInfo, s.canonTransform)
	if err != nil {
		return err
	}

	var hashed, signature []byte
	//var h1, h2 *big.Int
	signingAlgorithm, ok := signingAlgorithms[s.sigAlgorithm]
	if !ok {
		return errors.New("signedxml: unsupported algorithm")
	}

	// Ed25519 is "pure" - it signs the message directly without pre-hashing
	// For other algorithms, we hash the canonicalized SignedInfo first
	if signingAlgorithm.algorithm != "ed25519" {
		if err := requireAvailableHash(signingAlgorithm.hash); err != nil {
			return err
		}
		hasher := signingAlgorithm.hash.New()
		hasher.Write([]byte(canonSignedInfo))
		hashed = hasher.Sum(nil)
	}

	switch signingAlgorithm.algorithm {
	case "rsa":
		signerOpts := &P11SignerOpts{Hash: signingAlgorithm.hash}
		signature, err = s.privateKey.Sign(rand.Reader, hashed, signerOpts)
	case "rsa-pss":
		pssOptions := &rsa.PSSOptions{
			SaltLength: rsa.PSSSaltLengthEqualsHash,
			Hash:       signingAlgorithm.hash,
		}
		pk, ok := s.privateKey.(*rsa.PrivateKey)
		if !ok {
			return fmt.Errorf("unexpected %T (expected *rsa.PrivateKey)", s.privateKey)
		}
		signature, err = rsa.SignPSS(rand.Reader, pk, signingAlgorithm.hash, hashed, pssOptions)
	case "ed25519":
		// Ed25519 is a "pure" signature scheme - it signs the message directly
		// without pre-hashing. The message is the canonicalized SignedInfo.
		signature, err = s.privateKey.Sign(rand.Reader, []byte(canonSignedInfo), crypto.Hash(0))
		/*
			case "dsa":
				h1, h2, err = dsa.Sign(rand.Reader, s.privateKey.(*dsa.PrivateKey), hashed)
			case "ecdsa":
				h1, h2, err = ecdsa.Sign(rand.Reader, s.privateKey.(*ecdsa.PrivateKey), hashed)
		*/
	}
	if err != nil {
		return err
	}

	// DSA and ECDSA has not been validated
	/*
		if signature == nil && h1 != nil && h2 != nil {
			signature = append(h1.Bytes(), h2.Bytes()...)
		}
	*/

	b64 := base64.StdEncoding.EncodeToString(signature)
	sigValueElement := s.signature.SelectElement("SignatureValue")
	sigValueElement.SetText(b64)

	return nil
}
