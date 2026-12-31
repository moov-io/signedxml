package signedxml

import (
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"math/big"
	"strings"

	"github.com/beevik/etree"
	"github.com/sirosfoundation/go-cryptoutil"
)

// OID for RSA-PSS: 1.2.840.113549.1.1.10
var oidRSASSAPSS = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}

// rsaPSSPublicKeyInfo is used for parsing RSA-PSS public key from certificate
type rsaPSSPublicKeyInfo struct {
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

// rsaPublicKeyASN1 is used for parsing the RSA public key structure
type rsaPublicKeyASN1 struct {
	N *big.Int
	E int
}

// tbsCertificateForPSS is used for parsing certificates with RSA-PSS keys
type tbsCertificateForPSS struct {
	Raw                asn1.RawContent
	Version            int `asn1:"optional,explicit,default:0,tag:0"`
	SerialNumber       asn1.RawValue
	SignatureAlgorithm pkix.AlgorithmIdentifier
	Issuer             asn1.RawValue
	Validity           asn1.RawValue
	Subject            asn1.RawValue
	PublicKey          rsaPSSPublicKeyInfo
}

// certificateForPSS is used for parsing certificates with RSA-PSS keys
type certificateForPSS struct {
	Raw            asn1.RawContent
	TBSCertificate tbsCertificateForPSS
}

// extractRSAPSSPublicKey extracts the RSA public key from a certificate that uses
// RSA-PSS OID for its public key. Go's x509 library doesn't support this natively.
func extractRSAPSSPublicKey(certDer []byte) (*rsa.PublicKey, error) {
	var cert certificateForPSS
	_, err := asn1.Unmarshal(certDer, &cert)
	if err != nil {
		return nil, fmt.Errorf("failed to parse certificate: %w", err)
	}

	// Check if this is RSA-PSS
	if !cert.TBSCertificate.PublicKey.Algorithm.Algorithm.Equal(oidRSASSAPSS) {
		return nil, fmt.Errorf("not an RSA-PSS public key")
	}

	// Parse the RSA public key from the bit string
	var rsaPub rsaPublicKeyASN1
	_, err = asn1.Unmarshal(cert.TBSCertificate.PublicKey.PublicKey.Bytes, &rsaPub)
	if err != nil {
		return nil, fmt.Errorf("failed to parse RSA public key: %w", err)
	}

	return &rsa.PublicKey{
		N: rsaPub.N,
		E: rsaPub.E,
	}, nil
}

// ValidatedSignature holds the validated XML references and the certificate
// that verified a single Signature element.
type ValidatedSignature struct {
	References  []string
	SigningCert x509.Certificate
}

// Validator provides options for verifying a signed XML document
type Validator struct {
	Certificates []x509.Certificate
	signingCert  x509.Certificate
	signingCerts []x509.Certificate
	cryptoExt    *cryptoutil.Extensions
	signatureData
}

// NewValidator returns a *Validator for the XML provided
func NewValidator(xml string) (*Validator, error) {
	doc, err := parseXML(xml)
	if err != nil {
		return nil, err
	}
	return NewValidatorFromDoc(doc), nil
}

// NewValidatorFromDoc returns a *Validator for the Document provided
func NewValidatorFromDoc(doc *etree.Document) *Validator {
	return &Validator{signatureData: signatureData{xml: doc}}
}

// SetCryptoExtensions sets crypto extensions for non-standard algorithms
// (for example Brainpool curves). When set, certificate parsing and
// signature verification use the extensions as a fallback.
func (v *Validator) SetCryptoExtensions(ext *cryptoutil.Extensions) {
	v.cryptoExt = ext
}

// SetReferenceIDAttribute set the referenceIDAttribute
func (v *Validator) SetReferenceIDAttribute(refIDAttribute string) {
	v.signatureData.refIDAttribute = refIDAttribute
}

// SetXML is used to assign the XML document that the Validator will verify
func (v *Validator) SetXML(xml string) error {
	doc := etree.NewDocument()
	doc.ReadSettings.PreserveCData = true
	err := doc.ReadFromString(xml)
	v.xml = doc
	if !v.explicitSignature {
		v.signature = nil
	}
	v.signingCert = x509.Certificate{}
	v.signingCerts = nil
	return err
}

// SigningCert returns the certificate, if any, that was used to successfully
// validate the signature of the XML document. This will be a zero value
// x509.Certificate before Validator.ValidateReferences is successfully called.
// For documents validated with ValidateAllReferences or ValidateAllSignatures,
// use SigningCerts (or ValidatedSignature.SigningCert) to inspect every
// signing certificate.
func (v *Validator) SigningCert() x509.Certificate {
	return v.signingCert
}

// SigningCerts returns copies of the certificates used to validate each
// signature in the most recent successful validation call. It returns nil
// before validation succeeds or after a validation failure.
func (v *Validator) SigningCerts() []x509.Certificate {
	if len(v.signingCerts) == 0 {
		return nil
	}
	out := make([]x509.Certificate, len(v.signingCerts))
	copy(out, v.signingCerts)
	return out
}

// ValidateReferences validates the Reference digest values, and the signature value
// over the SignedInfo.
//
// If the signature is enveloped in the XML, then it will be used.
// Otherwise, an external signature should be assigned using
// Validator.SetSignature.
//
// The references returned contain validated XML from the signature and must be used.
// Callers that ignore the returned references are vulnerable to XML injection.
//
// The returned references are only valid when the returned error is nil. When
// the error is non-nil, ValidateReferences returns nil references.
//
// SignedInfo may contain at most 32 Reference elements, including cid:
// attachment references. Additional references are rejected before digest
// or signature checks.
func (v *Validator) ValidateReferences() ([]string, error) {
	v.signingCert = x509.Certificate{}
	v.signingCerts = nil

	if err := v.loadValuesFromXML(); err != nil {
		return nil, err
	}

	referenced, err := v.validateReferences()
	if err != nil {
		return nil, err
	}

	var ref []string
	for _, doc := range referenced {
		docStr, err := doc.WriteToString()
		if err != nil {
			return nil, err
		}
		ref = append(ref, docStr)
	}

	if err = v.validateSignature(); err != nil {
		// Do not return references when the signature is not valid.
		return nil, err
	}
	v.signingCerts = []x509.Certificate{v.signingCert}
	return ref, nil
}

// ValidateAllSignatures validates every enveloped Signature element in the XML
// document and returns each signature's validated references paired with the
// certificate that verified it. If an explicit signature was assigned via
// SetSignature, only that signature is validated.
//
// When Validator.Certificates is not set, each signature may be verified by a
// different embedded certificate; callers must verify every returned SigningCert
// against their trust store.
//
// On error, both the returned slice and v.SigningCert()/v.SigningCerts() are
// cleared.
func (v *Validator) ValidateAllSignatures() ([]ValidatedSignature, error) {
	v.signingCert = x509.Certificate{}
	v.signingCerts = nil

	if v.explicitSignature && v.signature != nil {
		refs, err := v.ValidateReferences()
		if err != nil {
			return nil, err
		}
		return []ValidatedSignature{{References: refs, SigningCert: v.signingCert}}, nil
	}

	sigs := v.envelopedSignatures()
	if len(sigs) == 0 {
		return nil, errors.New("signedxml: Unable to find a unique signature element " +
			"in the xml document. The signature must either be enveloped in the " +
			"xml doc or assigned with SetSignature")
	}

	callerCerts := v.Certificates
	defer func() {
		v.signature = nil
		v.Certificates = callerCerts
	}()

	results := make([]ValidatedSignature, 0, len(sigs))
	certs := make([]x509.Certificate, 0, len(sigs))
	for _, sig := range sigs {
		if len(callerCerts) > 0 {
			v.Certificates = append([]x509.Certificate(nil), callerCerts...)
		} else {
			v.Certificates = nil
			v.loadCertificatesFromElement(sig)
		}
		v.signature = sig
		refs, err := v.ValidateReferences()
		if err != nil {
			v.signingCert = x509.Certificate{}
			v.signingCerts = nil
			return nil, err
		}
		results = append(results, ValidatedSignature{
			References:  refs,
			SigningCert: v.signingCert,
		})
		certs = append(certs, v.signingCert)
	}
	v.signingCerts = certs
	v.signingCert = certs[len(certs)-1]
	return results, nil
}

// ValidateAllReferences validates every enveloped Signature element in the
// XML document (for example both a SAML Response signature and nested Assertion
// signatures). If an explicit signature was assigned via SetSignature, only
// that signature is validated.
//
// When Validator.Certificates is not set, callers must verify every certificate
// returned by SigningCerts() (or use ValidateAllSignatures() to inspect each
// signature's certificate alongside its references) against their trust store.
//
// The returned references are only valid when the returned error is nil.
func (v *Validator) ValidateAllReferences() ([]string, error) {
	results, err := v.ValidateAllSignatures()
	if err != nil {
		return nil, err
	}
	var allRefs []string
	for _, res := range results {
		allRefs = append(allRefs, res.References...)
	}
	return allRefs, nil
}

func (v *Validator) loadCertificatesFromElement(el *etree.Element) {
	if el == nil {
		return
	}
	for _, key := range el.FindElements(".//X509Certificate") {
		cert, err := v.parseCertificate(key.Text())
		if err != nil {
			log.Printf("signedxml: Unable to load certificate: (%s). "+
				"Looking for another cert.", err)
		} else {
			v.Certificates = append(v.Certificates, *cert)
		}
	}
}

func (v *Validator) loadValuesFromXML() error {
	if v.signature == nil {
		if err := v.parseEnvelopedSignature(); err != nil {
			return err
		}
	}
	if err := v.parseSignedInfo(); err != nil {
		return err
	}
	if err := v.parseSigValue(); err != nil {
		return err
	}
	if err := v.parseSigAlgorithm(); err != nil {
		return err
	}
	if err := v.parseCanonAlgorithm(); err != nil {
		return err
	}
	if err := v.loadCertificates(); err != nil {
		return err
	}
	return nil
}

func (v *Validator) validateReferences() (referenced []*etree.Document, err error) {
	references := v.signedInfo.FindElements("./Reference")
	if len(references) > maxReferences {
		return nil, fmt.Errorf("signedxml: SignedInfo contains %d Reference elements, which exceeds the limit of %d", len(references), maxReferences)
	}
	for _, ref := range references {
		refUri := ref.SelectAttrValue("URI", "")

		// Skip external references like cid: URIs (used for MIME attachments in WS-Security).
		// These have pre-computed digests and use transforms we don't implement.
		// Callers should verify attachment digests separately.
		if strings.HasPrefix(refUri, "cid:") {
			continue
		}

		calculatedValue, doc, err := v.digestReference(ref)
		if err != nil {
			return nil, err
		}

		digestValueElement := ref.SelectElement("DigestValue")
		if digestValueElement == nil {
			return nil, fmt.Errorf("signedxml [%s]: unable to find DigestValue", refUri)
		}
		digestValue := strings.Join(strings.Fields(digestValueElement.Text()), "")

		if calculatedValue != digestValue {
			return nil, fmt.Errorf("signedxml [%s]: Calculated digest (%s) does not match the"+
				" expected digestvalue of %s", refUri, calculatedValue, digestValue)
		}

		doc, err = v.getReferencedXML(ref, doc)
		if err != nil {
			return nil, err
		}
		referenced = append(referenced, cloneIfSame(v.xml, doc))
	}
	return referenced, nil
}

func (v *Validator) validateSignature() error {
	canonSignedInfo, err := v.canonAlgorithm.ProcessElement(v.signedInfo, v.canonTransform)
	if err != nil {
		return err
	}

	sigBytes, err := base64.StdEncoding.DecodeString(v.sigValue)
	if err != nil {
		return err
	}
	sig := sigBytes

	// XML DSig encodes ECDSA signatures as raw r||s concatenation (RFC 4050),
	// but Go's x509.CheckSignature expects ASN.1 DER encoding.
	if isECDSAAlgorithm(v.sigAlgorithm) {
		derSig, convErr := convertECDSARawToASN1(v.sigAlgorithm, sig)
		if convErr != nil {
			return convErr
		}
		sig = derSig
	}

	v.signingCert = x509.Certificate{}
	unsupported := len(v.Certificates) > 0
	for _, cert := range v.Certificates {
		var err error
		if v.cryptoExt != nil {
			err = v.cryptoExt.CheckSignature(&cert, v.sigAlgorithm, []byte(canonSignedInfo), sig)
		} else {
			err = cert.CheckSignature(v.sigAlgorithm, []byte(canonSignedInfo), sig)
		}
		if err == nil {
			v.signingCert = cert
			return nil
		}
		if !errors.Is(err, x509.ErrUnsupportedAlgorithm) {
			unsupported = false
		}
		// If standard verification failed with "algorithm unimplemented" and we're using
		// RSA-PSS, try manual verification - this handles certificates with RSA-PSS public keys
		if cert.PublicKey == nil && isRSAPSSAlgorithm(v.sigAlgorithm) {
			verifyErr := v.verifyRSAPSSSignature(cert.Raw, []byte(canonSignedInfo), sig)
			if verifyErr == nil {
				v.signingCert = cert
				return nil
			}
		}
	}

	// Go's crypto/x509 cannot verify DSA signatures. When every certificate
	// failed because the algorithm is not supported, report the algorithm as
	// unsupported instead of a signature mismatch.
	if uri := dsaAlgorithmURI(v.sigAlgorithm); unsupported && uri != "" {
		return errors.New("signedxml: Unsupported Algorithm " + uri +
			" in SignatureMethod")
	}

	return errors.New("signedxml: Calculated signature does not match the " +
		"SignatureValue provided")
}

// dsaAlgorithmURI returns the XML signature URI for a DSA signature
// algorithm, or an empty string if the algorithm is not DSA.
func dsaAlgorithmURI(alg x509.SignatureAlgorithm) string {
	switch alg { //nolint:exhaustive
	case x509.DSAWithSHA1:
		return "http://www.w3.org/2000/09/xmldsig#dsa-sha1"
	case x509.DSAWithSHA256:
		return "http://www.w3.org/2000/09/xmldsig#dsa-sha256"
	}
	return ""
}

// isECDSAAlgorithm returns true if the algorithm is ECDSA
func isECDSAAlgorithm(alg x509.SignatureAlgorithm) bool {
	switch alg { //nolint:exhaustive
	case x509.ECDSAWithSHA1, x509.ECDSAWithSHA256, x509.ECDSAWithSHA384, x509.ECDSAWithSHA512:
		return true
	default:
		return false
	}
}

// convertECDSARawToASN1 converts an ECDSA signature from the raw r||s
// concatenation format used by XML DSig (RFC 4050) to the ASN.1 DER
// encoding expected by Go's x509.Certificate.CheckSignature.
// The input must be an even number of bytes, with r and s each occupying
// half the total length.
func convertECDSARawToASN1(alg x509.SignatureAlgorithm, raw []byte) ([]byte, error) {
	if len(raw) == 0 || len(raw)%2 != 0 {
		return nil, fmt.Errorf("signedxml: invalid ECDSA signature length %d", len(raw))
	}
	switch alg { //nolint:exhaustive
	case x509.ECDSAWithSHA256:
		if len(raw) != 64 {
			return nil, fmt.Errorf("signedxml: invalid ECDSA signature length %d (expected 64)", len(raw))
		}
	case x509.ECDSAWithSHA384:
		if len(raw) != 96 {
			return nil, fmt.Errorf("signedxml: invalid ECDSA signature length %d (expected 96)", len(raw))
		}
	case x509.ECDSAWithSHA512:
		if len(raw) != 132 {
			return nil, fmt.Errorf("signedxml: invalid ECDSA signature length %d (expected 132)", len(raw))
		}
	case x509.ECDSAWithSHA1:
		if len(raw) != 64 && len(raw) != 48 {
			return nil, fmt.Errorf("signedxml: invalid ECDSA signature length %d (expected 48 or 64)", len(raw))
		}
	}
	half := len(raw) / 2
	r := new(big.Int).SetBytes(raw[:half])
	s := new(big.Int).SetBytes(raw[half:])
	return asn1.Marshal(struct {
		R, S *big.Int
	}{r, s})
}

// isRSAPSSAlgorithm returns true if the algorithm is RSA-PSS
func isRSAPSSAlgorithm(alg x509.SignatureAlgorithm) bool {
	return alg == x509.SHA256WithRSAPSS || alg == x509.SHA384WithRSAPSS || alg == x509.SHA512WithRSAPSS
}

// verifyRSAPSSSignature manually verifies an RSA-PSS signature for certificates
// with RSA-PSS public keys that Go's x509 library can't handle
func (v *Validator) verifyRSAPSSSignature(certDer, data, sig []byte) error {
	rsaPub, err := extractRSAPSSPublicKey(certDer)
	if err != nil {
		return err
	}

	hash, ok := rsaPSSHashAlgorithms[v.sigAlgorithm]
	if !ok {
		return fmt.Errorf("unsupported RSA-PSS algorithm: %v", v.sigAlgorithm)
	}
	if err := requireAvailableHash(hash); err != nil {
		return err
	}

	h := hash.New()
	h.Write(data)
	hashed := h.Sum(nil)

	// Use PSSSaltLengthAuto for maximum compatibility
	opts := &rsa.PSSOptions{
		SaltLength: rsa.PSSSaltLengthAuto,
		Hash:       hash,
	}

	return rsa.VerifyPSS(rsaPub, hash, hashed, sig, opts)
}

func (v *Validator) loadCertificates() error {
	// If v.Certificates is already populated, then the client has already set it
	// to the desired cert. Otherwise, let's pull the public keys from the XML
	if len(v.Certificates) < 1 {
		keydata := v.xml.FindElements(".//X509Certificate")
		for _, key := range keydata {
			cert, err := v.parseCertificate(key.Text())
			if err != nil {
				log.Printf("signedxml: Unable to load certificate: (%s). "+
					"Looking for another cert.", err)
			} else {
				v.Certificates = append(v.Certificates, *cert)
			}
		}
	}

	if len(v.Certificates) < 1 {
		return errors.New("signedxml: a certificate is required, but was not found")
	}
	return nil
}

// parseCertificate parses a base64-encoded DER certificate, using crypto
// extensions when available for non-standard algorithm support.
func (v *Validator) parseCertificate(pemString string) (*x509.Certificate, error) {
	certPEM := fmt.Sprintf("-----BEGIN CERTIFICATE-----\n%s\n-----END CERTIFICATE-----",
		pemString)

	pemBlock, _ := pem.Decode([]byte(certPEM))
	if pemBlock == nil {
		return nil, errors.New("Could not parse Certificate PEM")
	}
	if pemBlock.Type != "CERTIFICATE" {
		return nil, errors.New("Found wrong key type")
	}

	if v.cryptoExt != nil {
		return v.cryptoExt.ParseCertificate(pemBlock.Bytes)
	}
	return x509.ParseCertificate(pemBlock.Bytes)
}
