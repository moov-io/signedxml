package tests

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/beevik/etree"
	"github.com/moov-io/signedxml"

	"github.com/stretchr/testify/require"
)

func TestCertificate(t *testing.T) *x509.Certificate {
	pemBytes, err := os.ReadFile(filepath.Join("..", "testdata", "rsa.crt"))
	require.NoError(t, err)

	pemBlock, _ := pem.Decode(pemBytes)

	cert, err := x509.ParseCertificate(pemBlock.Bytes)
	require.NoError(t, err)

	return cert
}

func PrivateKey(t *testing.T) *rsa.PrivateKey {
	b64Bytes, err := os.ReadFile(filepath.Join("..", "testdata", "rsa.key.b64"))
	require.NoError(t, err)

	pemString, err := base64.StdEncoding.DecodeString(string(b64Bytes))
	require.NoError(t, err)

	pemBlock, _ := pem.Decode([]byte(pemString))

	key, err := x509.ParsePKCS1PrivateKey(pemBlock.Bytes)
	require.NoError(t, err)

	return key
}

func requireMatchesReferenceSignature(t *testing.T, name string) {
	t.Helper()

	signed, err := os.ReadFile(filepath.Join("testdata", name))
	require.NoError(t, err)

	validator, err := signedxml.NewValidator(string(signed))
	require.NoError(t, err)
	validator.Certificates = []x509.Certificate{*TestCertificate(t)}
	refs, err := validator.ValidateReferences()
	require.NoError(t, err)
	require.Len(t, refs, 1)

	want := signatureValues(t, string(signed))

	template := etree.NewDocument()
	require.NoError(t, template.ReadFromBytes(signed))
	template.FindElement("//DigestValue").SetText("")
	template.FindElement("//SignatureValue").SetText("")

	unsigned, err := template.WriteToString()
	require.NoError(t, err)
	signer, err := signedxml.NewSigner(unsigned)
	require.NoError(t, err)
	resigned, err := signer.Sign(PrivateKey(t))
	require.NoError(t, err)

	require.Equal(t, want, signatureValues(t, resigned))
}

func signatureValues(t *testing.T, xml string) [2]string {
	t.Helper()

	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromString(xml))
	digest := doc.FindElement("//DigestValue")
	require.NotNil(t, digest)
	signature := doc.FindElement("//SignatureValue")
	require.NotNil(t, signature)
	require.NotEmpty(t, digest.Text())
	require.NotEmpty(t, signature.Text())

	return [2]string{digest.Text(), signature.Text()}
}
