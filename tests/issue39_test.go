package tests

import (
	"crypto/x509"
	"os"
	"path/filepath"
	"testing"

	"github.com/moov-io/signedxml"
	"github.com/stretchr/testify/require"
)

func TestIssue39(t *testing.T) {
	for _, name := range []string{
		"issue39-c14n.xml",
		"issue39-c14n11.xml",
		"issue39-enveloped.xml",
		"issue39-no-transforms.xml",
	} {
		t.Run(name, func(t *testing.T) {
			requireMatchesReferenceSignature(t, name)
		})
	}
}

func TestIssue39ReturnedBodyKeepsEnvelopeNamespace(t *testing.T) {
	for _, name := range []string{
		"issue39-enveloped.xml",
		"issue39-no-transforms.xml",
	} {
		t.Run(name, func(t *testing.T) {
			signed, err := os.ReadFile(filepath.Join("testdata", name))
			require.NoError(t, err)

			validator, err := signedxml.NewValidator(string(signed))
			require.NoError(t, err)
			validator.Certificates = []x509.Certificate{*TestCertificate(t)}

			refs, err := validator.ValidateReferences()
			require.NoError(t, err)
			require.Len(t, refs, 1)
			require.Contains(t, refs[0], `xmlns:E="http://schemas.xmlsoap.org/soap/envelope/"`)
		})
	}
}
