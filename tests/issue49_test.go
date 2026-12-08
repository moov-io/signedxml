package tests

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/beevik/etree"
	"github.com/moov-io/signedxml"

	"github.com/stretchr/testify/require"
)

func TestIssue49(t *testing.T) {
	t.Run("issue49-c14n-enveloped.xml", func(t *testing.T) {
		requireMatchesReferenceSignature(t, "issue49-c14n-enveloped.xml")
	})

	signed, err := os.ReadFile(filepath.Join("testdata", "issue49-xmlsec1.xml"))
	require.NoError(t, err)
	require.Contains(t, string(signed), `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>`)

	newValidators := map[string]func(t *testing.T) *signedxml.Validator{
		"NewValidator": func(t *testing.T) *signedxml.Validator {
			v, err := signedxml.NewValidator(string(signed))
			require.NoError(t, err)
			return v
		},
		"NewValidatorFromDoc": func(t *testing.T) *signedxml.Validator {
			doc := etree.NewDocument()
			require.NoError(t, doc.ReadFromBytes(signed))
			return signedxml.NewValidatorFromDoc(doc)
		},
		"SetXML": func(t *testing.T) *signedxml.Validator {
			v, err := signedxml.NewValidator("<placeholder/>")
			require.NoError(t, err)
			require.NoError(t, v.SetXML(string(signed)))
			return v
		},
	}
	for name, newValidator := range newValidators {
		t.Run("xmlsec1/"+name, func(t *testing.T) {
			refs, err := newValidator(t).ValidateReferences()
			require.NoError(t, err)
			require.Len(t, refs, 1)
		})
	}
}
