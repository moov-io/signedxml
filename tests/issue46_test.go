package tests

import (
	"testing"
)

func TestIssue46(t *testing.T) {
	for _, name := range []string{
		"issue46-exc-c14n.xml",
		"issue46-enveloped-exc-c14n.xml",
		"issue46-exc-c14n-prefixlist.xml",
	} {
		t.Run(name, func(t *testing.T) {
			requireMatchesReferenceSignature(t, name)
		})
	}
}
