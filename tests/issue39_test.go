package tests

import (
	"testing"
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
