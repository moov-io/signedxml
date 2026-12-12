package xmlenc

import (
	"testing"

	"github.com/beevik/etree"
)

func parseTestElement(t *testing.T, xml string) *etree.Element {
	t.Helper()

	doc := etree.NewDocument()
	if err := doc.ReadFromString(xml); err != nil {
		t.Fatal(err)
	}
	return doc.Root()
}

func TestParseEncryptionMethod_KeySize(t *testing.T) {
	em, err := parseEncryptionMethod(parseTestElement(t, `<EncryptionMethod Algorithm="alg"><KeySize> 256 </KeySize></EncryptionMethod>`))
	if err != nil {
		t.Fatal(err)
	}
	if em.KeySize != 256 {
		t.Errorf("got KeySize %d, want 256", em.KeySize)
	}

	if _, err := parseEncryptionMethod(parseTestElement(t, `<EncryptionMethod Algorithm="alg"><KeySize>abc</KeySize></EncryptionMethod>`)); err == nil {
		t.Error("expected an error for a KeySize that is not a number")
	}
}

func TestParseKeyDerivationMethod_HKDFKeyLength(t *testing.T) {
	kdm, err := parseKeyDerivationMethod(parseTestElement(t, `<KeyDerivationMethod Algorithm="alg"><HKDFParams><KeyLength>128</KeyLength></HKDFParams></KeyDerivationMethod>`))
	if err != nil {
		t.Fatal(err)
	}
	if kdm.HKDFParams.KeyLength != 128 {
		t.Errorf("got KeyLength %d, want 128", kdm.HKDFParams.KeyLength)
	}

	if _, err := parseKeyDerivationMethod(parseTestElement(t, `<KeyDerivationMethod Algorithm="alg"><HKDFParams><KeyLength>x</KeyLength></HKDFParams></KeyDerivationMethod>`)); err == nil {
		t.Error("expected an error for a KeyLength that is not a number")
	}
}
