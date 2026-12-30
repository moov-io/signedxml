package signedxml

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/beevik/etree"
	. "github.com/smartystreets/goconvey/convey"
)

func TestSignatureLogicWithCLibXMLSec(t *testing.T) {
	pemString, _ := os.ReadFile("./testdata/rsa.crt")
	pemBlock, _ := pem.Decode([]byte(pemString))
	cert, _ := x509.ParseCertificate(pemBlock.Bytes)

	b64Bytes, _ := os.ReadFile("./testdata/rsa.key.b64")
	pemString, _ = base64.StdEncoding.DecodeString(string(b64Bytes))
	pemBlock, _ = pem.Decode([]byte(pemString))
	key, _ := x509.ParsePKCS1PrivateKey(pemBlock.Bytes)

	xmlGeneratedSign, _ := os.ReadFile("./testdata/signature-generate-using-xmlseclib.xml")
	signedDoc := etree.NewDocument()
	signedDoc.ReadFromString(string(xmlGeneratedSign))
	signature := signedDoc.Root()
	digestValueElement := signature.SelectElement("Signature").SelectElement("SignedInfo").SelectElement("Reference").SelectElement("DigestValue")

	Convey("Given an XML, certificate, and RSA key", t, func() {
		xml, _ := os.ReadFile("./testdata/doc.xml")

		Convey("When generating the signature", func() {
			signer, _ := NewSigner(string(xml))
			xmlStr, err := signer.Sign(key)
			generatedDigestValue := signer.signedInfo.SelectElement("Reference").SelectElement("DigestValue")
			Convey("Then no error occurs", func() {
				So(err, ShouldBeNil)
			})
			Convey("And the signature should be valid", func() {
				validator, _ := NewValidator(xmlStr)
				validator.Certificates = append(validator.Certificates, *cert)
				refs, err := validator.ValidateReferences()
				So(err, ShouldBeNil)
				So(len(refs), ShouldEqual, 1)
			})
			Convey("And signature digest should match with signature generated using xmlsec", func() {
				So(generatedDigestValue.Text(), ShouldEqual, digestValueElement.Text())
			})
			Convey("And signature generated using xmlsec should be valid", func() {
				validator, _ := NewValidator(string(xmlGeneratedSign))
				validator.Certificates = append(validator.Certificates, *cert)
				refs, err := validator.ValidateReferences()
				So(err, ShouldBeNil)
				So(len(refs), ShouldEqual, 1)
			})
		})
	})
}

func TestSign(t *testing.T) {
	pemString, _ := os.ReadFile("./testdata/rsa.crt")
	pemBlock, _ := pem.Decode([]byte(pemString))
	cert, _ := x509.ParseCertificate(pemBlock.Bytes)

	b64Bytes, _ := os.ReadFile("./testdata/rsa.key.b64")
	pemString, _ = base64.StdEncoding.DecodeString(string(b64Bytes))
	pemBlock, _ = pem.Decode([]byte(pemString))
	key, _ := x509.ParsePKCS1PrivateKey(pemBlock.Bytes)

	Convey("Given an XML, certificate, and RSA key", t, func() {
		xml, _ := os.ReadFile("./testdata/nosignature.xml")

		Convey("When generating the signature", func() {
			signer, _ := NewSigner(string(xml))
			xmlStr, err := signer.Sign(key)
			Convey("Then no error occurs", func() {
				So(err, ShouldBeNil)
			})
			Convey("And the signature should be valid", func() {
				validator, _ := NewValidator(xmlStr)
				validator.Certificates = append(validator.Certificates, *cert)
				refs, err := validator.ValidateReferences()
				So(err, ShouldBeNil)
				So(len(refs), ShouldEqual, 1)
			})
		})
	})

	Convey("Given an XML with http://www.w3.org/TR/2001/REC-xml-c14n-20010315 canonicalization, certificate, and RSA key", t, func() {
		xml, _ := os.ReadFile("./testdata/nosignature2.xml")

		Convey("When generating the signature", func() {
			signer, _ := NewSigner(string(xml))
			xmlStr, err := signer.Sign(key)
			Convey("Then no error occurs", func() {
				So(err, ShouldBeNil)
			})
			Convey("And the signature should be valid", func() {
				validator, _ := NewValidator(xmlStr)
				validator.Certificates = append(validator.Certificates, *cert)
				refs, err := validator.ValidateReferences()
				So(err, ShouldBeNil)
				So(len(refs), ShouldEqual, 1)
			})
		})
	})

	Convey("Given an XML with custom referenceIDAttribute, certificate, and RSA key", t, func() {
		xml, _ := os.ReadFile("./testdata/nosignature-custom-reference-id-attribute.xml")

		Convey("When generating the signature with custom referenceIDAttribute", func() {
			signer, _ := NewSigner(string(xml))
			signer.SetReferenceIDAttribute("customId")
			xmlStr, err := signer.Sign(key)
			Convey("Then no error occurs", func() {
				So(err, ShouldBeNil)
			})
			Convey("And the signature should be valid", func() {
				validator, _ := NewValidator(xmlStr)
				validator.Certificates = append(validator.Certificates, *cert)
				validator.SetReferenceIDAttribute("customId")
				refs, err := validator.ValidateReferences()
				So(err, ShouldBeNil)
				So(len(refs), ShouldEqual, 1)
			})
			Convey("And the signature should be valid, but validation fail if referenceIDAttribute NOT SET", func() {
				validator, err := NewValidator(xmlStr)
				So(err, ShouldBeNil)
				So(validator, ShouldNotBeNil)
				validator.Certificates = append(validator.Certificates, *cert)
				refs, err := validator.ValidateReferences()
				So(err, ShouldNotBeNil)
				So(len(refs), ShouldEqual, 0)
			})
		})

		Convey("When generating the signature referenceIDAttribute NOT SET", func() {
			signer, _ := NewSigner(string(xml))
			_, err := signer.Sign(key)
			Convey("Then an error should occur", func() {
				So(err, ShouldNotBeNil)
			})
		})

	})

	Convey("Signature at the Root level, surrounding the Object", t, func() {
		xml, _ := os.ReadFile(filepath.Join("testdata", "root-level-signature.xml"))

		doc := etree.NewDocument()
		doc.ReadFromBytes(xml)
		signature := doc.FindElement("//Signature")
		t.Logf("signature: %#v", signature)

		signer, _ := NewSigner(string(xml))
		signer.SetReferenceIDAttribute("Id")
		xmlStr, err := signer.Sign(key)
		t.Logf("%#v", xmlStr)
		So(err, ShouldBeNil)
		So(xmlStr, ShouldNotBeNil)

		validator, err := NewValidator(xmlStr)
		So(err, ShouldBeNil)
		validator.SetReferenceIDAttribute("Id")
		validator.Certificates = append(validator.Certificates, *cert)
		refs, err := validator.ValidateReferences()
		So(err, ShouldBeNil)
		So(len(refs), ShouldEqual, 1)
	})

	Convey("Given an XML with nested XML in CDATA section, certificate, and RSA key", t, func() {
		xml, _ := os.ReadFile("./testdata/nosignature-cdata.xml")

		Convey("When generating the signature", func() {
			signer, _ := NewSigner(string(xml))
			xmlStr, err := signer.Sign(key)
			Convey("Then no error occurs", func() {
				So(err, ShouldBeNil)
			})
			Convey("And the signature should be valid", func() {
				validator, _ := NewValidator(xmlStr)
				validator.Certificates = append(validator.Certificates, *cert)
				refs, err := validator.ValidateReferences()
				So(err, ShouldBeNil)
				So(len(refs), ShouldEqual, 1)
			})
			Convey("And the CDATA section should be preserved in the signed document", func() {
				doc := etree.NewDocument()
				err := doc.ReadFromString(xmlStr)
				So(err, ShouldBeNil)
				nestedData := doc.FindElement("//NestedData")
				So(nestedData, ShouldNotBeNil)
				// Check that CDATA content is preserved
				text := nestedData.Text()
				So(text, ShouldContainSubstring, "<nested>")
				So(text, ShouldContainSubstring, "<item id=\"1\">First Item</item>")
			})
		})
	})
}

func TestValidate(t *testing.T) {
	Convey("Given valid signed XML", t, func() {
		cases := map[string]string{
			"(WSFed BBAuth Metadata)":    "./testdata/bbauth-metadata.xml",
			"(SAML External NS)":         "./testdata/saml-external-ns.xml",
			"(Signature w/Inclusive NS)": "./testdata/signature-with-inclusivenamespaces.xml",
			"(SAML)":                     "./testdata/valid-saml.xml",
			// this one doesn't appear to follow the spec... ( http://webservices20.blogspot.co.il/2013/06/validating-windows-mobile-app-store.html)
			//"(Windows Store Signature)":  "./testdata/windows-store-signature.xml",
			"(WSFed Generic Metadata)": "./testdata/wsfed-metadata.xml",
		}

		for description, test := range cases {
			Convey("When Validate is called "+description, func() {
				xmlFile, err := os.Open(test)
				if err != nil {
					fmt.Println("Error opening file:", err)
				}
				defer xmlFile.Close()
				xmlBytes, _ := io.ReadAll(xmlFile)
				validator, _ := NewValidator(string(xmlBytes))
				refs, err := validator.ValidateReferences()
				Convey("Then no error occurs", func() {
					So(err, ShouldBeNil)
					So(validator.SigningCert().PublicKey, ShouldNotBeNil)
					So(len(refs), ShouldEqual, 1)
				})
			})
		}

		Convey("When Validate is called with an external Signature", func() {
			xmlFile, _ := os.Open("./testdata/bbauth-metadata.xml")
			sig := `<Signature xmlns="http://www.w3.org/2000/09/xmldsig#"><SignedInfo><CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><Reference URI="#_69b42076-409e-4476-af41-339962e49427"><Transforms><Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></Transforms><DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><DigestValue>LPHoiAkLmA/TGIuVbgpwlFLXL+ymEBc7TS0fC9/PTQU=</DigestValue></Reference></SignedInfo><SignatureValue>d2CXq9GEeDKvMxdpxtTRKQ8TGeSWhJOVPs8LMD0ObeE1t/YGiAm9keorMiki4laxbWqAuOmwHK3qNHogRFgkIYi3fnuFBzMrahXf0n3A5PRXXW1m768Z92GKV09pGuygKUXCtXzwq0seDi6PnzMCJFzFXGQWnum0paa8Oz+6425Sn0zO0fT3ttp3AXeXGyNXwYPYcX1iEMB7klUlyiz2hmn8ngCIbTkru7uIeyPmQ5WD4SS/qQaL4yb3FZibXoe/eRXrbkG1NAJCw9OWw0jsvWncE1rKFaqEMbz21fXSDhh3Ls+p9yVf+xbCrpkT0FMqjTHpNRvccMPZe/hDGrHV7Q==</SignatureValue><KeyInfo><X509Data><X509Certificate>MIIDNzCCAh+gAwIBAgIQQVK+d/vLK4ZNMDk15HGUoTANBgkqhkiG9w0BAQ0FADAoMSYwJAYDVQQDEx1CbGFja2JhdWQgQXV0aGVudGljYXRpb24gMjAyMjAeFw0wMDAxMDEwNDAwMDBaFw0yMjAxMDEwNDAwMDBaMCgxJjAkBgNVBAMTHUJsYWNrYmF1ZCBBdXRoZW50aWNhdGlvbiAyMDIyMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEArgByjSPVvP4DLf/l7QRz7G7Dhkdns0QjWslnWejHlFIezfkJ4NGPp0+5CRCFYBqAb7DhqyK77Ek5xdzmwgYb1X6GD6UDltWvN5BBFAw69I6/K0WjguFUxk19T7xdc8vTCNAMi+6Ys49O3EBNnI2fiqDoBdMjUTud1F04QY3N2rZWkjMrHV+CnzhoUwqsO/ABWrDbkPzBXdOOIbsKH0k0IP8q2+35pe1y2nxtB9f1fCyCmbUH2HINMHahDmxxanTW5Jy14yD/HSRTFQF9JMTeglomWq5q9VPx0NjsEJR+B5IkRCTf75LoYrrr/fvQm3aummmYPdHauXCBrcm0moX4ywIDAQABo10wWzBZBgNVHQEEUjBQgBDCHOfardZfhltQSbLqsukZoSowKDEmMCQGA1UEAxMdQmxhY2tiYXVkIEF1dGhlbnRpY2F0aW9uIDIwMjKCEEFSvnf7yyuGTTA5NeRxlKEwDQYJKoZIhvcNAQENBQADggEBADrOhfRiynRKGD7EHohpPrltFScJ9+QErYMhEvteqh3C48T99uKgDY8wTqv+PI08QUSZuhmmF2d+W7aRBo3t8ZZepIXCwDaKo/oUp2h5Y9O3vyGDguq5ptgDTmPNYDCwWtdt0TtQYeLtCQTJVbYByWL0eT+KdzQOkAi48cPEOObSc9Biga7LTCcbCVPeJlYzmHDQUhzBt2jcy5BGvmZloI5SsoZvve6ug74qNq8IJMyzJzUp3kRuB0ruKIioSDi1lc783LDT3LSXyIbOGw/vHBEBY4Ax7FK8CqXJ2TsYqVsyo8QypqXDnveLcgK+PNEAhezhxC9hyV8j1I8pfF72ABE=</X509Certificate></X509Data></KeyInfo></Signature>`
			defer xmlFile.Close()
			xmlBytes, _ := io.ReadAll(xmlFile)
			validator := Validator{}
			validator.SetXML(string(xmlBytes))
			validator.SetSignature(sig)
			refs, err := validator.ValidateReferences()
			Convey("Then no error occurs", func() {
				So(err, ShouldBeNil)
				So(validator.SigningCert().PublicKey, ShouldNotBeNil)
				So(len(refs), ShouldEqual, 1)
			})
		})

		Convey("When Validate is called with an external certificate and root xmlns", func() {
			xmlFile, _ := os.Open("./testdata/rootxmlns.xml")
			pemString, _ := os.ReadFile("./testdata/rootxmlns.crt")
			pemBlock, _ := pem.Decode([]byte(pemString))
			cert, _ := x509.ParseCertificate(pemBlock.Bytes)
			defer xmlFile.Close()
			xmlBytes, _ := io.ReadAll(xmlFile)
			validator := Validator{}
			validator.SetXML(string(xmlBytes))
			validator.Certificates = append(validator.Certificates, *cert)
			refs, err := validator.ValidateReferences()
			Convey("Then no error occurs", func() {
				So(err, ShouldBeNil)
				So(validator.SigningCert().PublicKey, ShouldNotBeNil)
				So(len(refs), ShouldEqual, 1)
			})
		})

		spreadCases := map[string]struct{ digest, signature bool }{
			"(DigestValue)":                    {digest: true},
			"(SignatureValue)":                 {signature: true},
			"(DigestValue and SignatureValue)": {digest: true, signature: true},
		}
		for description, spread := range spreadCases {
			Convey("When Validate is called with whitespace in the base64 values "+description, func() {
				key, cert := loadTestRSAKey(t)
				xmlBytes, _ := os.ReadFile("./testdata/nosignature.xml")
				signer, _ := NewSigner(string(xmlBytes))
				signed, err := signer.Sign(key)
				So(err, ShouldBeNil)

				doc := etree.NewDocument()
				So(doc.ReadFromString(signed), ShouldBeNil)
				spreadText := func(el *etree.Element) {
					text := el.Text()
					el.SetText("\n    " + text[:20] + "\n    " + text[20:] + "\n  ")
				}
				if spread.digest {
					spreadText(doc.FindElement("//DigestValue"))
					resigner, _ := NewSignerFromDoc(doc)
					resigner.privateKey = key
					So(resigner.parseEnvelopedSignature(), ShouldBeNil)
					So(resigner.parseSignedInfo(), ShouldBeNil)
					So(resigner.parseSigAlgorithm(), ShouldBeNil)
					So(resigner.parseCanonAlgorithm(), ShouldBeNil)
					So(resigner.setSignature(), ShouldBeNil)
				}
				if spread.signature {
					spreadText(doc.FindElement("//SignatureValue"))
				}
				spreadXML, err := doc.WriteToString()
				So(err, ShouldBeNil)

				validator, err := NewValidator(spreadXML)
				So(err, ShouldBeNil)
				validator.Certificates = append(validator.Certificates, cert)
				refs, err := validator.ValidateReferences()
				Convey("Then no error occurs", func() {
					So(err, ShouldBeNil)
					So(len(refs), ShouldEqual, 1)
				})
			})
		}
	})

	Convey("Given invalid signed XML", t, func() {
		cases := map[string]string{
			"(Changed Content)":        "./testdata/invalid-signature-changed-content.xml",
			"(Non-existing Reference)": "./testdata/invalid-signature-non-existing-reference.xml",
		}
		for description, test := range cases {
			Convey("When ValidateReferences is called "+description, func() {
				xmlBytes, err := os.ReadFile(test)
				if err != nil {
					fmt.Println("Error reading file:", err)
				}
				validator, _ := NewValidator(string(xmlBytes))

				refs, err := validator.ValidateReferences()
				Convey("Then an error occurs", func() {
					So(err, ShouldNotBeNil)
					So(err.Error(), ShouldContainSubstring, "signedxml")
					t.Logf("%v  - %d", description, len(refs))
					So(len(refs), ShouldEqual, 0)
				})
			})
		}

		cases = map[string]string{
			"(Wrong Sig Value)": "./testdata/invalid-signature-signature-value.xml",
		}
		for description, test := range cases {
			Convey("When ValidateReferences is called "+description, func() {
				xmlBytes, err := os.ReadFile(test)
				if err != nil {
					fmt.Println("Error reading file:", err)
				}
				validator, _ := NewValidator(string(xmlBytes))

				refs, err := validator.ValidateReferences()
				Convey("Then an error occurs", func() {
					So(err, ShouldNotBeNil)
					So(err.Error(), ShouldContainSubstring, "signedxml:")
					t.Logf("%v  - %d", description, len(refs))
					So(refs, ShouldBeNil)
				})
			})
		}
	})
}

func TestEnvelopedSignatureProcess(t *testing.T) {
	Convey("Given a document without a Signature elemement", t, func() {
		doc := "<doc></doc>"
		Convey("When ProcessDocument is called", func() {
			envSig := EnvelopedSignature{}
			got, err := envSig.Process(doc, "")
			Convey("Then the transform is a no-op", func() {
				So(err, ShouldBeNil)
				So(got, ShouldContainSubstring, "doc")
			})
		})
	})
}

func TestSignatureDataParsing(t *testing.T) {
	Convey("Given a document without a Signature elemement", t, func() {
		doc := etree.NewDocument()
		doc.CreateElement("root")
		Convey("When parseEnvelopedSignature is called", func() {
			sigData := signatureData{xml: doc}
			err := sigData.parseEnvelopedSignature()
			Convey("Then an error occurs", func() {
				So(err, ShouldNotBeNil)
				So(err.Error(), ShouldContainSubstring, "signedxml:")
			})
		})
	})

	Convey("Given a document without a SignedInfo elemement", t, func() {
		doc := etree.NewDocument()
		doc.CreateElement("root").CreateElement("Signature")
		sigData := signatureData{xml: doc}
		sigData.parseEnvelopedSignature()
		Convey("When parseSignedInfo is called", func() {
			err := sigData.parseSignedInfo()
			Convey("Then an error occurs", func() {
				So(err, ShouldNotBeNil)
				So(err.Error(), ShouldContainSubstring, "signedxml:")
			})
		})
	})

	Convey("Given a document without a SignatureValue elemement", t, func() {
		doc := etree.NewDocument()
		doc.CreateElement("root").CreateElement("Signature")
		sigData := signatureData{xml: doc}
		sigData.parseEnvelopedSignature()
		Convey("When parseSigValue is called", func() {
			err := sigData.parseSigValue()
			Convey("Then an error occurs", func() {
				So(err, ShouldNotBeNil)
				So(err.Error(), ShouldContainSubstring, "signedxml:")
			})
		})
	})

	Convey("Given a document without a SignatureMethod elemement", t, func() {
		doc := etree.NewDocument()
		doc.CreateElement("root").CreateElement("Signature").CreateElement("SignedInfo")
		sigData := signatureData{xml: doc}
		sigData.parseEnvelopedSignature()
		sigData.parseSignedInfo()
		Convey("When parseSigAlgorithm is called", func() {
			err := sigData.parseSigAlgorithm()
			Convey("Then an error occurs", func() {
				So(err, ShouldNotBeNil)
				So(err.Error(), ShouldContainSubstring, "signedxml:")
			})
		})
	})

	Convey("Given a document without a SignatureMethod Algorithm element", t, func() {
		doc := etree.NewDocument()
		doc.CreateElement("root").CreateElement("Signature").CreateElement("SignedInfo").CreateElement("SignatureMethod")
		sigData := signatureData{xml: doc}
		sigData.parseEnvelopedSignature()
		sigData.parseSignedInfo()
		Convey("When parseSigAlgorithm is called", func() {
			err := sigData.parseSigAlgorithm()
			Convey("Then an error occurs", func() {
				So(err, ShouldNotBeNil)
				So(err.Error(), ShouldContainSubstring, "signedxml:")
			})
		})
	})

	Convey("Given a document without a CanonicalizationMethod elemement", t, func() {
		doc := etree.NewDocument()
		doc.CreateElement("root").CreateElement("Signature").CreateElement("SignedInfo")
		sigData := signatureData{xml: doc}
		sigData.parseEnvelopedSignature()
		sigData.parseSignedInfo()
		Convey("When parseCanonAlgorithm is called", func() {
			err := sigData.parseCanonAlgorithm()
			Convey("Then an error occurs", func() {
				So(err, ShouldNotBeNil)
				So(err.Error(), ShouldContainSubstring, "signedxml:")
			})
		})
	})

	Convey("Given a document without a CanonicalizationMethod Algorithm element", t, func() {
		doc := etree.NewDocument()
		doc.CreateElement("root").CreateElement("Signature").CreateElement("SignedInfo").CreateElement("CanonicalizationMethod")
		sigData := signatureData{xml: doc}
		sigData.parseEnvelopedSignature()
		sigData.parseSignedInfo()
		Convey("When parseCanonAlgorithm is called", func() {
			err := sigData.parseCanonAlgorithm()
			Convey("Then an error occurs", func() {
				So(err, ShouldNotBeNil)
				So(err.Error(), ShouldContainSubstring, "signedxml:")
			})
		})
	})
}

func TestRSAPSS(t *testing.T) {
	Convey("Given RSA-PSS algorithms", t, func() {
		Convey("isRSAPSSAlgorithm returns true only for PSS algos", func() {
			So(isRSAPSSAlgorithm(x509.SHA256WithRSAPSS), ShouldBeTrue)
			So(isRSAPSSAlgorithm(x509.SHA384WithRSAPSS), ShouldBeTrue)
			So(isRSAPSSAlgorithm(x509.SHA512WithRSAPSS), ShouldBeTrue)
			So(isRSAPSSAlgorithm(x509.SHA256WithRSA), ShouldBeFalse)
		})
	})
}

func TestRSAPSSRoundtrip(t *testing.T) {
	Convey("RSA-PSS sign and verify roundtrip", t, func() {
		priv, err := rsa.GenerateKey(rand.Reader, 2048)
		So(err, ShouldBeNil)

		template := `<?xml version="1.0"?>
<root ID="test-root">
  <data>test data for PSS</data>
  <Signature xmlns="http://www.w3.org/2000/09/xmldsig#">
    <SignedInfo>
      <CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
      <SignatureMethod Algorithm="http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1"/>
      <Reference URI="#test-root">
        <Transforms>
          <Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>
          <Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
        </Transforms>
        <DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>
        <DigestValue></DigestValue>
      </Reference>
    </SignedInfo>
    <SignatureValue></SignatureValue>
  </Signature>
</root>`

		s, err := NewSigner(template)
		So(err, ShouldBeNil)
		s.SetReferenceIDAttribute("ID")

		signed, err := s.Sign(priv)
		So(err, ShouldBeNil)

		v, err := NewValidator(signed)
		So(err, ShouldBeNil)
		v.Certificates = []x509.Certificate{{
			PublicKey: &priv.PublicKey,
		}}

		_, err = v.ValidateReferences()
		So(err, ShouldBeNil)
	})
}

func TestReferenceURIWithQuoteDoesNotPanic(t *testing.T) {
	// Fuzz crash: interpolating a Reference URI containing a quote into an
	// etree path made FindElement panic with "mismatched filter quotes".
	doc := etree.NewDocument()
	if err := doc.ReadFromString(`<root ID="abc"/>`); err != nil {
		t.Fatal(err)
	}
	ref := etree.NewElement("Reference")
	ref.CreateAttr("URI", "#ab'c")

	s := &signatureData{xml: doc}
	if _, err := s.findReferencedElement(ref, doc); err == nil {
		t.Fatal("expected error for unmatched quoted URI")
	}
	if _, err := s.getReferencedXML(ref, doc); err == nil {
		t.Fatal("expected error for unmatched quoted URI")
	}

	quoted := etree.NewDocument()
	if err := quoted.ReadFromString(`<root ID="ab'c"/>`); err != nil {
		t.Fatal(err)
	}
	elem, err := s.findReferencedElement(ref, quoted)
	if err != nil {
		t.Fatalf("expected to find ID with quote: %v", err)
	}
	if elem == nil || elem.SelectAttrValue("ID", "") != "ab'c" {
		t.Fatalf("unexpected element: %#v", elem)
	}
}

func TestFindReferencedElementIDCasings(t *testing.T) {
	cases := []struct {
		name string
		xml  string
		attr string
	}{
		{name: "ID", xml: `<root><item ID="abc">x</item></root>`, attr: "ID"},
		{name: "Id", xml: `<root><item Id="abc">x</item></root>`, attr: "Id"},
		{name: "id", xml: `<root><item id="abc">x</item></root>`, attr: "id"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doc := etree.NewDocument()
			if err := doc.ReadFromString(tc.xml); err != nil {
				t.Fatal(err)
			}
			ref := etree.NewElement("Reference")
			ref.CreateAttr("URI", "#abc")
			s := &signatureData{xml: doc}
			elem, err := s.findReferencedElement(ref, doc)
			if err != nil {
				t.Fatalf("expected to find %s: %v", tc.attr, err)
			}
			if elem.SelectAttrValue(tc.attr, "") != "abc" {
				t.Fatalf("unexpected element: %#v", elem)
			}
		})
	}
}

func TestValidatorQuotedReferenceURI(t *testing.T) {
	xml, err := os.ReadFile("./testdata/bbauth-metadata.xml")
	if err != nil {
		t.Fatal(err)
	}
	mutated := strings.Replace(string(xml),
		`URI="#_69b42076-409e-4476-af41-339962e49427"`,
		`URI="#_69b42076-409e-4476-af41-339962e49'27"`,
		1)

	v, err := NewValidator(mutated)
	if err != nil {
		t.Fatal(err)
	}
	_, err = v.ValidateReferences()
	if err == nil {
		t.Fatal("expected validation error for quoted Reference URI")
	}
}

func loadDSATestCert(t *testing.T) x509.Certificate {
	t.Helper()
	pemBytes, err := os.ReadFile("./testdata/dsa.crt")
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		t.Fatal("unable to decode testdata/dsa.crt")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return *cert
}

// testdata/dsa-sha1-xmlsec1.xml is a dsa-sha1 signature made with xmlsec1.
// xmlsec1 verifies it with testdata/dsa.crt:
//
//	xmlsec1 --verify --pubkey-cert-pem testdata/dsa.crt --id-attr:ID Document testdata/dsa-sha1-xmlsec1.xml
func TestValidateDSAReturnsUnsupportedAlgorithm(t *testing.T) {
	xml, err := os.ReadFile("./testdata/dsa-sha1-xmlsec1.xml")
	if err != nil {
		t.Fatal(err)
	}

	cases := map[string]string{
		"dsa-sha1":   string(xml),
		"dsa-sha256": strings.Replace(string(xml), "http://www.w3.org/2000/09/xmldsig#dsa-sha1", "http://www.w3.org/2000/09/xmldsig#dsa-sha256", 1),
	}
	for name, doc := range cases {
		t.Run(name, func(t *testing.T) {
			v, err := NewValidator(doc)
			if err != nil {
				t.Fatal(err)
			}
			v.Certificates = []x509.Certificate{loadDSATestCert(t)}
			refs, err := v.ValidateReferences()
			if err == nil {
				t.Fatal("expected an error for a DSA signature")
			}
			want := "signedxml: Unsupported Algorithm http://www.w3.org/2000/09/xmldsig#" + name + " in SignatureMethod"
			if err.Error() != want {
				t.Fatalf("unexpected error: %v", err)
			}
			// References are not returned when validation fails.
			if refs != nil {
				t.Fatalf("expected nil references, got %d", len(refs))
			}
		})
	}

	// A signature algorithm that the library can verify still reports a mismatch.
	rsaXML, err := os.ReadFile("./testdata/invalid-signature-signature-value.xml")
	if err != nil {
		t.Fatal(err)
	}
	v, err := NewValidator(string(rsaXML))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = v.ValidateReferences(); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("expected a signature mismatch error, got: %v", err)
	}
}
