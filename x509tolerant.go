// Package x509tolerant provides drop-in replacements for x509.ParseCertificate
// and x509.ParseCertificates that handle certificates with unsupported ASN.1
// string types in Distinguished Name attributes.
//
// Go's crypto/x509 parser only supports 6 string types in RDN attributes
// (UTF8String, PrintableString, T61String, IA5String, BMPString, NumericString).
// Valid certificates may use other types — for example, x500UniqueIdentifier
// (OID 2.5.4.45) is defined as BIT STRING per X.520. Go rejects these with
// "unsupported string type" (https://github.com/golang/go/issues/48371, open
// since 2021, marked Unplanned).
//
// When the standard parser fails with "unsupported string type", this package
// patches a copy of the DER bytes — replacing unsupported value tags (BIT STRING
// 0x03, OCTET STRING 0x04) with T61String (0x14) in the Issuer and Subject RDN
// sequences — then retries. T61String is used because Go's parser handles it
// with zero validation (returns string(value)), making it a safe catch-all.
//
// The returned certificates' Raw fields always contain the original (unpatched)
// DER bytes, preserving the authentic encoding for re-encoding and signature
// verification. Normal certificates take the standard code path with zero
// overhead.
package x509tolerant

import (
	"crypto/x509"
	"errors"
	"fmt"
	"strings"
)

// ParseCertificate is like [x509.ParseCertificate] but falls back to
// DER-patching when the standard parser rejects unsupported string types
// in the Subject or Issuer DN.
func ParseCertificate(der []byte) (*x509.Certificate, error) {
	cert, err := x509.ParseCertificate(der)
	if err == nil {
		return cert, nil
	}
	if !strings.Contains(err.Error(), "unsupported string type") {
		return nil, err
	}
	return parsePatchedCertificate(der, err)
}

// ParseCertificates is like [x509.ParseCertificates] but falls back to
// DER-patching when the standard parser rejects unsupported string types
// in the Subject or Issuer DN.
func ParseCertificates(derBytes []byte) ([]*x509.Certificate, error) {
	certs, err := x509.ParseCertificates(derBytes)
	if err == nil {
		return certs, nil
	}
	if !strings.Contains(err.Error(), "unsupported string type") {
		return nil, err
	}
	return parsePatchedCertificates(derBytes, err)
}

func parsePatchedCertificate(der []byte, origErr error) (*x509.Certificate, error) {
	// Save original bytes for restoring cert.Raw later
	original := make([]byte, len(der))
	copy(original, der)

	patched := make([]byte, len(der))
	copy(patched, der)
	if err := patchCertDERTags(patched); err != nil {
		return nil, fmt.Errorf("%w (DER patch failed: %v)", origErr, err)
	}

	cert, err := x509.ParseCertificate(patched)
	if err != nil {
		return nil, origErr
	}

	cert.Raw = original
	return cert, nil
}

func parsePatchedCertificates(derBytes []byte, origErr error) ([]*x509.Certificate, error) {
	original := make([]byte, len(derBytes))
	copy(original, derBytes)

	patched := make([]byte, len(derBytes))
	copy(patched, derBytes)
	if err := patchCertDERTags(patched); err != nil {
		return nil, fmt.Errorf("%w (DER patch failed: %v)", origErr, err)
	}

	certs, err := x509.ParseCertificates(patched)
	if err != nil {
		return nil, origErr
	}

	for _, cert := range certs {
		cert.Raw = original
	}
	return certs, nil
}

// patchCertDERTags modifies DER bytes in-place to replace unsupported ASN.1
// value tags (BIT STRING 0x03, OCTET STRING 0x04) with T61String (0x14) in
// the Issuer and Subject RDN sequences of an X.509 certificate.
func patchCertDERTags(der []byte) error {
	// Outer SEQUENCE (Certificate)
	tag, hdr, _, err := derReadHeader(der)
	if err != nil || tag != 0x30 {
		return errors.New("expected Certificate SEQUENCE")
	}

	// TBSCertificate SEQUENCE
	pos := hdr
	tag, hdr, contentLen, err := derReadHeader(der[pos:])
	if err != nil || tag != 0x30 {
		return errors.New("expected TBSCertificate SEQUENCE")
	}
	tbsEnd := pos + hdr + contentLen
	pos += hdr

	// Optional version [0] — context-specific, constructed
	if pos < tbsEnd && der[pos] == 0xa0 {
		skip, err := derSkip(der[pos:])
		if err != nil {
			return err
		}
		pos += skip
	}

	// Skip serialNumber (INTEGER)
	skip, err := derSkip(der[pos:])
	if err != nil {
		return err
	}
	pos += skip

	// Skip signature algorithm (SEQUENCE)
	skip, err = derSkip(der[pos:])
	if err != nil {
		return err
	}
	pos += skip

	// Issuer: SEQUENCE of SET of SEQUENCE of (OID, value)
	tag, hdr, contentLen, err = derReadHeader(der[pos:])
	if err != nil || tag != 0x30 {
		return errors.New("expected Issuer SEQUENCE")
	}
	patchRDNValues(der[pos+hdr : pos+hdr+contentLen])
	pos += hdr + contentLen

	// Skip validity (SEQUENCE)
	skip, err = derSkip(der[pos:])
	if err != nil {
		return err
	}
	pos += skip

	// Subject: SEQUENCE of SET of SEQUENCE of (OID, value)
	tag, hdr, contentLen, err = derReadHeader(der[pos:])
	if err != nil || tag != 0x30 {
		return errors.New("expected Subject SEQUENCE")
	}
	patchRDNValues(der[pos+hdr : pos+hdr+contentLen])

	return nil
}

// patchRDNValues walks an RDN SEQUENCE's content bytes and replaces unsupported
// value tags with T61String. The structure is:
//
//	SEQUENCE of         -- RDNSequence
//	  SET of            -- RelativeDistinguishedNameSET
//	    SEQUENCE of     -- AttributeTypeAndValue
//	      OID           -- attribute type
//	      ANY           -- attribute value ← tag checked here
func patchRDNValues(data []byte) {
	offset := 0
	for offset < len(data) {
		tag, hdr, contentLen, err := derReadHeader(data[offset:])
		if err != nil || tag != 0x31 {
			return
		}
		setEnd := offset + hdr + contentLen
		if setEnd > len(data) {
			return
		}
		setContent := data[offset+hdr : setEnd]

		seqOff := 0
		for seqOff < len(setContent) {
			tag, hdr, contentLen, err := derReadHeader(setContent[seqOff:])
			if err != nil || tag != 0x30 {
				break
			}
			seqEnd := seqOff + hdr + contentLen
			if seqEnd > len(setContent) {
				break
			}
			atv := setContent[seqOff+hdr : seqEnd]

			oidLen, err := derSkip(atv)
			if err != nil {
				break
			}
			if oidLen < len(atv) {
				switch atv[oidLen] {
				case 0x03, 0x04: // BIT STRING, OCTET STRING
					atv[oidLen] = 0x14 // T61String
				}
			}

			seqOff += hdr + contentLen
		}

		offset = setEnd
	}
}

// derReadHeader reads the tag and length from DER-encoded data.
func derReadHeader(data []byte) (tag byte, headerLen int, contentLen int, err error) {
	if len(data) < 2 {
		return 0, 0, 0, errors.New("truncated DER header")
	}
	tag = data[0]
	if data[1] < 0x80 {
		return tag, 2, int(data[1]), nil
	}
	n := int(data[1] & 0x7f)
	if n == 0 || n > 4 || len(data) < 2+n {
		return 0, 0, 0, fmt.Errorf("invalid DER length encoding (%d bytes)", n)
	}
	for i := 0; i < n; i++ {
		contentLen = contentLen<<8 | int(data[2+i])
	}
	return tag, 2 + n, contentLen, nil
}

// derSkip returns the total size (header + content) of a DER element.
func derSkip(data []byte) (int, error) {
	_, hdr, contentLen, err := derReadHeader(data)
	if err != nil {
		return 0, err
	}
	total := hdr + contentLen
	if len(data) < total {
		return 0, errors.New("truncated DER element")
	}
	return total, nil
}
