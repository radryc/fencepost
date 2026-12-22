package lbedge

import (
	"errors"
	"fmt"
)

var (
	// ErrIncompleteHello is returned when more TLS record bytes are needed.
	ErrIncompleteHello = errors.New("lbedge: incomplete TLS ClientHello")
	// ErrNotClientHello is returned for a non-ClientHello record.
	ErrNotClientHello = errors.New("lbedge: not a TLS ClientHello")
)

// ParseClientHelloSNI extracts the server_name (SNI) extension from a TLS
// ClientHello record without terminating TLS. It returns ErrIncompleteHello
// when the supplied buffer is too short so callers can read more bytes.
func ParseClientHelloSNI(data []byte) (string, error) {
	if len(data) < 5 {
		return "", ErrIncompleteHello
	}
	if data[0] != 0x16 {
		return "", ErrNotClientHello
	}
	if data[1] != 0x03 {
		return "", ErrNotClientHello
	}
	recordLen := int(data[3])<<8 | int(data[4])
	if recordLen <= 0 || recordLen > 16384+2048 {
		return "", ErrNotClientHello
	}
	if len(data) < 5+recordLen {
		// Even if the record is truncated, try to parse the handshake bytes we
		// have; many ClientHellos fit in one record but may be split by TCP.
	}
	hs := data[5:]
	if len(hs) < 4 {
		return "", ErrIncompleteHello
	}
	if hs[0] != 0x01 {
		return "", ErrNotClientHello
	}
	helloLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	if helloLen < 38 {
		return "", ErrNotClientHello
	}
	if len(hs) < 4+helloLen && len(data) < 5+recordLen {
		return "", ErrIncompleteHello
	}
	body := hs[4:]
	if len(body) > helloLen {
		body = body[:helloLen]
	}
	if len(body) < 38 {
		return "", ErrIncompleteHello
	}
	pos := 0
	// legacy_version (2) + random (32).
	pos += 2 + 32
	if pos >= len(body) {
		return "", ErrIncompleteHello
	}
	sessionIDLen := int(body[pos])
	pos++
	if pos+sessionIDLen > len(body) {
		return "", ErrIncompleteHello
	}
	pos += sessionIDLen
	if pos+2 > len(body) {
		return "", ErrIncompleteHello
	}
	cipherLen := int(body[pos])<<8 | int(body[pos+1])
	pos += 2
	if pos+cipherLen > len(body) {
		return "", ErrIncompleteHello
	}
	pos += cipherLen
	if pos >= len(body) {
		return "", ErrIncompleteHello
	}
	compressionLen := int(body[pos])
	pos++
	if pos+compressionLen > len(body) {
		return "", ErrIncompleteHello
	}
	pos += compressionLen
	if pos+2 > len(body) {
		// No extensions is legal TLS 1.2 but yields no SNI.
		return "", fmt.Errorf("lbedge: ClientHello has no extensions")
	}
	extTotal := int(body[pos])<<8 | int(body[pos+1])
	pos += 2
	end := pos + extTotal
	if end > len(body) {
		if len(hs) < 4+helloLen && len(data) < 5+recordLen {
			return "", ErrIncompleteHello
		}
		return "", fmt.Errorf("lbedge: malformed ClientHello extensions")
	}
	for pos+4 <= end {
		extType := int(body[pos])<<8 | int(body[pos+1])
		extLen := int(body[pos+2])<<8 | int(body[pos+3])
		pos += 4
		if pos+extLen > end {
			return "", fmt.Errorf("lbedge: malformed SNI extension")
		}
		if extType == 0x0000 {
			return parseSNIExtension(body[pos : pos+extLen])
		}
		pos += extLen
	}
	return "", fmt.Errorf("lbedge: ClientHello has no SNI extension")
}

func parseSNIExtension(ext []byte) (string, error) {
	if len(ext) < 2 {
		return "", fmt.Errorf("lbedge: malformed SNI extension")
	}
	listLen := int(ext[0])<<8 | int(ext[1])
	if listLen == 0 || 2+listLen > len(ext) {
		return "", fmt.Errorf("lbedge: malformed SNI list")
	}
	pos := 2
	for pos+3 <= 2+listLen {
		nameType := ext[pos]
		nameLen := int(ext[pos+1])<<8 | int(ext[pos+2])
		pos += 3
		if pos+nameLen > len(ext) {
			return "", fmt.Errorf("lbedge: malformed SNI name")
		}
		if nameType == 0 {
			return normalizeHost(string(ext[pos : pos+nameLen])), nil
		}
		pos += nameLen
	}
	return "", fmt.Errorf("lbedge: SNI host_name missing")
}
