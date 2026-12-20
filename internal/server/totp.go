package server

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"

	qrcode "github.com/skip2/go-qrcode"
)

const totpPeriodSeconds = 30

// GenerateTOTPSecret returns a 20-byte random secret encoded in Base32 without padding.
func GenerateTOTPSecret() (string, error) {
	b := make([]byte, 20)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b), nil
}

// BuildOTPAuthURI constructs the standard otpauth:// URI for Google Authenticator.
func BuildOTPAuthURI(account, issuer, secret string) string {
	if issuer == "" {
		issuer = "cfnat-hub"
	}
	if account == "" {
		account = "admin"
	}
	label := url.PathEscape(issuer + ":" + account)
	q := url.Values{}
	q.Set("secret", strings.ToUpper(strings.TrimSpace(secret)))
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", "6")
	q.Set("period", "30")
	return fmt.Sprintf("otpauth://totp/%s?%s", label, q.Encode())
}

// ComputeTOTP computes the 6-digit RFC 6238 TOTP code at the given timestamp.
func ComputeTOTP(secret string, at time.Time) (string, error) {
	s := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(secret), " ", ""))
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(s)
	if err != nil {
		return "", err
	}
	counter := uint64(at.Unix() / totpPeriodSeconds)
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], counter)
	mac := hmac.New(sha1.New, key)
	mac.Write(buf[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	code := (uint32(sum[offset])&0x7f)<<24 |
		uint32(sum[offset+1])<<16 |
		uint32(sum[offset+2])<<8 |
		uint32(sum[offset+3])
	return fmt.Sprintf("%06d", code%1000000), nil
}

// VerifyTOTP checks a 6-digit code against time steps [t-1, t, t+1].
func VerifyTOTP(secret, code string, at time.Time) bool {
	code = strings.TrimSpace(code)
	if len(code) != 6 {
		return false
	}
	for _, offset := range []time.Duration{-totpPeriodSeconds * time.Second, 0, totpPeriodSeconds * time.Second} {
		cand, err := ComputeTOTP(secret, at.Add(offset))
		if err != nil {
			return false
		}
		if hmac.Equal([]byte(cand), []byte(code)) {
			return true
		}
	}
	return false
}

// ActiveTOTPCodes returns the valid TOTP codes for [t-1, t, t+1] (for HMAC pairing verification).
func ActiveTOTPCodes(secret string, at time.Time) []string {
	var out []string
	for _, offset := range []time.Duration{-totpPeriodSeconds * time.Second, 0, totpPeriodSeconds * time.Second} {
		if c, err := ComputeTOTP(secret, at.Add(offset)); err == nil {
			out = append(out, c)
		}
	}
	return out
}

// RenderQRSVG generates a compact inline SVG QR code with zero external dependencies.
func RenderQRSVG(content string) (string, error) {
	qr, err := qrcode.New(content, qrcode.Medium)
	if err != nil {
		return "", err
	}
	bitmap := qr.Bitmap()
	n := len(bitmap)
	var b strings.Builder
	b.Grow(n * n * 6)
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" width="188" height="188" role="img" aria-label="TOTP QR Code"><rect width="%d" height="%d" fill="#fff"/>`, n, n, n, n)
	for y, row := range bitmap {
		for x, dark := range row {
			if dark {
				fmt.Fprintf(&b, `<rect x="%d" y="%d" width="1" height="1" fill="#111"/>`, x, y)
			}
		}
	}
	b.WriteString(`</svg>`)
	return b.String(), nil
}
