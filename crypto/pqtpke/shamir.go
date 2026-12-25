// Package pqtpke implements post-quantum (t, n) threshold public-key encryption
// using NIST FIPS 203 ML-KEM-768, GF(2^8) Shamir secret sharing, and
// MPC-in-the-Head Verifiable Encryption (Takahashi & Zaverucha, CiC 2024).
package pqtpke

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
)

// Share represents one Shamir secret share (X in 1..255, Y has same length as secret).
type Share struct {
	X byte
	Y []byte
}

// gfAdd adds two elements in GF(2^8).
func gfAdd(a, b byte) byte {
	return a ^ b
}

// gfMul multiplies two elements in GF(2^8) modulo x^8 + x^4 + x^3 + x + 1 (0x11b)
// in constant time without secret-dependent branches.
func gfMul(a, b byte) byte {
	var res byte
	for i := 0; i < 8; i++ {
		res ^= a & -(b & 1)
		hi := -(a >> 7)
		a = (a << 1) ^ (0x1b & hi)
		b >>= 1
	}
	return res
}

// gfPow computes a^exp in GF(2^8).
func gfPow(a byte, exp int) byte {
	res := byte(1)
	base := a
	for exp > 0 {
		if exp&1 != 0 {
			res = gfMul(res, base)
		}
		base = gfMul(base, base)
		exp >>= 1
	}
	return res
}

// gfInv computes the multiplicative inverse in GF(2^8) (a != 0).
func gfInv(a byte) byte {
	if a == 0 {
		panic("division by zero in GF(2^8)")
	}
	return gfPow(a, 254)
}

// gfDiv computes a / b in GF(2^8).
func gfDiv(a, b byte) byte {
	return gfMul(a, gfInv(b))
}

// SplitShamir splits secret into total shares with threshold t over GF(2^8).
// Evaluation points are X = 1..total.
func SplitShamir(secret []byte, threshold, total int) ([]Share, error) {
	if threshold < 1 || total < threshold || total > 255 {
		return nil, fmt.Errorf("invalid threshold parameters (%d, %d)", threshold, total)
	}
	if len(secret) == 0 {
		return nil, errors.New("secret cannot be empty")
	}

	shares := make([]Share, total)
	for i := 0; i < total; i++ {
		shares[i] = Share{
			X: byte(i + 1),
			Y: make([]byte, len(secret)),
		}
	}

	coeffs := make([]byte, threshold)
	for pos, sByte := range secret {
		coeffs[0] = sByte
		if _, err := io.ReadFull(rand.Reader, coeffs[1:]); err != nil {
			return nil, fmt.Errorf("random read failed: %w", err)
		}
		for i := 0; i < total; i++ {
			x := shares[i].X
			val := byte(0)
			for d := threshold - 1; d >= 0; d-- {
				val = gfAdd(gfMul(val, x), coeffs[d])
			}
			shares[i].Y[pos] = val
		}
	}

	return shares, nil
}

// InterpolateAt evaluates the unique polynomial of degree < threshold passing
// through the provided shares at targetX.
func InterpolateAt(shares []Share, threshold int, targetX byte) ([]byte, error) {
	if threshold < 1 {
		return nil, fmt.Errorf("invalid threshold %d", threshold)
	}
	if len(shares) < threshold {
		return nil, fmt.Errorf("insufficient shares: got %d, need %d", len(shares), threshold)
	}
	pts := shares[:threshold]
	secretLen := len(pts[0].Y)
	if secretLen == 0 {
		return nil, errors.New("empty share payload")
	}

	seen := make(map[byte]bool, threshold)
	for _, s := range pts {
		if s.X == 0 {
			return nil, errors.New("invalid share X=0")
		}
		if seen[s.X] {
			return nil, fmt.Errorf("duplicate share X=%d", s.X)
		}
		if len(s.Y) != secretLen {
			return nil, errors.New("inconsistent share length")
		}
		seen[s.X] = true
	}

	lagrange := make([]byte, threshold)
	for i := 0; i < threshold; i++ {
		num := byte(1)
		den := byte(1)
		xi := pts[i].X
		for j := 0; j < threshold; j++ {
			if i == j {
				continue
			}
			xj := pts[j].X
			num = gfMul(num, gfAdd(targetX, xj))
			den = gfMul(den, gfAdd(xi, xj))
		}
		lagrange[i] = gfDiv(num, den)
	}

	out := make([]byte, secretLen)
	for pos := 0; pos < secretLen; pos++ {
		var acc byte
		for i := 0; i < threshold; i++ {
			acc = gfAdd(acc, gfMul(pts[i].Y[pos], lagrange[i]))
		}
		out[pos] = acc
	}
	return out, nil
}

// CombineShamir recovers the secret (f(0)) from at least threshold shares.
func CombineShamir(shares []Share, threshold int) ([]byte, error) {
	return InterpolateAt(shares, threshold, 0)
}
