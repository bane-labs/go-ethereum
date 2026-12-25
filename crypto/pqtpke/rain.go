package pqtpke

import (
	"encoding/binary"

	"golang.org/x/crypto/sha3"
)

const (
	// rainRounds is the number of F_{2^256} inversion SPN rounds in the Rain
	// cross-repetition key-binding function (Rain-8: 2x the rounds of Rain-4).
	rainRounds = 8

	// rainPolyRed is the low-order terms of the standard irreducible pentanomial
	// P(x) = x^256 + x^10 + x^5 + x^2 + 1 over F_2.
	rainPolyRed uint64 = (1 << 10) | (1 << 5) | (1 << 2) | 1
)

// gf256Elem represents an element of F_{2^256} = F_2[x] / (x^256 + x^10 + x^5 + x^2 + 1)
// in little-endian limb order (e[0] holds coefficients of x^0..x^63).
type gf256Elem [4]uint64

// rainMatrix stores a 256x256 invertible binary matrix in column-major order
// so M * v is the XOR of columns M[i] where bit i of v is 1.
type rainMatrix [256]gf256Elem

var (
	gf256One     = gf256Elem{1, 0, 0, 0}
	rainRC       [rainRounds]gf256Elem
	rainMatrices [rainRounds - 1]rainMatrix
)

func init() {
	var hdr [8]byte
	var rawRC [32]byte
	for r := 0; r < rainRounds; r++ {
		binary.BigEndian.PutUint32(hdr[0:4], uint32(r))
		xof := sha3.NewShake256()
		_, _ = xof.Write([]byte("pqtpke-rain-rc-v1"))
		_, _ = xof.Write(hdr[0:4])
		_, _ = xof.Read(rawRC[:])
		rainRC[r] = gf256FromBytes(rawRC)
	}

	var rawMat [256 * 32]byte
	for r := 0; r < rainRounds-1; r++ {
		binary.BigEndian.PutUint32(hdr[0:4], uint32(r))
		for nonce := uint32(0); ; nonce++ {
			binary.BigEndian.PutUint32(hdr[4:8], nonce)
			xof := sha3.NewShake256()
			_, _ = xof.Write([]byte("pqtpke-rain-matrix-v1"))
			_, _ = xof.Write(hdr[:])
			_, _ = xof.Read(rawMat[:])

			var m rainMatrix
			for col := 0; col < 256; col++ {
				off := col * 32
				m[col] = gf256Elem{
					binary.LittleEndian.Uint64(rawMat[off : off+8]),
					binary.LittleEndian.Uint64(rawMat[off+8 : off+16]),
					binary.LittleEndian.Uint64(rawMat[off+16 : off+24]),
					binary.LittleEndian.Uint64(rawMat[off+24 : off+32]),
				}
			}
			if rainMatrixFullRank(&m) {
				rainMatrices[r] = m
				break
			}
		}
	}
}

func gf256FromBytes(b [32]byte) gf256Elem {
	return gf256Elem{
		binary.LittleEndian.Uint64(b[0:8]),
		binary.LittleEndian.Uint64(b[8:16]),
		binary.LittleEndian.Uint64(b[16:24]),
		binary.LittleEndian.Uint64(b[24:32]),
	}
}

func gf256FromSlice(b []byte) gf256Elem {
	return gf256Elem{
		binary.LittleEndian.Uint64(b[0:8]),
		binary.LittleEndian.Uint64(b[8:16]),
		binary.LittleEndian.Uint64(b[16:24]),
		binary.LittleEndian.Uint64(b[24:32]),
	}
}

func gf256ToBytes(e gf256Elem) [32]byte {
	var out [32]byte
	binary.LittleEndian.PutUint64(out[0:8], e[0])
	binary.LittleEndian.PutUint64(out[8:16], e[1])
	binary.LittleEndian.PutUint64(out[16:24], e[2])
	binary.LittleEndian.PutUint64(out[24:32], e[3])
	return out
}

func gf256IsZero(e gf256Elem) bool {
	return (e[0] | e[1] | e[2] | e[3]) == 0
}

func gf256Add(a, b gf256Elem) gf256Elem {
	return gf256Elem{a[0] ^ b[0], a[1] ^ b[1], a[2] ^ b[2], a[3] ^ b[3]}
}

// gf256Mul computes a * b in F_{2^256} in constant time (no secret-dependent branches).
func gf256Mul(a, b gf256Elem) gf256Elem {
	var res gf256Elem
	cur := a
	for w := 0; w < 4; w++ {
		bw := b[w]
		for bit := 0; bit < 64; bit++ {
			mask := -((bw >> uint(bit)) & 1)
			res[0] ^= cur[0] & mask
			res[1] ^= cur[1] & mask
			res[2] ^= cur[2] & mask
			res[3] ^= cur[3] & mask

			high := -(cur[3] >> 63)
			cur[3] = (cur[3] << 1) | (cur[2] >> 63)
			cur[2] = (cur[2] << 1) | (cur[1] >> 63)
			cur[1] = (cur[1] << 1) | (cur[0] >> 63)
			cur[0] = (cur[0] << 1) ^ (rainPolyRed & high)
		}
	}
	return res
}

// gf256Inv computes a^{-1} = a^{2^256 - 2} in F_{2^256} via Fermat's Little Theorem
// in constant time (returns 0 for a == 0).
func gf256Inv(a gf256Elem) gf256Elem {
	res := gf256One
	sq := a
	for i := 1; i < 256; i++ {
		sq = gf256Mul(sq, sq)
		res = gf256Mul(res, sq)
	}
	return res
}

// rainMatrixFullRank checks whether m has full rank 256 over F_2 via Gaussian elimination.
func rainMatrixFullRank(m *rainMatrix) bool {
	rows := *m
	for col := 0; col < 256; col++ {
		w := col >> 6
		bit := uint(col & 63)
		pivot := -1
		for r := col; r < 256; r++ {
			if (rows[r][w]>>bit)&1 != 0 {
				pivot = r
				break
			}
		}
		if pivot < 0 {
			return false
		}
		if pivot != col {
			rows[col], rows[pivot] = rows[pivot], rows[col]
		}
		pv := rows[col]
		for r := col + 1; r < 256; r++ {
			if (rows[r][w]>>bit)&1 != 0 {
				rows[r][0] ^= pv[0]
				rows[r][1] ^= pv[1]
				rows[r][2] ^= pv[2]
				rows[r][3] ^= pv[3]
			}
		}
	}
	return true
}

// rainMatVec computes M * v over F_2^256 in constant time.
func rainMatVec(m *rainMatrix, v gf256Elem) gf256Elem {
	var out gf256Elem
	for w := 0; w < 4; w++ {
		vw := v[w]
		base := w * 64
		for bit := 0; bit < 64; bit++ {
			mask := -((vw >> uint(bit)) & 1)
			col := m[base+bit]
			out[0] ^= col[0] & mask
			out[1] ^= col[1] & mask
			out[2] ^= col[2] & mask
			out[3] ^= col[3] & mask
		}
	}
	return out
}

// rainContextSalt derives a per-envelope public round-1 constant offset from
// (committeeID, txCtx) to prevent cross-transaction multi-target precomputation.
func rainContextSalt(committeeID [32]byte, txCtx EnvelopeContext) gf256Elem {
	ctxBytes := txCtx.Bytes()
	var out [32]byte
	xof := sha3.NewShake256()
	_, _ = xof.Write([]byte("pqtpke-rain-ctx-v1"))
	_, _ = xof.Write(committeeID[:])
	_, _ = xof.Write(ctxBytes[:])
	_, _ = xof.Read(out[:])
	return gf256FromBytes(out)
}

// rainEvalWitness evaluates keyed 8-round Rain (Even-Mansour SPN over F_{2^256}),
// returning all round inputs x_r, inverses z_r = x_r^{-1}, and the public 32-byte
// key-binding tag y = z_{R-1} ^ seedKey. Returns ok=false if any round hits 0.
func rainEvalWitness(seedKey [32]byte, committeeID [32]byte, txCtx EnvelopeContext) (xs [rainRounds]gf256Elem, zs [rainRounds]gf256Elem, tag [32]byte, ok bool) {
	k := gf256FromBytes(seedKey)
	salt := rainContextSalt(committeeID, txCtx)
	state := gf256Add(gf256Add(k, rainRC[0]), salt)
	for r := 0; r < rainRounds; r++ {
		if gf256IsZero(state) {
			return xs, zs, tag, false
		}
		xs[r] = state
		zs[r] = gf256Inv(state)
		if r < rainRounds-1 {
			state = gf256Add(gf256Add(rainMatVec(&rainMatrices[r], zs[r]), k), rainRC[r+1])
		} else {
			tag = gf256ToBytes(gf256Add(zs[r], k))
		}
	}
	return xs, zs, tag, true
}

// rainEvalTag computes the public 32-byte Rain-8 key-binding tag for seedKey.
func rainEvalTag(seedKey [32]byte, committeeID [32]byte, txCtx EnvelopeContext) ([32]byte, bool) {
	_, _, tag, ok := rainEvalWitness(seedKey, committeeID, txCtx)
	return tag, ok
}

// deriveRainGCMKey domain-separates the actual AES-256-GCM key from the
// MPCitH-shared seedKey so the public Rain-8 tag never touches AES-GCM state.
func deriveRainGCMKey(seedKey [32]byte) [AESKeySize]byte {
	h := sha3.New256()
	h.Write([]byte("pqtpke-gcm-key-v1"))
	h.Write(seedKey[:])
	var out [AESKeySize]byte
	h.Sum(out[:0])
	return out
}
