package pog

import (
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"math/bits"
	"strings"
)

const (
	PogMlDsa65Context = "POG-ML-DSA-65-V1"
	MlDsa65PubKeyLen  = 1952
	MlDsa65SigLen     = 3309

	mldsaQ           = 8380417
	mldsaN           = 256
	mldsaD           = 13
	mldsaTau         = 49
	mldsaGamma1      = 1 << 19 // 524288
	mldsaGamma2      = (mldsaQ - 1) / 32 // 261888
	mldsaTwoGamma2   = 2 * mldsaGamma2   // 523776
	mldsaK           = 6
	mldsaL           = 5
	mldsaBeta        = mldsaTau * 4 // 196
	mldsaOmega       = 55
	mldsaCTildeLen   = 48
	mldsaInv256ModQ  = 8347681
)

// Self-contained FIPS 202 Keccak-f[1600] + SHAKE128 / SHAKE256 so this SDK has
// ZERO external dependencies on Go 1.22+ (no golang.org/x/crypto required).
var keccakRC = [24]uint64{
	0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
	0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
	0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
	0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
	0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
	0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
}

var keccakRot = [24]int{
	1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
	27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
}

var keccakPi = [24]int{
	10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
	15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
}

func keccakF1600(st *[25]uint64) {
	var bc [5]uint64
	for round := 0; round < 24; round++ {
		for i := 0; i < 5; i++ {
			bc[i] = st[i] ^ st[i+5] ^ st[i+10] ^ st[i+15] ^ st[i+20]
		}
		for i := 0; i < 5; i++ {
			t := bc[(i+4)%5] ^ bits.RotateLeft64(bc[(i+1)%5], 1)
			for j := 0; j < 25; j += 5 {
				st[j+i] ^= t
			}
		}
		t := st[1]
		for i := 0; i < 24; i++ {
			j := keccakPi[i]
			bc[0] = st[j]
			st[j] = bits.RotateLeft64(t, keccakRot[i])
			t = bc[0]
		}
		for j := 0; j < 25; j += 5 {
			for i := 0; i < 5; i++ {
				bc[i] = st[j+i]
			}
			for i := 0; i < 5; i++ {
				st[j+i] ^= (^bc[(i+1)%5]) & bc[(i+2)%5]
			}
		}
		st[0] ^= keccakRC[round]
	}
}

func shakeSum(rate int, inputs [][]byte, outLen int) []byte {
	var st [25]uint64
	buf := make([]byte, rate)
	pos := 0
	for _, inp := range inputs {
		for _, b := range inp {
			buf[pos] = b
			pos++
			if pos == rate {
				for i := 0; i < rate/8; i++ {
					st[i] ^= binary.LittleEndian.Uint64(buf[i*8 : (i+1)*8])
				}
				keccakF1600(&st)
				pos = 0
			}
		}
	}
	for i := pos; i < rate; i++ {
		buf[i] = 0
	}
	buf[pos] ^= 0x1f
	buf[rate-1] ^= 0x80
	for i := 0; i < rate/8; i++ {
		st[i] ^= binary.LittleEndian.Uint64(buf[i*8 : (i+1)*8])
	}
	keccakF1600(&st)

	out := make([]byte, outLen)
	written := 0
	for written < outLen {
		for i := 0; i < rate/8; i++ {
			binary.LittleEndian.PutUint64(buf[i*8:(i+1)*8], st[i])
		}
		take := rate
		if outLen-written < take {
			take = outLen - written
		}
		copy(out[written:written+take], buf[:take])
		written += take
		if written < outLen {
			keccakF1600(&st)
		}
	}
	return out
}

func shake128(outLen int, inputs ...[]byte) []byte { return shakeSum(168, inputs, outLen) }
func shake256(outLen int, inputs ...[]byte) []byte { return shakeSum(136, inputs, outLen) }

var mldsaZetas [mldsaN]int64

func init() {
	for i := 0; i < mldsaN; i++ {
		rev := 0
		for b := 0; b < 8; b++ {
			rev = (rev << 1) | ((i >> b) & 1)
		}
		mldsaZetas[i] = mldsaPowModQ(1753, rev)
	}
}

func mldsaModQ(x int64) int64 {
	r := x % mldsaQ
	if r < 0 {
		r += mldsaQ
	}
	return r
}

func mldsaPowModQ(base int64, exp int) int64 {
	res := int64(1)
	b := mldsaModQ(base)
	for exp > 0 {
		if exp&1 == 1 {
			res = (res * b) % mldsaQ
		}
		b = (b * b) % mldsaQ
		exp >>= 1
	}
	return res
}

func mldsaNtt(in [mldsaN]int64) [mldsaN]int64 {
	w := in
	m := 0
	for length := 128; length >= 1; length >>= 1 {
		for start := 0; start < mldsaN; start += 2 * length {
			m++
			z := mldsaZetas[m]
			for j := start; j < start+length; j++ {
				t := (z * w[j+length]) % mldsaQ
				w[j+length] = mldsaModQ(w[j] - t)
				w[j] = mldsaModQ(w[j] + t)
			}
		}
	}
	return w
}

func mldsaInvNtt(in [mldsaN]int64) [mldsaN]int64 {
	w := in
	m := mldsaN
	for length := 1; length < mldsaN; length <<= 1 {
		for start := 0; start < mldsaN; start += 2 * length {
			m--
			z := mldsaModQ(-mldsaZetas[m])
			for j := start; j < start+length; j++ {
				t := w[j]
				w[j] = mldsaModQ(t + w[j+length])
				w[j+length] = (z * mldsaModQ(t-w[j+length])) % mldsaQ
			}
		}
	}
	for j := 0; j < mldsaN; j++ {
		w[j] = (w[j] * mldsaInv256ModQ) % mldsaQ
	}
	return w
}

func mldsaUnpackT1(buf []byte, off int) [mldsaN]int64 {
	var p [mldsaN]int64
	for i := 0; i < 64; i++ {
		b0 := int64(buf[off+5*i])
		b1 := int64(buf[off+5*i+1])
		b2 := int64(buf[off+5*i+2])
		b3 := int64(buf[off+5*i+3])
		b4 := int64(buf[off+5*i+4])
		p[4*i] = (b0 | (b1 << 8)) & 0x3ff
		p[4*i+1] = ((b1 >> 2) | (b2 << 6)) & 0x3ff
		p[4*i+2] = ((b2 >> 4) | (b3 << 4)) & 0x3ff
		p[4*i+3] = ((b3 >> 6) | (b4 << 2)) & 0x3ff
	}
	return p
}

func mldsaUnpackZ(buf []byte, off int) ([mldsaN]int64, int64) {
	var p [mldsaN]int64
	var maxAbs int64
	for i := 0; i < 128; i++ {
		b0 := int64(buf[off+5*i])
		b1 := int64(buf[off+5*i+1])
		b2 := int64(buf[off+5*i+2])
		b3 := int64(buf[off+5*i+3])
		b4 := int64(buf[off+5*i+4])
		t0 := b0 | (b1 << 8) | ((b2 & 0x0f) << 16)
		t1 := (b2 >> 4) | (b3 << 4) | (b4 << 12)
		c0 := mldsaGamma1 - t0
		c1 := mldsaGamma1 - t1
		a0 := c0
		if a0 < 0 {
			a0 = -a0
		}
		a1 := c1
		if a1 < 0 {
			a1 = -a1
		}
		if a0 > maxAbs {
			maxAbs = a0
		}
		if a1 > maxAbs {
			maxAbs = a1
		}
		p[2*i] = mldsaModQ(c0)
		p[2*i+1] = mldsaModQ(c1)
	}
	return p, maxAbs
}

func mldsaUnpackHints(buf []byte, off int) ([mldsaK][mldsaN]uint8, bool) {
	var hints [mldsaK][mldsaN]uint8
	index := 0
	for i := 0; i < mldsaK; i++ {
		limit := int(buf[off+mldsaOmega+i])
		if limit < index || limit > mldsaOmega {
			return hints, false
		}
		first := index
		for index < limit {
			pos := int(buf[off+index])
			if index > first && int(buf[off+index-1]) >= pos {
				return hints, false
			}
			hints[i][pos] = 1
			index++
		}
	}
	for i := index; i < mldsaOmega; i++ {
		if buf[off+i] != 0 {
			return hints, false
		}
	}
	return hints, true
}

func mldsaSampleInBall(cTilde []byte) [mldsaN]int64 {
	stream := shake256(512, cTilde)
	signs := binary.LittleEndian.Uint64(stream[:8])
	var c [mldsaN]int64
	pos := 8
	for i := mldsaN - mldsaTau; i < mldsaN; i++ {
		j := 255
		for {
			j = int(stream[pos])
			pos++
			if j <= i {
				break
			}
		}
		c[i] = c[j]
		if signs&1 == 1 {
			c[j] = mldsaQ - 1
		} else {
			c[j] = 1
		}
		signs >>= 1
	}
	return c
}

func mldsaRejNttPoly(rho []byte, s, r byte) [mldsaN]int64 {
	outLen := 1008
	sr := []byte{s, r}
	for {
		stream := shake128(outLen, rho, sr)
		var p [mldsaN]int64
		j := 0
		for off := 0; off+2 < len(stream) && j < mldsaN; off += 3 {
			z := int64(stream[off]) | (int64(stream[off+1]) << 8) | ((int64(stream[off+2]) & 0x7f) << 16)
			if z < mldsaQ {
				p[j] = z
				j++
			}
		}
		if j == mldsaN {
			return p
		}
		outLen += 504
	}
}

func mldsaUseHint(h uint8, r int64) uint8 {
	rPlus := mldsaModQ(r)
	r0 := rPlus % mldsaTwoGamma2
	if r0 > mldsaGamma2 {
		r0 -= mldsaTwoGamma2
	}
	var r1 int64
	if rPlus-r0 == mldsaQ-1 {
		r1 = 0
		r0--
	} else {
		r1 = (rPlus - r0) / mldsaTwoGamma2
	}
	if h == 1 {
		if r0 > 0 {
			return uint8((r1 + 1) & 15)
		}
		return uint8((r1 - 1) & 15)
	}
	return uint8(r1 & 15)
}

func mldsaEncodeW1(w1 [mldsaK][mldsaN]uint8) []byte {
	out := make([]byte, mldsaK*128)
	off := 0
	for i := 0; i < mldsaK; i++ {
		for j := 0; j < 128; j++ {
			out[off] = (w1[i][2*j] & 0x0f) | ((w1[i][2*j+1] & 0x0f) << 4)
			off++
		}
	}
	return out
}

// VerifyMlDsa65 verifies a NIST FIPS 204 ML-DSA-65 signature with the Proof of Geography
// domain context ("POG-ML-DSA-65-V1") using 100% Go stdlib (zero external dependencies).
func VerifyMlDsa65(publicKeyHex string, message []byte, signatureHex string) bool {
	return VerifyMlDsa65WithContext(publicKeyHex, message, signatureHex, []byte(PogMlDsa65Context))
}

// VerifyMlDsa65WithContext verifies a NIST FIPS 204 ML-DSA-65 signature under an explicit context string.
func VerifyMlDsa65WithContext(publicKeyHex string, message []byte, signatureHex string, context []byte) bool {
	if len(context) > 255 {
		return false
	}
	pk, err1 := hex.DecodeString(strings.TrimSpace(publicKeyHex))
	sig, err2 := hex.DecodeString(strings.TrimSpace(signatureHex))
	if err1 != nil || err2 != nil || len(pk) != MlDsa65PubKeyLen || len(sig) != MlDsa65SigLen {
		return false
	}

	rho := pk[:32]
	var t1 [mldsaK][mldsaN]int64
	for i := 0; i < mldsaK; i++ {
		t1[i] = mldsaUnpackT1(pk, 32+i*320)
	}

	cTilde := sig[:mldsaCTildeLen]
	var zNtt [mldsaL][mldsaN]int64
	for i := 0; i < mldsaL; i++ {
		poly, maxAbs := mldsaUnpackZ(sig, mldsaCTildeLen+i*640)
		if maxAbs >= mldsaGamma1-mldsaBeta {
			return false
		}
		zNtt[i] = mldsaNtt(poly)
	}

	hints, ok := mldsaUnpackHints(sig, mldsaCTildeLen+mldsaL*640)
	if !ok {
		return false
	}

	tr := shake256(64, pk)
	prefix := []byte{0x00, byte(len(context))}
	mu := shake256(64, tr, prefix, context, message)
	cHat := mldsaNtt(mldsaSampleInBall(cTilde))

	var w1 [mldsaK][mldsaN]uint8
	for r := 0; r < mldsaK; r++ {
		var acc [mldsaN]int64
		for s := 0; s < mldsaL; s++ {
			aHat := mldsaRejNttPoly(rho, byte(s), byte(r))
			for j := 0; j < mldsaN; j++ {
				acc[j] = (acc[j] + aHat[j]*zNtt[s][j]) % mldsaQ
			}
		}
		var t1Scaled [mldsaN]int64
		for j := 0; j < mldsaN; j++ {
			t1Scaled[j] = (t1[r][j] << mldsaD) % mldsaQ
		}
		t1Hat := mldsaNtt(t1Scaled)
		for j := 0; j < mldsaN; j++ {
			acc[j] = mldsaModQ(acc[j] - (cHat[j]*t1Hat[j])%mldsaQ)
		}
		wApprox := mldsaInvNtt(acc)
		for j := 0; j < mldsaN; j++ {
			w1[r][j] = mldsaUseHint(hints[r][j], wApprox[j])
		}
	}

	cTildePrime := shake256(mldsaCTildeLen, mu, mldsaEncodeW1(w1))
	return subtle.ConstantTimeCompare(cTilde, cTildePrime) == 1
}
