module inspect

import base.errors

const sha256_k = [
	u32(0x428a2f98),
	0x71374491,
	0xb5c0fbcf,
	0xe9b5dba5,
	0x3956c25b,
	0x59f111f1,
	0x923f82a4,
	0xab1c5ed5,
	0xd807aa98,
	0x12835b01,
	0x243185be,
	0x550c7dc3,
	0x72be5d74,
	0x80deb1fe,
	0x9bdc06a7,
	0xc19bf174,
	0xe49b69c1,
	0xefbe4786,
	0x0fc19dc6,
	0x240ca1cc,
	0x2de92c6f,
	0x4a7484aa,
	0x5cb0a9dc,
	0x76f988da,
	0x983e5152,
	0xa831c66d,
	0xb00327c8,
	0xbf597fc7,
	0xc6e00bf3,
	0xd5a79147,
	0x06ca6351,
	0x14292967,
	0x27b70a85,
	0x2e1b2138,
	0x4d2c6dfc,
	0x53380d13,
	0x650a7354,
	0x766a0abb,
	0x81c2c92e,
	0x92722c85,
	0xa2bfe8a1,
	0xa81a664b,
	0xc24b8b70,
	0xc76c51a3,
	0xd192e819,
	0xd6990624,
	0xf40e3585,
	0x106aa070,
	0x19a4c116,
	0x1e376c08,
	0x2748774c,
	0x34b0bcb5,
	0x391c0cb3,
	0x4ed8aa4a,
	0x5b9cca4f,
	0x682e6ff3,
	0x748f82ee,
	0x78a5636f,
	0x84c87814,
	0x8cc70208,
	0x90befffa,
	0xa4506ceb,
	0xbef9a3f7,
	0xc67178f2,
]!

const hex_lower_digits = '0123456789abcdef'

struct Sha256State {
mut:
	state [8]u32
	block [64]u8
	blen  int
	total u64
}

fn new_sha256_state() Sha256State {
	mut s := Sha256State{}
	s.state[0] = u32(0x6a09e667)
	s.state[1] = u32(0xbb67ae85)
	s.state[2] = u32(0x3c6ef372)
	s.state[3] = u32(0xa54ff53a)
	s.state[4] = u32(0x510e527f)
	s.state[5] = u32(0x9b05688c)
	s.state[6] = u32(0x1f83d9ab)
	s.state[7] = u32(0x5be0cd19)
	return s
}

@[inline]
fn rotr32(x u32, n u32) u32 {
	return (x >> n) | (x << (u32(32) - n))
}

fn (mut s Sha256State) compress_block(blk &u8) {
	mut w := [64]u32{}
	for i in 0 .. 16 {
		off := i * 4
		unsafe {
			w[i] = (u32(blk[off]) << 24) | (u32(blk[off + 1]) << 16) | (u32(blk[off + 2]) << 8) | u32(blk[off + 3])
		}
	}
	for i in 16 .. 64 {
		s0 := rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3)
		s1 := rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10)
		w[i] = w[i - 16] + s0 + w[i - 7] + s1
	}

	mut a := s.state[0]
	mut b := s.state[1]
	mut c := s.state[2]
	mut d := s.state[3]
	mut e := s.state[4]
	mut f := s.state[5]
	mut g := s.state[6]
	mut h := s.state[7]

	for i in 0 .. 64 {
		s1 := rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25)
		ch := (e & f) ^ ((~e) & g)
		temp1 := h + s1 + ch + sha256_k[i] + w[i]
		s0 := rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22)
		maj := (a & b) ^ (a & c) ^ (b & c)
		temp2 := s0 + maj

		h = g
		g = f
		f = e
		e = d + temp1
		d = c
		c = b
		b = a
		a = temp1 + temp2
	}

	s.state[0] += a
	s.state[1] += b
	s.state[2] += c
	s.state[3] += d
	s.state[4] += e
	s.state[5] += f
	s.state[6] += g
	s.state[7] += h
}

fn (mut s Sha256State) update_bytes(data []u8) {
	if data.len == 0 {
		return
	}
	s.total += u64(data.len)
	mut idx := 0
	if s.blen > 0 {
		for idx < data.len && s.blen < 64 {
			s.block[s.blen] = data[idx]
			s.blen++
			idx++
		}
		if s.blen == 64 {
			s.compress_block(&s.block[0])
			s.blen = 0
		}
	}
	for data.len - idx >= 64 {
		s.compress_block(unsafe { &u8(data.data) + idx })
		idx += 64
	}
	for idx < data.len {
		s.block[s.blen] = data[idx]
		s.blen++
		idx++
	}
}

fn (mut s Sha256State) update_str(str string) {
	if str == '' {
		return
	}
	s.total += u64(str.len)
	mut idx := 0
	if s.blen > 0 {
		for idx < str.len && s.blen < 64 {
			s.block[s.blen] = str[idx]
			s.blen++
			idx++
		}
		if s.blen == 64 {
			s.compress_block(&s.block[0])
			s.blen = 0
		}
	}
	for str.len - idx >= 64 {
		s.compress_block(unsafe { &u8(str.str) + idx })
		idx += 64
	}
	for idx < str.len {
		s.block[s.blen] = str[idx]
		s.blen++
		idx++
	}
}

fn (mut s Sha256State) update_u8(b u8) {
	s.total++
	s.block[s.blen] = b
	s.blen++
	if s.blen == 64 {
		s.compress_block(&s.block[0])
		s.blen = 0
	}
}

fn (mut s Sha256State) finalize() Digest {
	bit_len := s.total * u64(8)
	s.block[s.blen] = u8(0x80)
	s.blen++
	if s.blen > 56 {
		for s.blen < 64 {
			s.block[s.blen] = 0
			s.blen++
		}
		s.compress_block(&s.block[0])
		s.blen = 0
	}
	for s.blen < 56 {
		s.block[s.blen] = 0
		s.blen++
	}
	for i in 0 .. 8 {
		s.block[56 + i] = u8((bit_len >> u64(56 - i * 8)) & u64(0xff))
	}
	s.compress_block(&s.block[0])

	return Digest{
		w0:          (u64(s.state[0]) << 32) | u64(s.state[1])
		w1:          (u64(s.state[2]) << 32) | u64(s.state[3])
		w2:          (u64(s.state[4]) << 32) | u64(s.state[5])
		w3:          (u64(s.state[6]) << 32) | u64(s.state[7])
		initialized: true
	}
}

fn hex_nibble(b u8) u8 {
	if b >= `0` && b <= `9` {
		return b - `0`
	}
	if b >= `a` && b <= `f` {
		return b - `a` + 10
	}
	return b - `A` + 10
}

fn parse_u64_hex16(hex string, offset int) u64 {
	mut acc := u64(0)
	for i in 0 .. 16 {
		acc = (acc << 4) | u64(hex_nibble(hex[offset + i]))
	}
	return acc
}

// sha256_bytes computes the FIPS 180-4 SHA-256 digest of data without heap allocation.
pub fn sha256_bytes(data []u8) Digest {
	mut st := new_sha256_state()
	st.update_bytes(data)
	return st.finalize()
}

// digest_from_hex parses a 64-character hexadecimal SHA-256 string fail-closed.
pub fn digest_from_hex(hex string) !Digest {
	if !is_ascii_hex(hex, 64) {
		return errors.new_literal(err_invalid_digest, .invalid_input, 'digest must be 64 ASCII hex chars')
	}
	return Digest{
		w0:          parse_u64_hex16(hex, 0)
		w1:          parse_u64_hex16(hex, 16)
		w2:          parse_u64_hex16(hex, 32)
		w3:          parse_u64_hex16(hex, 48)
		initialized: true
	}
}

// format_hex_into writes 64 lowercase hexadecimal bytes into dst without reallocating.
pub fn (d Digest) format_hex_into(mut dst []u8) !int {
	if !d.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized digest')
	}
	if dst.len < 64 {
		return errors.new_literal(err_buffer_too_small, .invalid_input, 'buffer smaller than 64 bytes')
	}
	for i in 0 .. 32 {
		b := digest_byte(d, i)
		dst[i * 2] = hex_lower_digits[b >> 4]
		dst[i * 2 + 1] = hex_lower_digits[b & 0x0f]
	}
	return 64
}

// hex returns an owned 64-character lowercase hexadecimal digest string (caller frees under -gc none).
pub fn (d Digest) hex() !string {
	if !d.initialized {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized digest')
	}
	mut buf := []u8{len: 64}
	defer {
		unsafe { buf.free() }
	}
	for i in 0 .. 32 {
		b := digest_byte(d, i)
		buf[i * 2] = hex_lower_digits[b >> 4]
		buf[i * 2 + 1] = hex_lower_digits[b & 0x0f]
	}
	return buf.bytestr()
}
