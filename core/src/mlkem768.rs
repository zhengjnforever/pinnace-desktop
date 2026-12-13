//! Pure-Rust, constant-time NIST FIPS 203 `ML-KEM-768` post-quantum key encapsulation mechanism,
//! including an inline FIPS 202 Keccak-f[1600] sponge (`SHA3-256`, `SHA3-512`, `SHAKE128`, `SHAKE256`).

use rand::RngCore;
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const EK_LEN: usize = 1184;
pub const CT_LEN: usize = 1088;
pub const SS_LEN: usize = 32;
pub const SEED_LEN: usize = 64;

const K: usize = 3;
const N: usize = 256;
const Q: i32 = 3329;
/// `128^-1 mod 3329 = 3303`.
const INV_128: i32 = 3303;
/// `ceil(2^36 / 3329)` — exact constant-time quotient for `num / 3329` across `0..=41_500_000`.
const DIV_Q_MUL: u64 = 20_642_679;
/// `floor(2^32 / 3329)` — constant-time Barrett reduction multiplier for `i32` products.
const BARRETT_MUL: i64 = 1_290_167;

const ZETAS: [i16; 128] = compute_zetas();

const fn bitrev7(mut x: u8) -> u8 {
    let mut r = 0u8;
    let mut i = 0;
    while i < 7 {
        r = (r << 1) | (x & 1);
        x >>= 1;
        i += 1;
    }
    r
}

const fn compute_zetas() -> [i16; 128] {
    let mut out = [0i16; 128];
    let mut k = 0usize;
    while k < 128 {
        let exp = bitrev7(k as u8);
        let mut val = 1i32;
        let mut e = 0u8;
        while e < exp {
            val = (val * 17) % Q;
            e += 1;
        }
        out[k] = val as i16;
        k += 1;
    }
    out
}

#[inline(always)]
fn reduce_q(x: i32) -> i16 {
    let q_est = ((x as i64 * BARRETT_MUL) >> 32) as i32;
    let mut r = x - q_est * Q;
    r += (r >> 31) & Q;
    r -= ((3328 - r) >> 31) & Q;
    r as i16
}

#[inline(always)]
fn div_q_exact(num: u64) -> u16 {
    ((num * DIV_Q_MUL) >> 36) as u16
}

#[derive(Clone, Zeroize)]
struct Poly([i16; N]);

impl Default for Poly {
    fn default() -> Self {
        Self([0i16; N])
    }
}

impl Poly {
    fn ntt(&mut self) {
        let f = &mut self.0;
        let mut i = 1usize;
        let mut len = 128usize;
        while len >= 2 {
            let mut start = 0usize;
            while start < N {
                let zeta = ZETAS[i] as i32;
                i += 1;
                for j in start..(start + len) {
                    let t = reduce_q(zeta * f[j + len] as i32) as i32;
                    let fj = f[j] as i32;
                    f[j + len] = reduce_q(fj - t);
                    f[j] = reduce_q(fj + t);
                }
                start += 2 * len;
            }
            len >>= 1;
        }
    }

    fn inv_ntt(&mut self) {
        let f = &mut self.0;
        let mut i = 127usize;
        let mut len = 2usize;
        while len <= 128 {
            let mut start = 0usize;
            while start < N {
                let zeta = ZETAS[i] as i32;
                i = i.wrapping_sub(1);
                for j in start..(start + len) {
                    let t = f[j] as i32;
                    let fjl = f[j + len] as i32;
                    f[j] = reduce_q(t + fjl);
                    f[j + len] = reduce_q(zeta * (fjl - t));
                }
                start += 2 * len;
            }
            len <<= 1;
        }
        for c in f.iter_mut() {
            *c = reduce_q(*c as i32 * INV_128);
        }
    }

    fn add_assign(&mut self, rhs: &Self) {
        for (a, &b) in self.0.iter_mut().zip(rhs.0.iter()) {
            *a = reduce_q(*a as i32 + b as i32);
        }
    }

    fn sub_assign(&mut self, rhs: &Self) {
        for (a, &b) in self.0.iter_mut().zip(rhs.0.iter()) {
            *a = reduce_q(*a as i32 - b as i32);
        }
    }

    fn multiply_ntt(&self, rhs: &Self) -> Self {
        let mut out = Poly::default();
        for i in 0..128 {
            let base_zeta = ZETAS[64 + (i >> 1)] as i32;
            let gamma = if (i & 1) == 0 { base_zeta } else { -base_zeta };
            let a0 = self.0[2 * i] as i32;
            let a1 = self.0[2 * i + 1] as i32;
            let b0 = rhs.0[2 * i] as i32;
            let b1 = rhs.0[2 * i + 1] as i32;
            let a1b1_gamma = reduce_q(reduce_q(a1 * b1) as i32 * gamma) as i32;
            out.0[2 * i] = reduce_q(a0 * b0 + a1b1_gamma);
            out.0[2 * i + 1] = reduce_q(a0 * b1 + a1 * b0);
        }
        out
    }

    /// FIPS 203 Algorithm 7 (`SampleNTT`) from `SHAKE128(rho || [col, row])`.
    fn sample_ntt(rho: &[u8; 32], col: u8, row: u8) -> Self {
        let mut xof = Shake128::new(rho, col, row);
        let mut out = Poly::default();
        let mut j = 0usize;
        let mut buf = [0u8; 168];
        while j < N {
            xof.squeeze_block(&mut buf);
            let mut pos = 0usize;
            while pos + 3 <= buf.len() && j < N {
                let d1 = u16::from(buf[pos]) | (u16::from(buf[pos + 1] & 0x0f) << 8);
                let d2 = (u16::from(buf[pos + 1]) >> 4) | (u16::from(buf[pos + 2]) << 4);
                pos += 3;
                if d1 < Q as u16 {
                    out.0[j] = d1 as i16;
                    j += 1;
                }
                if d2 < Q as u16 && j < N {
                    out.0[j] = d2 as i16;
                    j += 1;
                }
            }
        }
        out
    }

    /// FIPS 203 Algorithm 8 (`SamplePolyCBD_2`) from `PRF_2(sigma, nonce)`.
    fn sample_cbd2(sigma: &[u8; 32], nonce: u8) -> Self {
        let mut prf = [0u8; 128];
        shake256(&[sigma, &[nonce]], &mut prf);
        let mut out = Poly::default();
        for (i, chunk) in prf.as_chunks::<4>().0.iter().enumerate() {
            let t = u32::from_le_bytes(*chunk);
            let d = (t & 0x5555_5555) + ((t >> 1) & 0x5555_5555);
            for j in 0..8 {
                let a = ((d >> (4 * j)) & 0x3) as i32;
                let b = ((d >> (4 * j + 2)) & 0x3) as i32;
                out.0[8 * i + j] = reduce_q(a - b);
            }
        }
        prf.zeroize();
        out
    }

    fn encode_12(&self, dst: &mut [u8]) {
        for i in 0..128 {
            let a = self.0[2 * i] as u16;
            let b = self.0[2 * i + 1] as u16;
            dst[3 * i] = a as u8;
            dst[3 * i + 1] = ((a >> 8) | ((b & 0x0f) << 4)) as u8;
            dst[3 * i + 2] = (b >> 4) as u8;
        }
    }

    /// Decodes 12-bit polynomial coefficients and enforces FIPS 203 modulus check (`< 3329`).
    fn decode_12_checked(src: &[u8]) -> Option<Self> {
        let mut out = Poly::default();
        let mut valid = 1u16;
        for i in 0..128 {
            let b0 = u16::from(src[3 * i]);
            let b1 = u16::from(src[3 * i + 1]);
            let b2 = u16::from(src[3 * i + 2]);
            let a = b0 | ((b1 & 0x0f) << 8);
            let b = (b1 >> 4) | (b2 << 4);
            valid &= u16::from(a < Q as u16) & u16::from(b < Q as u16);
            out.0[2 * i] = a as i16;
            out.0[2 * i + 1] = b as i16;
        }
        if valid == 1 { Some(out) } else { None }
    }

    fn compress_encode_10(&self, dst: &mut [u8]) {
        for i in 0..64 {
            let mut c = [0u16; 4];
            for k in 0..4 {
                let x = self.0[4 * i + k] as u64;
                c[k] = div_q_exact((x << 10) + 1664) & 0x3ff;
            }
            dst[5 * i] = c[0] as u8;
            dst[5 * i + 1] = ((c[0] >> 8) | (c[1] << 2)) as u8;
            dst[5 * i + 2] = ((c[1] >> 6) | (c[2] << 4)) as u8;
            dst[5 * i + 3] = ((c[2] >> 4) | (c[3] << 6)) as u8;
            dst[5 * i + 4] = (c[3] >> 2) as u8;
        }
    }

    fn decode_decompress_10(src: &[u8]) -> Self {
        let mut out = Poly::default();
        for i in 0..64 {
            let b0 = u16::from(src[5 * i]);
            let b1 = u16::from(src[5 * i + 1]);
            let b2 = u16::from(src[5 * i + 2]);
            let b3 = u16::from(src[5 * i + 3]);
            let b4 = u16::from(src[5 * i + 4]);
            let c = [
                (b0 | (b1 << 8)) & 0x3ff,
                ((b1 >> 2) | (b2 << 6)) & 0x3ff,
                ((b2 >> 4) | (b3 << 4)) & 0x3ff,
                ((b3 >> 6) | (b4 << 2)) & 0x3ff,
            ];
            for k in 0..4 {
                out.0[4 * i + k] = (((u32::from(c[k]) * Q as u32) + 512) >> 10) as i16;
            }
        }
        out
    }

    fn compress_encode_4(&self, dst: &mut [u8]) {
        for i in 0..128 {
            let x0 = self.0[2 * i] as u64;
            let x1 = self.0[2 * i + 1] as u64;
            let c0 = (div_q_exact((x0 << 4) + 1664) & 0x0f) as u8;
            let c1 = (div_q_exact((x1 << 4) + 1664) & 0x0f) as u8;
            dst[i] = c0 | (c1 << 4);
        }
    }

    fn decode_decompress_4(src: &[u8]) -> Self {
        let mut out = Poly::default();
        for i in 0..128 {
            let c0 = u32::from(src[i] & 0x0f);
            let c1 = u32::from(src[i] >> 4);
            out.0[2 * i] = (((c0 * Q as u32) + 8) >> 4) as i16;
            out.0[2 * i + 1] = (((c1 * Q as u32) + 8) >> 4) as i16;
        }
        out
    }

    fn from_msg(msg: &[u8; 32]) -> Self {
        let mut out = Poly::default();
        let half_q = ((Q + 1) / 2) as i16; // 1665 = Decompress_1(1)
        for i in 0..32 {
            let byte = msg[i];
            for b in 0..8 {
                let mask = -(((byte >> b) & 1) as i16);
                out.0[8 * i + b] = mask & half_q;
            }
        }
        out
    }

    fn to_msg(&self) -> [u8; 32] {
        let mut msg = [0u8; 32];
        for i in 0..32 {
            let mut byte = 0u8;
            for b in 0..8 {
                let x = self.0[8 * i + b] as u64;
                let bit = (div_q_exact((x << 1) + 1664) & 1) as u8;
                byte |= bit << b;
            }
            msg[i] = byte;
        }
        msg
    }
}

/// Decapsulation key for NIST FIPS 203 `ML-KEM-768`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct DecapsulationKey {
    s_hat: [Poly; K],
    t_hat: [Poly; K],
    ek: [u8; EK_LEN],
    h_ek: [u8; 32],
    z: [u8; 32],
}

impl DecapsulationKey {
    pub fn generate() -> Self {
        let mut seed = [0u8; SEED_LEN];
        rand::rng().fill_bytes(&mut seed);
        let dk = Self::from_seed(&seed);
        seed.zeroize();
        dk
    }

    /// Deterministic FIPS 203 `ML-KEM.KeyGen_internal(d, z)` where `seed = d || z`.
    pub fn from_seed(seed: &[u8; SEED_LEN]) -> Self {
        let d = &seed[0..32];
        let mut z = [0u8; 32];
        z.copy_from_slice(&seed[32..64]);

        let mut g_out = sha3_512(&[d, &[K as u8]]);
        let mut rho = [0u8; 32];
        let mut sigma = [0u8; 32];
        rho.copy_from_slice(&g_out[0..32]);
        sigma.copy_from_slice(&g_out[32..64]);
        g_out.zeroize();

        let mut s_hat: [Poly; K] = Default::default();
        for (i, poly) in s_hat.iter_mut().enumerate() {
            *poly = Poly::sample_cbd2(&sigma, i as u8);
            poly.ntt();
        }

        let mut t_hat: [Poly; K] = Default::default();
        let mut ek = [0u8; EK_LEN];
        for (i, t_i) in t_hat.iter_mut().enumerate() {
            for (j, s_j) in s_hat.iter().enumerate() {
                *t_i = {
                    let mut acc = t_i.clone();
                    acc.add_assign(&Poly::sample_ntt(&rho, j as u8, i as u8).multiply_ntt(s_j));
                    acc
                };
            }
            let mut e_i = Poly::sample_cbd2(&sigma, (K + i) as u8);
            e_i.ntt();
            t_i.add_assign(&e_i);
            e_i.zeroize();
            t_i.encode_12(&mut ek[384 * i..384 * (i + 1)]);
        }
        sigma.zeroize();
        ek[1152..1184].copy_from_slice(&rho);
        let h_ek = sha3_256(&[&ek]);

        Self { s_hat, t_hat, ek, h_ek, z }
    }

    pub fn encapsulation_key(&self) -> &[u8; EK_LEN] {
        &self.ek
    }

    /// Constant-time FIPS 203 `ML-KEM.Decaps(dk, c)` with implicit rejection.
    pub fn decapsulate(&self, ct: &[u8; CT_LEN]) -> [u8; SS_LEN] {
        let mut s_dot_u = Poly::default();
        for i in 0..K {
            let mut u_i = Poly::decode_decompress_10(&ct[320 * i..320 * (i + 1)]);
            u_i.ntt();
            s_dot_u.add_assign(&self.s_hat[i].multiply_ntt(&u_i));
        }
        s_dot_u.inv_ntt();
        let mut v = Poly::decode_decompress_4(&ct[960..1088]);
        v.sub_assign(&s_dot_u);

        let mut m_prime = v.to_msg();
        let mut g_out = sha3_512(&[&m_prime, &self.h_ek]);
        let mut k_prime = [0u8; SS_LEN];
        let mut r_prime = [0u8; 32];
        k_prime.copy_from_slice(&g_out[0..32]);
        r_prime.copy_from_slice(&g_out[32..64]);
        g_out.zeroize();

        let mut k_bar = [0u8; SS_LEN];
        shake256(&[&self.z, ct], &mut k_bar);

        let rho: &[u8; 32] = self.ek[1152..1184].try_into().expect("32B rho");
        let ct_prime = kpke_encrypt(&self.t_hat, rho, &m_prime, &r_prime);
        m_prime.zeroize();
        r_prime.zeroize();

        let matches: Choice = ct.ct_eq(&ct_prime);
        let mut ss = [0u8; SS_LEN];
        for i in 0..SS_LEN {
            ss[i] = u8::conditional_select(&k_bar[i], &k_prime[i], matches);
        }
        k_prime.zeroize();
        k_bar.zeroize();
        ss
    }
}

/// Validates `ek` per FIPS 203 §7.2 and encapsulates a fresh 32-byte shared secret.
pub fn encapsulate(ek: &[u8; EK_LEN]) -> Option<([u8; CT_LEN], [u8; SS_LEN])> {
    let mut m = [0u8; 32];
    rand::rng().fill_bytes(&mut m);
    let res = encapsulate_deterministic(ek, &m);
    m.zeroize();
    res
}

/// Deterministic FIPS 203 `ML-KEM.Encaps_internal(ek, m)`, returning `None` if `ek` fails modulus validation.
pub fn encapsulate_deterministic(ek: &[u8; EK_LEN], m: &[u8; 32]) -> Option<([u8; CT_LEN], [u8; SS_LEN])> {
    let mut t_hat: [Poly; K] = Default::default();
    for i in 0..K {
        t_hat[i] = Poly::decode_12_checked(&ek[384 * i..384 * (i + 1)])?;
    }
    let h_ek = sha3_256(&[ek]);
    let mut g_out = sha3_512(&[m, &h_ek]);
    let mut shared_secret = [0u8; SS_LEN];
    let mut r = [0u8; 32];
    shared_secret.copy_from_slice(&g_out[0..32]);
    r.copy_from_slice(&g_out[32..64]);
    g_out.zeroize();

    let rho: &[u8; 32] = ek[1152..1184].try_into().expect("32B rho");
    let ct = kpke_encrypt(&t_hat, rho, m, &r);
    r.zeroize();
    Some((ct, shared_secret))
}

fn kpke_encrypt(t_hat: &[Poly; K], rho: &[u8; 32], m: &[u8; 32], r: &[u8; 32]) -> [u8; CT_LEN] {
    let mut y_hat: [Poly; K] = Default::default();
    for (i, poly) in y_hat.iter_mut().enumerate() {
        *poly = Poly::sample_cbd2(r, i as u8);
        poly.ntt();
    }

    let mut ct = [0u8; CT_LEN];
    for i in 0..K {
        let mut u_i = Poly::default();
        for (j, y_j) in y_hat.iter().enumerate() {
            // A_hat^T[i, j] = A_hat[j, i] = SampleNTT(XOF(rho, i, j))
            u_i.add_assign(&Poly::sample_ntt(rho, i as u8, j as u8).multiply_ntt(y_j));
        }
        u_i.inv_ntt();
        let mut e1_i = Poly::sample_cbd2(r, (K + i) as u8);
        u_i.add_assign(&e1_i);
        e1_i.zeroize();
        u_i.compress_encode_10(&mut ct[320 * i..320 * (i + 1)]);
    }

    let mut v = Poly::default();
    for i in 0..K {
        v.add_assign(&t_hat[i].multiply_ntt(&y_hat[i]));
    }
    v.inv_ntt();
    let mut e2 = Poly::sample_cbd2(r, (2 * K) as u8);
    v.add_assign(&e2);
    e2.zeroize();
    v.add_assign(&Poly::from_msg(m));
    v.compress_encode_4(&mut ct[960..1088]);

    y_hat.zeroize();
    ct
}

// ============================================================================
// FIPS 202 Keccak-f[1600] (`SHA3-256`, `SHA3-512`, `SHAKE128`, `SHAKE256`)
// ============================================================================

const KECCAK_RC: [u64; 24] = [
    0x0000_0000_0000_0001, 0x0000_0000_0000_8082, 0x8000_0000_0000_808a, 0x8000_0000_8000_8000,
    0x0000_0000_0000_808b, 0x0000_0000_8000_0001, 0x8000_0000_8000_8081, 0x8000_0000_0000_8009,
    0x0000_0000_0000_008a, 0x0000_0000_0000_0088, 0x0000_0000_8000_8009, 0x0000_0000_8000_000a,
    0x0000_0000_8000_808b, 0x8000_0000_0000_008b, 0x8000_0000_0000_8089, 0x8000_0000_0000_8003,
    0x8000_0000_0000_8002, 0x8000_0000_0000_0080, 0x0000_0000_0000_800a, 0x8000_0000_8000_000a,
    0x8000_0000_8000_8081, 0x8000_0000_0000_8080, 0x0000_0000_8000_0001, 0x8000_0000_8000_8008,
];

const KECCAK_RHO: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];

const KECCAK_PI: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

fn keccak_f1600(st: &mut [u64; 25]) {
    for &rc in &KECCAK_RC {
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = st[x] ^ st[x + 5] ^ st[x + 10] ^ st[x + 15] ^ st[x + 20];
        }
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in (0..25).step_by(5) {
                st[y + x] ^= d;
            }
        }
        let mut cur = st[1];
        for i in 0..24 {
            let pi = KECCAK_PI[i];
            let next = st[pi];
            st[pi] = cur.rotate_left(KECCAK_RHO[i]);
            cur = next;
        }
        for y in (0..25).step_by(5) {
            let t = [st[y], st[y + 1], st[y + 2], st[y + 3], st[y + 4]];
            for x in 0..5 {
                st[y + x] = t[x] ^ ((!t[(x + 1) % 5]) & t[(x + 2) % 5]);
            }
        }
        st[0] ^= rc;
    }
}

#[derive(Zeroize)]
struct Sponge {
    state: [u64; 25],
    buf: [u8; 168],
    pos: usize,
    rate: usize,
}

impl Sponge {
    fn new(rate: usize) -> Self {
        Self { state: [0u64; 25], buf: [0u8; 168], pos: 0, rate }
    }

    fn absorb(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            let take = (self.rate - self.pos).min(data.len());
            self.buf[self.pos..self.pos + take].copy_from_slice(&data[..take]);
            self.pos += take;
            data = &data[take..];
            if self.pos == self.rate {
                self.xor_buf();
                keccak_f1600(&mut self.state);
                self.pos = 0;
            }
        }
    }

    fn finalize(&mut self, pad: u8) {
        self.buf[self.pos..self.rate].fill(0);
        self.buf[self.pos] ^= pad;
        self.buf[self.rate - 1] ^= 0x80;
        self.xor_buf();
        self.pos = self.rate;
    }

    fn squeeze(&mut self, mut out: &mut [u8]) {
        while !out.is_empty() {
            if self.pos == self.rate {
                keccak_f1600(&mut self.state);
                for (chunk, word) in self.buf[..self.rate].as_chunks_mut::<8>().0.iter_mut().zip(&self.state) {
                    *chunk = word.to_le_bytes();
                }
                self.pos = 0;
            }
            let take = (self.rate - self.pos).min(out.len());
            out[..take].copy_from_slice(&self.buf[self.pos..self.pos + take]);
            self.pos += take;
            out = &mut out[take..];
        }
    }

    fn xor_buf(&mut self) {
        for (word, chunk) in self.state.iter_mut().zip(self.buf[..self.rate].as_chunks::<8>().0) {
            *word ^= u64::from_le_bytes(*chunk);
        }
    }
}

fn sponge_once(rate: usize, pad: u8, parts: &[&[u8]], out: &mut [u8]) {
    let mut sp = Sponge::new(rate);
    for p in parts {
        sp.absorb(p);
    }
    sp.finalize(pad);
    sp.squeeze(out);
    sp.zeroize();
}

fn sha3_256(parts: &[&[u8]]) -> [u8; 32] {
    let mut out = [0u8; 32];
    sponge_once(136, 0x06, parts, &mut out);
    out
}

fn sha3_512(parts: &[&[u8]]) -> [u8; 64] {
    let mut out = [0u8; 64];
    sponge_once(72, 0x06, parts, &mut out);
    out
}

fn shake256(parts: &[&[u8]], out: &mut [u8]) {
    sponge_once(136, 0x1f, parts, out);
}

struct Shake128(Sponge);

impl Shake128 {
    fn new(rho: &[u8; 32], col: u8, row: u8) -> Self {
        let mut sp = Sponge::new(168);
        sp.absorb(rho);
        sp.absorb(&[col, row]);
        sp.finalize(0x1f);
        Self(sp)
    }

    fn squeeze_block(&mut self, dst: &mut [u8; 168]) {
        self.0.squeeze(dst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn barrett_and_div_q_are_exact() {
        for x in [-11_082_241, -3330, -3329, -3328, -1, 0, 1, 3328, 3329, 3330, 11_082_241] {
            assert_eq!(reduce_q(x), x.rem_euclid(Q) as i16);
        }
        for x in -20_000..=20_000 {
            assert_eq!(reduce_q(x), x.rem_euclid(Q) as i16);
        }
        for x in 0..3329u64 {
            for d in [1u32, 4, 10] {
                let num = (x << d) + 1664;
                assert_eq!(div_q_exact(num), (num / 3329) as u16);
            }
        }
    }

    #[test]
    fn matches_apple_cryptokit_fips203_vector_byte_for_byte() {
        let seed_vec = decode_hex(
            "030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dc\
             e3eaf1f8ff060d141b222930373e454c535a61686f767d848b9299a0a7aeb5bc",
        );
        let seed: [u8; 64] = seed_vec.try_into().unwrap();
        let dk = DecapsulationKey::from_seed(&seed);
        let ek = dk.encapsulation_key();

        let expected_prefix = decode_hex(
            "340c2acb6c603b64c5e3f35421ec97f07b64aa620582f4a86d489be8e554cae8\
             bcf7844706ba0e1aa1547b772e6e678228e01a744180bde6cda895a06f56b37a",
        );
        let expected_suffix = decode_hex("3ee5535a7a0ac43a7f0dc9703d9ed4aba76c6e1224c7cb2eb9891c02469c255b");
        assert_eq!(&ek[..64], expected_prefix.as_slice());
        assert_eq!(&ek[ek.len() - 32..], expected_suffix.as_slice());

        let pub_sha256 = ring::digest::digest(&ring::digest::SHA256, ek);
        assert_eq!(
            pub_sha256.as_ref(),
            decode_hex("206c5fecc20b8f890f6954a9f5cfbfa83bb649cd97efa8df5688f0fd8c8f8b5f").as_slice()
        );

        let cryptokit_ct: [u8; CT_LEN] = decode_hex(
            "e53bac42fa4ca8b1cd2e27e01d75203ee9a8a4a0b9b08f0734b6d38046b2c57a\
             519b550a7af32c42fb0b393dd0587bed11c2b48ed50ef1261102ef737bbb0bb7\
             6e9b9d4c58971819d97c753a7545988236c2083d76318724ca9d067561414366\
             0786b0867fba315d4d5ec704e8cb0aaf4f4a36f2eebf860be36c08ac77b654bc\
             6f46925ad7613700205dc7414df485dfcb7ce643d5a8ecddcd53edf8de00ebc0\
             cb10d8056acebe0a920deaa5e66b7e98d1a276bc3bfe613a12486adc11c7c1fc\
             19baa149e59de5404b3ae9f8bd0e9a461266a44f92d7b16f1bf7b5e4039f665d\
             e851841e774c4dd55e17cbd688e08c11a24367c2b4f71fad13f9448db3fdbca0\
             66029d4f72949c075d6b648db474d7394dbb189d478396949e2dcfab5f46788a\
             564934420dc6faead891ac5d740df555506b50d553720214dc7648d4f5646d41\
             3c0e436578997676f9de6cbe67450c426c8d0356da6b889142da60312f1645f9\
             ce802c7245d9a1bce12943d1b52ef77e22f10239e7632cbef7222bdd30c33401\
             868f14e52a3ac7a39a111537777a22a9c43ed722836c15daa57dcb4948929568\
             4630017414fe96e5a6978b9988f30dfc8bc0346509e5e4cd5dc14cf9c8060c3f\
             0e21dfa2b6c4d51fc5a44e4915d7ea5bb35cc624d2619d17bc150381796e21fd\
             064ce3432c85fabbb14d38a95117e4e50a2004a2ff0e9ae2a7b955b4483e6e57\
             78e5634339311b98eedddbcc943f825df4ae6f3b756080a46b799e051b7b40da\
             099857987d4d2bebdf939e49e1af33686617620a4868ddd68df4cfba778ce48a\
             076ee01aeebe2041a49a2684797fc8157988e499b2d79ff2a3cadb78e447463c\
             e919aad0dc2ea3ec48656a3d956a8823d37d9abe3f9a4c141b189ef1c4ee0764\
             96d53d04bbd5c7b495e7c52bc456ee9458ec7efee9a9b0a56eefb6e8d21a9cb7\
             3aac79bae6aa2da6dc3fadaa1885f8df99a50caece7543fac769df5316582e13\
             1fe2ca97138aea61601f217c342e0c98ffeec1da80b30717eea6a7ce58b26927\
             caf948e73588bb7126c6f007f0c2609936b34baff482ee93cfc84c147c979dcc\
             b5623e2807aad43d58167508ddcb1831cf2886d34b1d40d675ef63ba97178fa0\
             3f0d5cfdcda1d30b540ca03f1df7cdb53d69cc5eabda7dd4a56bae1f2c3525b2\
             408e0274e9112abd12deebb00249d73551e78130cdfc649e219fd4c2c086a5fe\
             6390f4e73a595e956f075e9c7c43fbae72679aecc5a35f028a4deca2adf73aca\
             090590c921eaf81982e0a73e3891b43d9a7b5de04c78e256ec5a83a8018c30b6\
             7457689bde318c6ccdca305193d1f41d695a86c1c8ada02282f7b9447c1f1013\
             e429e83518eb0fbe9ccea7de2d3f0dea253f88da42afe63d157efe4f6fc35c60\
             ee8bcf3c8d8bdcc85061c23735902b6de383ef5fd5b1da7a5660248fdae84a63\
             2ebe2e53df72efe0079488a7e555e305f439baee390902d45b15ae39c88833d3\
             5848532cb7346ccc8188739a58b78f613d64efadea33620cca7152e64b6d8a5c",
        )
        .try_into()
        .unwrap();

        let ss = dk.decapsulate(&cryptokit_ct);
        assert_eq!(
            ss.as_slice(),
            decode_hex("998e6b9e31104e68710592a47ba8d2de418c162b759eb4d50d42b2b6c48d8d66").as_slice()
        );

        let mut tampered = cryptokit_ct;
        tampered[0] ^= 0x01;
        assert_ne!(dk.decapsulate(&tampered), ss);
    }

    #[test]
    fn roundtrip_and_modulus_validation() {
        let dk = DecapsulationKey::generate();
        let (ct, ss1) = encapsulate(dk.encapsulation_key()).unwrap();
        let ss2 = dk.decapsulate(&ct);
        assert_eq!(ss1, ss2);

        let mut bad_ek = *dk.encapsulation_key();
        bad_ek[0] = 0xff;
        bad_ek[1] |= 0x0f;
        assert!(encapsulate(&bad_ek).is_none());
    }
}
