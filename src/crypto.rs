use std::sync::OnceLock;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use crate::constants::{PROTOCOL_VERSION, TIGERHASHSIZE};

// ===================== Tiger-192 (original 0x01 pad) =====================

static TIGER_SBOXES: OnceLock<[u64; 1024]> = OnceLock::new();

fn tiger_compress(block: &[u64; 8], state: &mut [u64; 3], sboxes: &[u64; 1024]) {
    let mut a = state[0];
    let mut b = state[1];
    let mut c = state[2];

    let mut x = [
        block[0], block[1], block[2], block[3],
        block[4], block[5], block[6], block[7],
    ];

    let (aa, bb, cc) = (a, b, c);
    let sb1 = &sboxes[0..256];
    let sb2 = &sboxes[256..512];
    let sb3 = &sboxes[512..768];
    let sb4 = &sboxes[768..1024];

    for pass_no in 0..3 {
        if pass_no > 0 {
            x[0] = x[0].wrapping_sub(x[7] ^ 0xA5A5_A5A5_A5A5_A5A5);
            x[1] ^= x[0];
            x[2] = x[2].wrapping_add(x[1]);
            x[3] = x[3].wrapping_sub(x[2] ^ ((!x[1]) << 19));
            x[4] ^= x[3];
            x[5] = x[5].wrapping_add(x[4]);
            x[6] = x[6].wrapping_sub(x[5] ^ ((!x[4]) >> 23));
            x[7] ^= x[6];
            x[0] = x[0].wrapping_add(x[7]);
            x[1] = x[1].wrapping_sub(x[0] ^ ((!x[7]) << 19));
            x[2] ^= x[1];
            x[3] = x[3].wrapping_add(x[2]);
            x[4] = x[4].wrapping_sub(x[3] ^ ((!x[2]) >> 23));
            x[5] ^= x[4];
            x[6] = x[6].wrapping_add(x[5]);
            x[7] = x[7].wrapping_sub(x[6] ^ 0x0123_4567_89AB_CDEF);
        }

        let mul: u64 = match pass_no {
            0 => 5,
            1 => 7,
            _ => 9,
        };

        macro_rules! tround {
            ($a:ident, $b:ident, $c:ident, $xi:expr) => {
                $c ^= $xi;
                $a = $a.wrapping_sub(
                    sb1[($c & 0xFF) as usize]
                        ^ sb2[(($c >> 16) & 0xFF) as usize]
                        ^ sb3[(($c >> 32) & 0xFF) as usize]
                        ^ sb4[(($c >> 48) & 0xFF) as usize],
                );
                $b = $b.wrapping_add(
                    sb4[(($c >> 8) & 0xFF) as usize]
                        ^ sb3[(($c >> 24) & 0xFF) as usize]
                        ^ sb2[(($c >> 40) & 0xFF) as usize]
                        ^ sb1[(($c >> 56) & 0xFF) as usize],
                );
                $b = $b.wrapping_mul(mul);
            };
        }

        tround!(a, b, c, x[0]);
        tround!(b, c, a, x[1]);
        tround!(c, a, b, x[2]);
        tround!(a, b, c, x[3]);
        tround!(b, c, a, x[4]);
        tround!(c, a, b, x[5]);
        tround!(a, b, c, x[6]);
        tround!(b, c, a, x[7]);

        let tmp = a;
        a = c;
        c = b;
        b = tmp;
    }

    a ^= aa;
    b = b.wrapping_sub(bb);
    c = c.wrapping_add(cc);

    state[0] = a;
    state[1] = b;
    state[2] = c;
}

fn gen_tiger_sboxes() -> [u64; 1024] {
    const SEED: &[u8; 64] = b"Tiger - A Fast New Hash Function, by Ross Anderson and Eli Biham";
    let mut seed_words = [0u64; 8];
    for i in 0..8 {
        seed_words[i] = u64::from_le_bytes(SEED[i * 8..(i + 1) * 8].try_into().unwrap());
    }

    let mut state = [
        0x0123_4567_89AB_CDEFu64,
        0xFEDC_BA98_7654_3210u64,
        0xF096_A5B4_C3B2_E187u64,
    ];

    let mut sboxes = [0u64; 1024];
    for i in 0..1024 {
        let byte = (i & 0xFF) as u8;
        sboxes[i] = u64::from_le_bytes([byte; 8]);
    }

    let mut abc = 2usize;
    for _pass in 0..5 {
        for i in 0..256 {
            for sb in (0..1024).step_by(256) {
                abc += 1;
                if abc >= 3 {
                    abc = 0;
                    tiger_compress(&seed_words, &mut state, &sboxes);
                }
                let st_bytes = state[abc].to_le_bytes();
                for col in 0..8 {
                    let idx1 = sb + i;
                    let idx2 = sb + (st_bytes[col] as usize);
                    let mut b1 = sboxes[idx1].to_le_bytes();
                    let mut b2 = sboxes[idx2].to_le_bytes();
                    let tmp = b1[col];
                    b1[col] = b2[col];
                    b2[col] = tmp;
                    sboxes[idx1] = u64::from_le_bytes(b1);
                    sboxes[idx2] = u64::from_le_bytes(b2);
                }
            }
        }
    }
    sboxes
}

fn tiger_sboxes() -> &'static [u64; 1024] {
    TIGER_SBOXES.get_or_init(gen_tiger_sboxes)
}

#[derive(Clone)]
pub struct TigerHasher {
    state: [u64; 3],
    buf: [u8; 64],
    buf_len: usize,
    total: u64,
}

impl TigerHasher {
    pub fn new() -> Self {
        let _ = tiger_sboxes();
        Self {
            state: [
                0x0123_4567_89AB_CDEF,
                0xFEDC_BA98_7654_3210,
                0xF096_A5B4_C3B2_E187,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        let sboxes = tiger_sboxes();
        self.total += data.len() as u64;
        while self.buf_len + data.len() >= 64 {
            if self.buf_len > 0 {
                let fill = 64 - self.buf_len;
                self.buf[self.buf_len..64].copy_from_slice(&data[..fill]);
                let mut words = [0u64; 8];
                for i in 0..8 {
                    words[i] = u64::from_le_bytes(self.buf[i * 8..(i + 1) * 8].try_into().unwrap());
                }
                tiger_compress(&words, &mut self.state, sboxes);
                self.buf_len = 0;
                data = &data[fill..];
            } else {
                let mut words = [0u64; 8];
                for i in 0..8 {
                    words[i] = u64::from_le_bytes(data[i * 8..(i + 1) * 8].try_into().unwrap());
                }
                tiger_compress(&words, &mut self.state, sboxes);
                data = &data[64..];
            }
        }
        if !data.is_empty() {
            self.buf[self.buf_len..self.buf_len + data.len()].copy_from_slice(data);
            self.buf_len += data.len();
        }
    }

    pub fn finalize(mut self) -> [u8; TIGERHASHSIZE] {
        let sboxes = tiger_sboxes();
        self.buf[self.buf_len..64].fill(0);
        self.buf[self.buf_len] = 0x01;
        if self.buf_len >= 56 {
            let mut words = [0u64; 8];
            for i in 0..8 {
                words[i] = u64::from_le_bytes(self.buf[i * 8..(i + 1) * 8].try_into().unwrap());
            }
            tiger_compress(&words, &mut self.state, sboxes);
            self.buf.fill(0);
        }
        let bit_len = self.total << 3;
        self.buf[56..64].copy_from_slice(&bit_len.to_le_bytes());
        let mut words = [0u64; 8];
        for i in 0..8 {
            words[i] = u64::from_le_bytes(self.buf[i * 8..(i + 1) * 8].try_into().unwrap());
        }
        tiger_compress(&words, &mut self.state, sboxes);

        let mut out = [0u8; TIGERHASHSIZE];
        out[0..8].copy_from_slice(&self.state[0].to_le_bytes());
        out[8..16].copy_from_slice(&self.state[1].to_le_bytes());
        out[16..24].copy_from_slice(&self.state[2].to_le_bytes());
        out
    }
}

impl Default for TigerHasher {
    fn default() -> Self {
        Self::new()
    }
}

pub fn tiger_hash(data: &[u8]) -> [u8; TIGERHASHSIZE] {
    let mut h = TigerHasher::new();
    h.update(data);
    h.finalize()
}

fn hash_chunk_to_a(h: u64) -> String {
    if h == 0 {
        String::new()
    } else {
        format!("{h:x}")
    }
}

/// Exact match for AC's `genpwdhash(name, pwd, salt)`.
pub fn gen_pwd_hash(name: &str, pwd: &str, salt: i32) -> String {
    let temp = format!("{} {} {} {} {}", pwd, salt, name, pwd, PROTOCOL_VERSION.abs());
    let digest = tiger_hash(temp.as_bytes());
    let c0 = u64::from_le_bytes(digest[0..8].try_into().unwrap());
    let c1 = u64::from_le_bytes(digest[8..16].try_into().unwrap());
    let c2 = u64::from_le_bytes(digest[16..24].try_into().unwrap());
    format!("{} {} {}", hash_chunk_to_a(c0), hash_chunk_to_a(c1), hash_chunk_to_a(c2))
}

// ===================== Ed25519 =====================

#[derive(Clone)]
pub struct ServerKeypair {
    pub signing: SigningKey,
    pub pubkey: [u8; 32],
    pub pubkey_hex: String,
    pub has_custom_key: bool,
}

impl ServerKeypair {
    pub fn from_hex(hex_opt: Option<&str>) -> Self {
        let mut seed = [0u8; 32];
        let mut has_custom = false;
        if let Some(h) = hex_opt {
            if hex_to_bin(&mut seed, h) == 32 {
                has_custom = true;
            } else {
                seed = [0u8; 32];
            }
        }
        let signing = SigningKey::from_bytes(&seed);
        let pubkey = signing.verifying_key().to_bytes();
        let pubkey_hex = bin_to_hex(&pubkey);
        Self {
            signing,
            pubkey,
            pubkey_hex,
            has_custom_key: has_custom,
        }
    }

    pub fn sign(&self, msg: &[u8]) -> [u8; 64] {
        self.signing.sign(msg).to_bytes()
    }
}

pub fn ed25519_verify(pubkey: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
    if (sig[63] & 224) != 0 {
        return false;
    }
    let Ok(vk) = VerifyingKey::from_bytes(pubkey) else {
        return false;
    };
    let sig = Signature::from_bytes(sig);
    vk.verify(msg, &sig).is_ok()
}

// ===================== Hex helpers =====================

pub fn bin_to_hex(data: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(data.len() * 2);
    for &b in data {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

pub fn hex_to_bin(dst: &mut [u8], s: &str) -> usize {
    dst.fill(0);
    let mut digits = 0usize;
    for b in s.bytes() {
        let v = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => break,
        };
        let byte_idx = digits / 2;
        if byte_idx >= dst.len() {
            break;
        }
        if (digits & 1) == 0 {
            dst[byte_idx] = v << 4;
        } else {
            dst[byte_idx] |= v;
        }
        digits += 1;
    }
    digits / 2
}

// ===================== Mersenne Twister MT19937 =====================

pub struct Mt19937 {
    state: [u32; 624],
    index: usize,
}

impl Mt19937 {
    pub fn new(seed: u32) -> Self {
        let mut mt = Self { state: [0u32; 624], index: 624 };
        mt.seed(seed);
        mt
    }

    pub fn seed(&mut self, seed: u32) {
        self.state[0] = seed;
        for i in 1..624 {
            let prev = self.state[i - 1];
            self.state[i] = 1812433253u32
                .wrapping_mul(prev ^ (prev >> 30))
                .wrapping_add(i as u32);
        }
        self.index = 624;
    }

    fn reload(&mut self) {
        for i in 0..624 {
            let y = (self.state[i] & 0x8000_0000) | (self.state[(i + 1) % 624] & 0x7FFF_FFFF);
            let mut val = self.state[(i + 397) % 624] ^ (y >> 1);
            if (y & 1) != 0 {
                val ^= 0x9908_B0DF;
            }
            self.state[i] = val;
        }
        self.index = 0;
    }

    pub fn next_u32(&mut self) -> u32 {
        if self.index >= 624 {
            self.reload();
        }
        let mut y = self.state[self.index];
        self.index += 1;
        y ^= y >> 11;
        y ^= (y << 7) & 0x9D2C_5680;
        y ^= (y << 15) & 0xEFC6_0000;
        y ^= y >> 18;
        y
    }

    pub fn rnd(&mut self, max: i32) -> i32 {
        if max <= 0 {
            0
        } else {
            (self.next_u32() % (max as u32)) as i32
        }
    }
}

/// FNV-1a 32-bit hash (matches C++ `fnv1a`).
pub fn fnv1a_32(data: &[u8]) -> u32 {
    let mut hash: u32 = 2166136261;
    for &b in data {
        hash ^= b as u32;
        hash = hash.wrapping_mul(16777619);
    }
    hash
}
