use std::io::{Read, Write};
use flate2::{Compression, read::ZlibDecoder, write::ZlibEncoder};
use crate::constants::*;

/// Reader over an AssaultCube protocol byte buffer (matches C++ `ucharbuf`).
#[derive(Debug, Clone)]
pub struct PacketReader<'a> {
    pub buf: &'a [u8],
    pub pos: usize,
    pub overread: bool,
}

impl<'a> PacketReader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0, overread: false }
    }

    #[inline]
    pub fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    #[inline]
    pub fn overread(&self) -> bool {
        self.overread
    }

    #[inline]
    pub fn force_overread(&mut self) {
        self.pos = self.buf.len();
        self.overread = true;
    }

    #[inline]
    pub fn get_u8(&mut self) -> u8 {
        if self.pos < self.buf.len() {
            let b = self.buf[self.pos];
            self.pos += 1;
            b
        } else {
            self.overread = true;
            0
        }
    }

    pub fn get_bytes(&mut self, len: usize) -> Option<&'a [u8]> {
        if self.pos + len <= self.buf.len() {
            let s = &self.buf[self.pos..self.pos + len];
            self.pos += len;
            Some(s)
        } else {
            self.force_overread();
            None
        }
    }

    /// Cube variable-length signed 32-bit integer (`getint`).
    pub fn get_int(&mut self) -> i32 {
        let c = self.get_u8() as i8 as i32;
        if c == -128 {
            let b0 = self.get_u8() as i32;
            let b1 = (self.get_u8() as i8 as i32) << 8;
            b0 | b1
        } else if c == -127 {
            let b0 = self.get_u8() as u32;
            let b1 = (self.get_u8() as u32) << 8;
            let b2 = (self.get_u8() as u32) << 16;
            let b3 = (self.get_u8() as u32) << 24;
            (b0 | b1 | b2 | b3) as i32
        } else {
            c
        }
    }

    /// Asymmetric small integer (`getaint`).
    pub fn get_aint(&mut self) -> i32 {
        let raw = self.get_u8() as i8 as i32;
        if raw == -128 {
            let b0 = self.get_u8() as i32;
            let b1 = (self.get_u8() as i32) << 8;
            (b0 | b1) - 256
        } else if raw == -127 {
            let b0 = self.get_u8() as u32;
            let b1 = (self.get_u8() as u32) << 8;
            let b2 = (self.get_u8() as u32) << 16;
            let b3 = (self.get_u8() as u32) << 24;
            (b0 | b1 | b2 | b3) as i32
        } else {
            raw + 125
        }
    }

    /// Cube variable-length unsigned 28-bit integer (`getuint`).
    pub fn get_uint(&mut self) -> i32 {
        let mut n = self.get_u8() as i32;
        if (n & 0x80) != 0 {
            n += ((self.get_u8() as i32) << 7) - 0x80;
            if (n & (1 << 14)) != 0 {
                n += ((self.get_u8() as i32) << 14) - (1 << 14);
            }
            if (n & (1 << 21)) != 0 {
                n += ((self.get_u8() as i32) << 21) - (1 << 21);
            }
            if (n & (1 << 28)) != 0 {
                n |= 0xF000_0000u32 as i32;
            }
        }
        n
    }

    pub fn get_float(&mut self) -> f32 {
        if let Some(b) = self.get_bytes(4) {
            f32::from_le_bytes([b[0], b[1], b[2], b[3]])
        } else {
            0.0
        }
    }

    pub fn get_ip4(&mut self) -> u32 {
        let b0 = self.get_u8() as u32;
        let b1 = (self.get_u8() as u32) << 8;
        let b2 = (self.get_u8() as u32) << 16;
        let b3 = (self.get_u8() as u32) << 24;
        b0 | b1 | b2 | b3
    }

    pub fn get_uintn(&mut self, n: usize) -> u64 {
        let mut val: u64 = 0;
        for i in 0..n {
            val |= (self.get_u8() as u64) << (8 * i);
        }
        val
    }

    /// Reads NUL-terminated Cube string (each char encoded with `getint`), matching C++ `getstring`.
    pub fn get_string(&mut self, len: usize) -> String {
        if len == 0 {
            return String::new();
        }
        let mut out = Vec::new();
        let mut count = 0;
        loop {
            if count >= len {
                if !out.is_empty() {
                    out.pop();
                }
                break;
            }
            if self.remaining() == 0 {
                break;
            }
            let c = (self.get_int() & 0xFF) as u8;
            count += 1;
            if c == 0 {
                break;
            }
            out.push(c);
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    /// Reads a zlib-compressed buffer (`getgzbuf`).
    pub fn get_gzbuf(&mut self) -> Option<Vec<u8>> {
        let size = self.get_uint();
        let mut sizegz = self.get_uint();
        if sizegz == 0 {
            sizegz = size;
        }
        if sizegz > 0
            && (sizegz as usize) <= self.remaining()
            && (sizegz as usize) <= MAXGZMSGSIZE
            && size >= 0
            && (size as usize) <= MAXGZMSGSIZE
        {
            let raw = self.get_bytes(sizegz as usize)?;
            if size == sizegz {
                return Some(raw.to_vec());
            } else {
                let mut dec = ZlibDecoder::new(raw);
                let mut out = Vec::with_capacity(size as usize);
                if dec.read_to_end(&mut out).is_ok() && out.len() == size as usize {
                    return Some(out);
                }
                self.force_overread();
                return None;
            }
        }
        self.force_overread();
        None
    }
}

/// Writer for AssaultCube protocol packets (matches C++ `packetbuf` / `vector<uchar>`).
#[derive(Debug, Default, Clone)]
pub struct PacketWriter {
    pub buf: Vec<u8>,
}

impl PacketWriter {
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    pub fn with_capacity(cap: usize) -> Self {
        Self { buf: Vec::with_capacity(cap) }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.buf.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    #[inline]
    pub fn put_u8(&mut self, b: u8) {
        self.buf.push(b);
    }

    #[inline]
    pub fn put_bytes(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }

    /// Cube variable-length signed 32-bit integer (`putint`).
    pub fn put_int(&mut self, n: i32) {
        if n < 128 && n > -127 {
            self.buf.push(n as u8);
        } else if (-0x8000..0x8000).contains(&n) {
            self.buf.push(0x80);
            self.buf.push((n & 0xFF) as u8);
            self.buf.push(((n >> 8) & 0xFF) as u8);
        } else {
            self.buf.push(0x81);
            self.buf.push((n & 0xFF) as u8);
            self.buf.push(((n >> 8) & 0xFF) as u8);
            self.buf.push(((n >> 16) & 0xFF) as u8);
            self.buf.push(((n >> 24) & 0xFF) as u8);
        }
    }

    /// Asymmetric small integer (`putaint`).
    pub fn put_aint(&mut self, n: i32) {
        if (-1..253).contains(&n) {
            self.buf.push((n - 125) as u8);
        } else if (-256..0xFF00).contains(&n) {
            let v = n + 256;
            self.buf.push(0x80);
            self.buf.push((v & 0xFF) as u8);
            self.buf.push(((v >> 8) & 0xFF) as u8);
        } else {
            self.buf.push(0x81);
            self.buf.push((n & 0xFF) as u8);
            self.buf.push(((n >> 8) & 0xFF) as u8);
            self.buf.push(((n >> 16) & 0xFF) as u8);
            self.buf.push(((n >> 24) & 0xFF) as u8);
        }
    }

    /// Cube variable-length unsigned 28-bit integer (`putuint`).
    pub fn put_uint(&mut self, n: i32) {
        if !(0..(1 << 21)).contains(&n) {
            self.buf.push((0x80 | (n & 0x7F)) as u8);
            self.buf.push((0x80 | ((n >> 7) & 0x7F)) as u8);
            self.buf.push((0x80 | ((n >> 14) & 0x7F)) as u8);
            self.buf.push((n >> 21) as u8);
        } else if n < (1 << 7) {
            self.buf.push(n as u8);
        } else if n < (1 << 14) {
            self.buf.push((0x80 | (n & 0x7F)) as u8);
            self.buf.push((n >> 7) as u8);
        } else {
            self.buf.push((0x80 | (n & 0x7F)) as u8);
            self.buf.push((0x80 | ((n >> 7) & 0x7F)) as u8);
            self.buf.push((n >> 14) as u8);
        }
    }

    pub fn put_float(&mut self, f: f32) {
        self.buf.extend_from_slice(&f.to_le_bytes());
    }

    pub fn put_ip4(&mut self, ip: u32) {
        self.buf.push((ip & 0xFF) as u8);
        self.buf.push(((ip >> 8) & 0xFF) as u8);
        self.buf.push(((ip >> 16) & 0xFF) as u8);
        self.buf.push(((ip >> 24) & 0xFF) as u8);
    }

    pub fn put_uintn(&mut self, val: u64, n: usize) {
        for i in 0..n {
            self.buf.push(((val >> (8 * i)) & 0xFF) as u8);
        }
    }

    pub fn put_string(&mut self, s: &str) {
        for &b in s.as_bytes() {
            if b == 0 {
                break;
            }
            self.put_int(b as i8 as i32);
        }
        self.put_int(0);
    }

    pub fn put_gzbuf(&mut self, s: &[u8]) {
        let size = if s.is_empty() || s.len() > MAXGZMSGSIZE { 0 } else { s.len() };
        if size > 0 {
            let mut enc = ZlibEncoder::new(Vec::new(), Compression::best());
            if enc.write_all(s).is_ok() {
                if let Ok(compressed) = enc.finish() {
                    if compressed.len() < size {
                        self.put_uint(size as i32);
                        self.put_uint(compressed.len() as i32);
                        self.put_bytes(&compressed);
                        return;
                    }
                }
            }
        }
        self.put_uint(size as i32);
        self.put_uint(0);
        if size > 0 {
            self.put_bytes(&s[..size]);
        }
    }

    pub fn into_vec(self) -> Vec<u8> {
        self.buf
    }
}

/// LSB-first bit reader (matches C++ `bitbuf<ucharbuf>`).
pub struct BitReader<'a, 'b> {
    q: &'b mut PacketReader<'a>,
    blen: usize,
    cur: u8,
}

impl<'a, 'b> BitReader<'a, 'b> {
    pub fn new(q: &'b mut PacketReader<'a>) -> Self {
        Self { q, blen: 0, cur: 0 }
    }

    pub fn get_bits(&mut self, mut n: usize) -> i32 {
        let mut res: i32 = 0;
        let mut shift: usize = 0;
        while n > 0 {
            if self.blen == 0 {
                self.cur = self.q.get_u8();
            }
            let avail = 8 - self.blen;
            let take = n.min(avail);
            let mask = ((1u32 << take) - 1) as u8;
            let bits = ((self.cur >> self.blen) & mask) as i32;
            res |= bits << shift;
            self.blen = (self.blen + take) & 7;
            shift += take;
            n -= take;
        }
        res
    }

    pub fn rem_bits(&self) -> usize {
        (8 - self.blen) & 7
    }
}

pub fn decode_yaw(r: i32) -> f32 {
    let r = r & ((1 << YAWBITS) - 1);
    (r as f32) / ((1 << YAWBITS) as f32) * 360.0
}

pub fn decode_pitch(mut r: i32) -> f32 {
    const THRES: i32 = (1 << 22) + (1 << 22) / 3;
    r = (r << (24 - PITCHBITS)) - (1 << 23);
    if r > THRES {
        r = r * 4 - THRES * 3;
    } else if r < -THRES {
        r = r * 4 + THRES * 3;
    }
    let p = (r as f32) * MAXPITCH / ((1 << 24) as f32);
    p.clamp(-MAXPITCH, MAXPITCH)
}

pub fn valid_map_name(s: &str) -> bool {
    if s.is_empty() || s.len() > MAXMAPNAMELEN {
        return false;
    }
    let bytes = s.as_bytes();
    if bytes.len() == 3 || bytes.len() == 4 {
        let uc: String = s.chars().take(3).map(|c| c.to_ascii_uppercase()).collect();
        let reserved = ["COM", "LPT", "CON", "PRN", "AUX", "NUL"];
        if let Some(pos) = reserved.iter().position(|&r| r == uc) {
            if pos == 0 || pos == 1 {
                if bytes.len() == 4 && bytes[3].is_ascii_digit() {
                    return false;
                }
            } else {
                return false;
            }
        }
    }
    bytes.iter().all(|&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
}

pub fn behind_path(s: &str) -> &str {
    s.rsplit(|c| c == '/' || c == '\\').next().unwrap_or(s)
}

/// Filters text according to AC `FTXT_*` flags.
pub fn filter_text(src: &str, flags: u32, max_len: usize) -> String {
    if max_len == 0 {
        return String::new();
    }
    let nowhite = (flags & FTXT_NOWHITE) != 0;
    let allowblanks = (flags & FTXT_ALLOWBLANKS) != 0;
    let allownl = (flags & FTXT_ALLOWNL) != 0;
    let allowtab = (flags & FTXT_ALLOWTAB) != 0;
    let mut nocolor = (flags & FTXT_NOCOLOR) != 0;
    let tabtoblank = (flags & FTXT_TABTOBLANK) != 0;
    let fillblanks = (flags & FTXT_FILLBLANKS) != 0;
    let safecs = (flags & FTXT_SAFECS) != 0;
    let leet = (flags & FTXT_LEET) != 0;
    let toupp = (flags & FTXT_TOUPPER) != 0;
    let tolow = (flags & FTXT_TOLOWER) != 0;
    let filename = (flags & FTXT_FILENAME) != 0;
    let allowslash = (flags & FTXT_ALLOWSLASH) != 0;
    let mapname = (flags & FTXT_MAPNAME) != 0;
    let mut cropwhitelead = (flags & FTXT_CROPWHITE_LEAD) != 0;
    let cropwhitetrail = (flags & FTXT_CROPWHITE_TRAIL) != 0;

    if leet || mapname {
        nocolor = true;
    }
    let trans = toupp || tolow || leet || filename || fillblanks;
    let bytes = src.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len().min(max_len));
    let mut lastwhite: Option<usize> = None;
    let mut inside_pointy = false;
    let mut i = 0;

    while i < bytes.len() && out.len() < max_len {
        let mut c = bytes[i] & 0x7F;
        if c == 0 {
            break;
        }
        i += 1;
        let mut pass = false;

        if trans {
            if leet {
                const ORG: &[u8] = b"1374@5$2!*#%80|+";
                const ASC: &[u8] = b"letaassziohzhoit";
                if let Some(pos) = ORG.iter().position(|&x| x == c) {
                    c = ASC[pos];
                }
            }
            if filename {
                if c == b'>' {
                    inside_pointy = false;
                } else if c == b'<' {
                    inside_pointy = true;
                }
                if inside_pointy || c == b'>' {
                    continue;
                }
                const ORG: &[u8] = b"[]{}\\";
                const ASC: &[u8] = b"()()/";
                if let Some(pos) = ORG.iter().position(|&x| x == c) {
                    c = ASC[pos];
                }
            }
            if tolow {
                c = c.to_ascii_lowercase();
            } else if toupp {
                c = c.to_ascii_uppercase();
            }
            if fillblanks && c == b' ' {
                c = b'_';
            }
        }

        if filename
            && !(c.is_ascii_alphanumeric()
                || b"._-()".contains(&c)
                || (allowslash && c == b'/'))
        {
            continue;
        }
        if safecs && b"($)\"".contains(&c) {
            continue;
        }
        if c == b'\t' {
            if tabtoblank {
                c = b' ';
            } else if allowtab {
                pass = true;
            }
        }
        if c == 0x0C {
            // '\f'
            if nocolor {
                if i < bytes.len() && bytes[i] != 0 {
                    i += 1;
                }
                continue;
            }
            pass = true;
        }
        if c == 0x01 {
            if i < bytes.len() && bytes[i] != 0 {
                i += 1;
            }
            continue;
        }
        if mapname
            && !c.is_ascii_alphanumeric()
            && !b"_-.".contains(&c)
            && !(allowslash && (c == b'/' || c == b'\\'))
        {
            continue;
        }
        if is_c_space(c) {
            if cropwhitelead {
                continue;
            }
            if nowhite && !((c == b' ' && allowblanks) || (c == b'\n' && allownl)) && !pass {
                continue;
            }
            if lastwhite.is_none() {
                lastwhite = Some(out.len());
            }
        } else {
            lastwhite = None;
            if !pass && !(0x20..=0x7E).contains(&c) {
                continue;
            }
        }
        cropwhitelead = false;
        out.push(c);
    }

    if cropwhitetrail {
        if let Some(lw) = lastwhite {
            out.truncate(lw);
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[inline]
fn is_c_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | 0x0B | 0x0C | b'\r')
}

/// Decodes AC rich-text escapes (`\f`, `\t`, `\n`, `\_`, `\xHH`, etc.).
pub fn filter_richtext(src: &str, max_len: usize) -> String {
    let bytes = src.as_bytes();
    let mut out = Vec::with_capacity(bytes.len().min(max_len));
    let mut i = 0;
    while i < bytes.len() && out.len() < max_len {
        let mut c = bytes[i] & 0x7F;
        if c == 0 {
            break;
        }
        i += 1;
        if c == b'\\' {
            if i >= bytes.len() {
                break;
            }
            let esc = bytes[i] & 0x7F;
            i += 1;
            match esc {
                0 => break,
                b'f' => c = 0x0C,
                b'i' => c = 0x01,
                b'a' => c = 0x07,
                b't' => c = b'\t',
                b'n' => c = b'\n',
                b'_' => c = b' ',
                b'x' => {
                    let start = i;
                    let mut val: u32 = 0;
                    let mut consumed = 0;
                    while i < bytes.len() {
                        if let Some(d) = (bytes[i] as char).to_digit(16) {
                            val = val.wrapping_mul(16).wrapping_add(d);
                            i += 1;
                            consumed += 1;
                        } else {
                            break;
                        }
                    }
                    if consumed == 0 && start < bytes.len() && is_c_space(bytes[start]) {
                        continue;
                    }
                    c = (val & 0x7F) as u8;
                    if c == 0 {
                        continue;
                    }
                }
                other => {
                    if is_c_space(other) {
                        continue;
                    }
                    if other.is_ascii_digit() {
                        // Parse decimal/octal like strtoul(..., 0)
                        let mut val: u32 = 0;
                        let base = if other == b'0' { 8 } else { 10 };
                        i -= 1;
                        while i < bytes.len() {
                            if let Some(d) = (bytes[i] as char).to_digit(base) {
                                val = val.wrapping_mul(base).wrapping_add(d);
                                i += 1;
                            } else {
                                break;
                            }
                        }
                        c = (val & 0x7F) as u8;
                        if c == 0 {
                            continue;
                        }
                    } else {
                        c = other;
                    }
                }
            }
        }
        out.push(c);
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn escape_string(s: &str, force: bool, noquotes: bool) -> String {
    let force = if noquotes { false } else { force };
    let needs_escape = force
        || s.bytes()
            .any(|b| b"\"/\\;()[] \x0C\t\x07\n\r$".contains(&b));
    if !needs_escape {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len() + 8);
    if !noquotes {
        out.push('"');
    }
    for b in s.bytes() {
        match b {
            b'\n' | b'\r' => out.push_str("\\n"),
            b'\t' => out.push_str("\\t"),
            0x07 => out.push_str("\\a"),
            0x0C => out.push_str("\\f"),
            b'"' => out.push_str("\\\""),
            b'\\' => out.push_str("\\\\"),
            b' ' => out.push_str("\\_"), // dedicated server mode
            other => out.push(other as char),
        }
    }
    if !noquotes {
        out.push('"');
    }
    out
}

pub fn filter_lang(s: &str) -> String {
    if s.len() == 2 {
        let f = filter_text(s, FTXT_TOLOWER, 2);
        let b = f.as_bytes();
        if b.len() == 2 && b[0].is_ascii_lowercase() && b[1].is_ascii_lowercase() {
            return f;
        }
    }
    String::new()
}

pub fn filter_country_code(s: &str) -> [u8; 2] {
    let b = s.as_bytes();
    if b.len() == 2 && b[0].is_ascii_alphabetic() && b[1].is_ascii_alphabetic() {
        [b[0].to_ascii_uppercase(), b[1].to_ascii_uppercase()]
    } else {
        [b'-', b'-']
    }
}

pub const MODE_FULL_NAMES: [&str; 23] = [
    "demo playback",
    "team deathmatch",
    "coopedit",
    "deathmatch",
    "survivor",
    "team survivor",
    "capture the flag",
    "pistol frenzy",
    "bot team deathmatch",
    "bot deathmatch",
    "last swiss standing",
    "one shot, one kill",
    "team one shot, one kill",
    "bot one shot, one kill",
    "hunt the flag",
    "team keep the flag",
    "keep the flag",
    "team pistol frenzy",
    "team last swiss standing",
    "bot pistol frenzy",
    "bot last swiss standing",
    "bot team survivor",
    "bot team one shot, one kill",
];

pub const MODE_ACRONYM_NAMES: [&str; 23] = [
    "DEMO", "TDM", "coop", "DM", "SURV", "TSURV", "CTF", "PF", "BTDM", "BDM", "LSS",
    "OSOK", "TOSOK", "BOSOK", "HTF", "TKTF", "KTF", "TPF", "TLSS", "BPF", "BLSS", "BTSURV", "BTOSOK",
];

pub fn mode_str(n: i32, acronyms: bool) -> &'static str {
    let idx = n + 1;
    if idx >= 0 && (idx as usize) < MODE_FULL_NAMES.len() {
        if acronyms {
            MODE_ACRONYM_NAMES[idx as usize]
        } else {
            MODE_FULL_NAMES[idx as usize]
        }
    } else if acronyms {
        "UNK"
    } else {
        "unknown"
    }
}

pub fn mm_fullname(n: i32) -> &'static str {
    match n {
        MM_OPEN => "open",
        MM_PRIVATE => "private",
        MM_MATCH => "match",
        _ => "unknown",
    }
}

pub fn gmode_parse(list: &str) -> i32 {
    let mut res = 0;
    for part in list.split('|') {
        for i in 0..GMODE_NUM {
            if part.eq_ignore_ascii_case(MODE_ACRONYM_NAMES[i + 1]) {
                res |= 1 << i;
            }
        }
    }
    res
}

pub fn msg_size_lookup(msg: i32) -> i32 {
    match msg {
        SV_SERVINFO => 1,
        SV_WELCOME => 2,
        SV_SOUND | SV_VOICECOM | SV_VOICECOMTEAM | SV_CDIS => 2,
        SV_SUICIDE => 1,
        SV_AKIMBO => 2,
        SV_RELOAD => 3,
        SV_GIBDIED | SV_DIED => 5,
        SV_GIBDAMAGE | SV_DAMAGE => 7,
        SV_HITPUSH | SV_SHOTFX => 6,
        SV_THROWNADE => 8,
        SV_TRYSPAWN => 1,
        SV_SPAWNSTATE => 23,
        SV_SPAWN => 3,
        SV_SPAWNDENY | SV_FORCEDEATH => 2,
        SV_TIMEUP => 3,
        SV_EDITENT => 13,
        SV_ITEMACC | SV_ITEMSPAWN | SV_ITEMPICKUP => 2,
        SV_PING | SV_PONG | SV_CLIENTPING => 2,
        SV_EDITMODE => 2,
        SV_EDITXY => 8,
        SV_EDITARCH => 56,
        SV_EDITD | SV_EDITE => 6,
        SV_NEWMAP => 2,
        SV_RECVMAP => 1,
        SV_WEAPCHANGE | SV_PRIMARYWEAP => 2,
        SV_FLAGACTION => 3,
        SV_FLAGCNT => 3,
        SV_ARENAWIN => 2,
        SV_SERVOPINFO => 3,
        SV_CALLVOTESUC => 1,
        SV_CALLVOTEERR | SV_VOTE | SV_VOTERESULT => 2,
        SV_SETTEAM => 3,
        SV_TEAMDENY | SV_SERVERMODE => 2,
        SV_SPECTCN => 2,
        SV_LISTDEMOS => 1,
        SV_GETDEMO => 2,
        SV_DEMOPLAYBACK => 3,
        SV_MAPIDENT => 3,
        SV_PAUSEMODE => 1,
        SV_GETVITA => 2,
        x if (0..SV_NUM).contains(&x) => 0,
        _ => -1,
    }
}

pub fn is_server_only_msg(msg: i32) -> bool {
    matches!(
        msg,
        SV_SERVINFO
            | SV_SERVINFO_CONTD
            | SV_WELCOME
            | SV_INITCLIENT
            | SV_CDIS
            | SV_GIBDIED
            | SV_DIED
            | SV_GIBDAMAGE
            | SV_DAMAGE
            | SV_HITPUSH
            | SV_SHOTFX
            | SV_SPAWNSTATE
            | SV_FORCEDEATH
            | SV_RESUME
            | SV_DISCSCORES
            | SV_TIMEUP
            | SV_ITEMACC
            | SV_MAPCHANGE
            | SV_ITEMSPAWN
            | SV_PONG
            | SV_SERVMSG
            | SV_SERVMSGVERB
            | SV_ITEMLIST
            | SV_FLAGINFO
            | SV_FLAGMSG
            | SV_FLAGCNT
            | SV_ARENAWIN
            | SV_SERVOPINFO
            | SV_CALLVOTESUC
            | SV_CALLVOTEERR
            | SV_VOTERESULT
            | SV_SETTEAM
            | SV_TEAMDENY
            | SV_SERVERMODE
            | SV_IPLIST
            | SV_SENDDEMOLIST
            | SV_SENDDEMO
            | SV_DEMOPLAYBACK
            | SV_CLIENT
            | SV_DEMOCHECKSUM
            | SV_VITADATA
    )
}

pub fn is_edit_msg(msg: i32) -> bool {
    matches!(
        msg,
        SV_EDITENT | SV_EDITXY | SV_EDITARCH | SV_EDITBLOCK | SV_EDITD | SV_EDITE | SV_NEWMAP
    )
}

pub fn is_last_client_action(msg: i32) -> bool {
    matches!(
        msg,
        SV_TEXT
            | SV_TEAMTEXT
            | SV_TEXTME
            | SV_TEAMTEXTME
            | SV_TEXTPRIVATE
            | SV_VOICECOM
            | SV_VOICECOMTEAM
            | SV_SHOOT
            | SV_EXPLODE
            | SV_SUICIDE
            | SV_RELOAD
            | SV_SPAWN
            | SV_SENDMAP
            | SV_RECVMAP
            | SV_REMOVEMAP
            | SV_WEAPCHANGE
            | SV_PRIMARYWEAP
            | SV_SETADMIN
            | SV_CALLVOTE
            | SV_VOTE
            | SV_LISTDEMOS
            | SV_GETDEMO
            | SV_SWITCHNAME
            | SV_SWITCHSKIN
            | SV_SWITCHTEAM
            | SV_GETVITA
    )
}

pub fn disc_reason_str(reason: i32) -> String {
    const PROT: [&str; 10] = [
        "terminated by enet", "end of packet", "client num", "tag type",
        "duplicate connection", "overflow", "random", "voodoo", "sync", "auth failed",
    ];
    const REFUSED: [&str; 7] = [
        "connection refused", "due to ban", "due to blacklisting", "wrong password",
        "server FULL", "server mastermode is \"private\"", "server overloaded",
    ];
    const REMOVED: [&str; 9] = [
        "removed from server", "failed admin login", "inappropriate nickname",
        "annoyance limit exceeded", "SPAM", "DOS", "ludicrous speed", "fishslapped", "afk",
    ];
    const KICK: [&str; 12] = [
        "kicked", "banned", "kicked by vote", "banned by vote",
        "kicked by server operator", "banned by server operator",
        "auto kicked - teamkilling", "auto banned - teamkilling",
        "auto kicked - friendly fire", "auto banned - friendly fire",
        "auto kick", "auto ban",
    ];

    if (DISC_PROTOCOL..DISC_REFUSED).contains(&reason) {
        let i = (reason - DISC_PROTOCOL) as usize;
        if i < PROT.len() { PROT[i].to_string() } else { format!("network protocol error '{reason}'") }
    } else if (DISC_REFUSED..DISC_REMOVED).contains(&reason) {
        let i = (reason - DISC_REFUSED) as usize;
        if i < REFUSED.len() { REFUSED[i].to_string() } else { format!("connection refused '{reason}'") }
    } else if (DISC_REMOVED..DISC_KICK).contains(&reason) {
        let i = (reason - DISC_REMOVED) as usize;
        if i < REMOVED.len() { REMOVED[i].to_string() } else { format!("removed from server '{reason}'") }
    } else if (DISC_KICK..DISC_UNKNOWN).contains(&reason) {
        let i = (reason - DISC_KICK) as usize;
        if i < KICK.len() { KICK[i].to_string() } else { format!("{} '{}'", if (i & 1) != 0 { "banned" } else { "kicked" }, reason) }
    } else {
        format!("unknown '{reason}'")
    }
}

pub fn ip_to_string(host_order_ip: u32) -> String {
    let b = host_order_ip.to_be_bytes();
    format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3])
}

/// Convert host-order u32 IP to ENet network-order u32 (where lowest byte is first octet on LE).
#[inline]
pub fn host_to_net_ip(host_ip: u32) -> u32 {
    host_ip.swap_bytes()
}
