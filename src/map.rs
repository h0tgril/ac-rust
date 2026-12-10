use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use flate2::read::{GzDecoder, ZlibDecoder};
use flate2::write::ZlibEncoder;
use flate2::Compression;
use crate::constants::*;
use crate::crypto::tiger_hash;
use crate::protocol::{filter_text, valid_map_name, PacketReader};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MapOrigin {
    Official,
    ServerMaps,
    Incoming,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct PersistentEntity {
    pub x: i16,
    pub y: i16,
    pub z: i16,
    pub attr1: i16,
    pub ent_type: u8,
    pub attr2: u8,
    pub attr3: u8,
    pub attr4: u8,
    pub attr5: i16,
    pub attr6: i8,
    pub attr7: u8,
}

impl PersistentEntity {
    pub fn transform_type(&mut self, gm: i32) {
        if m_noitemsnade(gm) && self.ent_type == I_CLIPS {
            self.ent_type = I_GRENADE;
        } else if m_pistol(gm) && (self.ent_type == I_AMMO || self.ent_type == I_GRENADE) {
            self.ent_type = I_CLIPS;
        }
    }

    pub fn fits_mode(&self, gm: i32) -> bool {
        !m_noitems(gm)
            && isitem(self.ent_type)
            && !(m_noitemsnade(gm) && self.ent_type != I_GRENADE)
            && !(m_pistol(gm) && self.ent_type == I_AMMO)
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct ServSqr {
    pub sqr_type: u8,
    pub floor: i8,
    pub ceil: i8,
    pub vdelta: u8,
}

#[derive(Debug, Clone, Default)]
pub struct EntityStats {
    pub entcnt: [i32; MAXENTTYPES],
    pub spawns: [i32; 3],
    pub flags: [i32; 2],
    pub flagents: [i32; 2],
    pub pickups: i32,
    pub flagentdistance: i32,
    pub modes_possible: i32,
    pub hasffaspawns: bool,
    pub hasteamspawns: bool,
    pub hasflags: bool,
    pub unknownspawns: i32,
    pub unknownflags: i32,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct MapDims {
    pub x1: i32,
    pub x2: i32,
    pub y1: i32,
    pub y2: i32,
    pub minfloor: i32,
    pub maxceil: i32,
    pub xspan: i32,
    pub yspan: i32,
}

#[derive(Debug, Clone, Copy)]
pub struct ModeConfigValues {
    pub par: [i8; CONFIG_MAXPAR],
}

impl Default for ModeConfigValues {
    fn default() -> Self {
        let mut par = [-1i8; CONFIG_MAXPAR];
        par[0] = 0; // weight
        par[1] = 0; // repeat
        Self { par }
    }
}

impl ModeConfigValues {
    pub fn add(&mut self, other: &Self) {
        self.par[0] = (self.par[0] as i32 + other.par[0] as i32).clamp(-100, 100) as i8;
        self.par[1] = (self.par[1] as i32 + other.par[1] as i32).clamp(-100, 100) as i8;
        for i in 2..CONFIG_MAXPAR {
            if other.par[i] >= 0 {
                self.par[i] = other.par[i];
            }
        }
    }

    pub fn weight(&self) -> i32 { self.par[0] as i32 }
    pub fn repeat(&self) -> i32 { self.par[1] as i32 }
    pub fn time(&self) -> i32 { self.par[2] as i32 }
    pub fn mintime(&self) -> i32 { self.par[3] as i32 }
    pub fn maxtime(&self) -> i32 { self.par[4] as i32 }
    pub fn minplayers(&self) -> i32 { self.par[5] as i32 }
    pub fn maxplayers(&self) -> i32 { self.par[6] as i32 }
    pub fn maxteamsize(&self) -> i32 { self.par[7] as i32 }
    pub fn teamthreshold(&self) -> i32 { self.par[8] as i32 }
    pub fn manual(&self) -> i32 { self.par[9] as i32 }
    pub fn restrict(&self) -> i32 { self.par[10] as i32 }
}

pub const MODE_PAR_KEYWORDS: [&str; CONFIG_MAXPAR] = [
    "weight", "repeat", "time", "mintime", "maxtime",
    "minplayers", "maxplayers", "maxteamsize", "teamthreshold", "manual", "restrict",
];

pub fn parse_config_set(line: &str, out: &mut ModeConfigValues) {
    for tok in line.split_whitespace() {
        if let Some((k, v)) = tok.split_once(':') {
            if let Some(idx) = MODE_PAR_KEYWORDS.iter().position(|&kw| kw.eq_ignore_ascii_case(k)) {
                if let Ok(n) = v.parse::<i32>() {
                    out.par[idx] = n.clamp(-100, 100) as i8;
                }
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct ServerMap {
    pub name: String,
    pub origin: MapOrigin,
    pub cgz_path: PathBuf,
    pub cgz_raw: Vec<u8>,
    pub cfg_raw: Vec<u8>,
    pub cfg_raw_gz: Vec<u8>,
    pub cgz_hash: [u8; TIGERHASHSIZE],
    pub cfg_hash: [u8; TIGERHASHSIZE],
    pub version: i32,
    pub sfactor: i32,
    pub maprevision: i32,
    pub maptitle: String,
    pub entities: Vec<PersistentEntity>,
    pub entstats: EntityStats,
    pub x1: i32,
    pub x2: i32,
    pub y1: i32,
    pub y2: i32,
    pub zmin: i32,
    pub zmax: i32,
    pub layout_gz: Vec<u8>,
    pub layout_len: usize,
    pub hx_modeinfo: Option<[ModeConfigValues; GMODE_NUM]>,
    pub hx_artist: Option<[u8; 32]>,
    pub modes: [ModeConfigValues; GMODE_NUM],
    pub modes_allowed: i32,
    pub modes_auto: i32,
    pub modes_cr: [i32; CR_NUM],
    pub modes_pn: [i32; MAXPLAYERS],
    pub last_played: i32,
    pub mode_last_played: [i32; GMODE_NUM],
}

impl ServerMap {
    pub fn is_ro(&self) -> bool {
        matches!(self.origin, MapOrigin::Official | MapOrigin::ServerMaps)
    }

    pub fn is_official(&self) -> bool {
        self.origin == MapOrigin::Official
    }

    pub fn is_autoplay(&self) -> bool {
        matches!(self.origin, MapOrigin::Official | MapOrigin::ServerMaps)
    }

    pub fn is_distributable(&self) -> bool {
        matches!(self.origin, MapOrigin::ServerMaps | MapOrigin::Incoming)
    }

    pub fn decompress_layout(&self) -> Option<Vec<i8>> {
        if self.layout_gz.is_empty() || self.layout_len == 0 {
            return None;
        }
        let mut dec = ZlibDecoder::new(self.layout_gz.as_slice());
        let mut out = Vec::with_capacity(self.layout_len);
        dec.read_to_end(&mut out).ok()?;
        if out.len() != self.layout_len {
            return None;
        }
        Some(out.into_iter().map(|b| b as i8).collect())
    }
}

fn fix_map_header_size(version: i32, headersize: i32) -> i32 {
    const FULL_HEADER: i32 = 980;
    if version < 4 {
        FULL_HEADER - 64
    } else if version == 7 || version == 8 {
        FULL_HEADER + 128
    } else if version < 10 || headersize < FULL_HEADER {
        FULL_HEADER
    } else {
        headersize
    }
}

fn transform_old_entity_type(version: i32, ent_type: u8) -> u8 {
    if version >= 8 || ent_type as usize >= MAXENTTYPES {
        return ent_type;
    }
    const MAP_V5: [u8; 18] = [
        ENT_NOTUSED, ENT_LIGHT, ENT_PLAYERSTART,
        I_AMMO, I_AMMO, I_AMMO, I_AMMO,
        I_HEALTH, I_HEALTH, I_HELMET, I_ARMOUR, I_AKIMBO,
        ENT_NOTUSED, ENT_NOTUSED, ENT_MAPMODEL, ENT_NOTUSED, ENT_NOTUSED, ENT_NOTUSED,
    ];
    const MAP_V7: [u8; 18] = [
        ENT_NOTUSED, ENT_LIGHT, ENT_PLAYERSTART,
        I_CLIPS, I_AMMO, I_GRENADE, I_HEALTH,
        I_ARMOUR, I_AKIMBO, ENT_MAPMODEL, ENT_CARROT, ENT_LADDER,
        ENT_CTF_FLAG, ENT_SOUND, ENT_CLIP, ENT_PLCLIP, 16, 17,
    ];
    if version <= 5 {
        MAP_V5[ent_type as usize]
    } else {
        MAP_V7[ent_type as usize]
    }
}

fn read_i32_le(b: &[u8], off: usize) -> i32 {
    i32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn read_i16_le(b: &[u8], off: usize) -> i16 {
    i16::from_le_bytes([b[off], b[off + 1]])
}

/// Inspects a raw `.cgz` buffer (gzip or zlib) and extracts `maprevision` if valid.
pub fn peek_map_revision(cgz_data: &[u8]) -> Option<i32> {
    let mut header_bytes = vec![0u8; 980];
    let ok = {
        let mut gz = GzDecoder::new(cgz_data);
        gz.read_exact(&mut header_bytes).is_ok()
    } || {
        let mut zl = ZlibDecoder::new(cgz_data);
        zl.read_exact(&mut header_bytes).is_ok()
    };
    if !ok {
        return None;
    }
    if &header_bytes[0..4] != b"CUBE" && &header_bytes[0..4] != b"ACMP" {
        return None;
    }
    let version = read_i32_le(&header_bytes, 4);
    if version >= 4 {
        Some(read_i32_le(&header_bytes, 924))
    } else {
        Some(0)
    }
}

pub fn load_server_map(name: &str, origin: MapOrigin, cgz_path: &Path) -> Result<ServerMap, String> {
    if !valid_map_name(name) {
        return Err(format!("invalid map name '{name}'"));
    }
    let cgz_raw = fs::read(cgz_path).map_err(|e| format!("cannot read {}: {e}", cgz_path.display()))?;
    if cgz_raw.is_empty() || cgz_raw.len() >= MAXMAPSENDSIZE {
        return Err(format!("map {} size {} out of bounds", name, cgz_raw.len()));
    }

    // Optional matching .cfg
    let cfg_path = cgz_path.with_extension("cfg");
    let (cfg_raw, cfg_raw_gz) = if cfg_path.exists() {
        let raw = fs::read(&cfg_path).map_err(|e| format!("cannot read cfg: {e}"))?;
        if raw.len() > MAXCFGFILESIZE {
            return Err("map cfg too large".into());
        }
        for &b in &raw {
            if b > 0x7F || (b < 0x20 && !matches!(b, b'\t' | b'\n' | 0x0B | 0x0C | b'\r')) {
                return Err("map cfg contains non-ASCII/control bytes".into());
            }
        }
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::best());
        enc.write_all(&raw).map_err(|e| format!("cfg zlib: {e}"))?;
        let gz = enc.finish().map_err(|e| format!("cfg zlib finish: {e}"))?;
        if cgz_raw.len() + gz.len() >= MAXMAPSENDSIZE {
            return Err("combined map + cfg exceeds MAXMAPSENDSIZE".into());
        }
        (raw, gz)
    } else {
        (Vec::new(), Vec::new())
    };

    let cgz_hash = tiger_hash(&cgz_raw);
    let cfg_hash = if cfg_raw.is_empty() { [0u8; TIGERHASHSIZE] } else { tiger_hash(&cfg_raw) };

    // Decompress .cgz (gzip)
    let mut dec = GzDecoder::new(cgz_raw.as_slice());
    let mut raw = Vec::new();
    dec.read_to_end(&mut raw).map_err(|e| format!("gzip error in {name}: {e}"))?;

    const BASE_HEADER: usize = 916;
    const FULL_HEADER: usize = 980;
    if raw.len() < BASE_HEADER {
        return Err("truncated map header".into());
    }
    if &raw[0..4] != b"CUBE" && &raw[0..4] != b"ACMP" {
        return Err("invalid map magic".into());
    }
    let version = read_i32_le(&raw, 4);
    if !(1..=MAPVERSION).contains(&version) {
        return Err(format!("unsupported map version {version}"));
    }
    let raw_headersize = read_i32_le(&raw, 8);
    let headersize = fix_map_header_size(version, raw_headersize) as usize;
    let sfactor = read_i32_le(&raw, 12);
    if !(SMALLEST_FACTOR..=SERVERMAXMAPFACTOR).contains(&sfactor) {
        return Err(format!("invalid sfactor {sfactor}"));
    }
    let numents = read_i32_le(&raw, 16);
    if numents < 0 || numents as usize > MAXENTITIES {
        return Err(format!("invalid numents {numents}"));
    }
    let title_slice = &raw[20..148];
    let title_nul = title_slice.iter().position(|&b| b == 0).unwrap_or(128);
    let maptitle = filter_text(&String::from_utf8_lossy(&title_slice[..title_nul]), FTXT_SERVDESC, 127);

    let (maprevision, mut cursor) = if version >= 4 {
        if raw.len() < FULL_HEADER {
            return Err("truncated v4+ header".into());
        }
        (read_i32_le(&raw, 924), FULL_HEADER)
    } else {
        (0, BASE_HEADER)
    };

    // Header extras
    let mut hx_modeinfo: Option<[ModeConfigValues; GMODE_NUM]> = None;
    let mut hx_artist: Option<[u8; 32]> = None;
    if headersize > cursor {
        let extra_len = (headersize - cursor).min(MAXHEADEREXTRA);
        if cursor + extra_len > raw.len() {
            return Err("truncated header extras".into());
        }
        let extra_slice = &raw[cursor..cursor + extra_len];
        cursor += extra_len;
        if version >= 10 {
            let mut pr = PacketReader::new(extra_slice);
            while pr.remaining() > 0 && !pr.overread() {
                let len = pr.get_uint();
                let flags = pr.get_uint() as u32;
                if pr.overread() || len < 0 || (len as usize) > pr.remaining() {
                    break;
                }
                let rec = pr.get_bytes(len as usize).unwrap();
                let hx_type = flags & HX_TYPEMASK;
                if hx_type == HX_MODEINFO {
                    let mut mr = PacketReader::new(rec);
                    let mut seen = 0i32;
                    let arr = hx_modeinfo.get_or_insert_with(|| [ModeConfigValues::default(); GMODE_NUM]);
                    while mr.remaining() > 0 && !mr.overread() {
                        let mask = mr.get_uint();
                        if mask == 0 || mr.overread() {
                            break;
                        }
                        let line = mr.get_string(MAXTRANS);
                        for i in 0..GMODE_NUM {
                            if (mask & (1 << i)) != 0 && (seen & (1 << i)) == 0 {
                                parse_config_set(&line, &mut arr[i]);
                                seen |= 1 << i;
                            }
                        }
                    }
                } else if hx_type == HX_ARTIST && rec.len() == 32 {
                    let mut pk = [0u8; 32];
                    pk.copy_from_slice(rec);
                    hx_artist = Some(pk);
                }
            }
        }
    }

    // Persistent entities
    let ent_size = if version >= 10 { 16 } else { 12 };
    let ents_bytes = (numents as usize) * ent_size;
    if cursor + ents_bytes > raw.len() {
        return Err("truncated entities".into());
    }
    let mut entities = Vec::with_capacity(numents as usize);
    for _ in 0..numents {
        let b = &raw[cursor..cursor + ent_size];
        cursor += ent_size;
        let x = read_i16_le(b, 0);
        let y = read_i16_le(b, 2);
        let z = read_i16_le(b, 4);
        let mut attr1 = read_i16_le(b, 6);
        let ent_type = transform_old_entity_type(version, b[8]);
        let mut attr2 = b[9];
        let mut attr3 = b[10];
        let mut attr4 = b[11];
        let (attr5, attr6, attr7) = if version >= 10 {
            (read_i16_le(b, 12), b[14] as i8, b[15])
        } else {
            (0, 0, 0)
        };

        if version < 10 && (ent_type as usize) < MAXENTTYPES {
            if ent_type == ENT_CTF_FLAG || ent_type == ENT_MAPMODEL {
                let a = attr1 as i32 + 7;
                attr1 = (a - (a % 15)) as i16;
            }
            if ent_type == ENT_LIGHT && attr1 < 0 {
                attr1 = 0;
            }
            let et = ent_type as usize;
            // attr1
            let sc0 = ENTSCALE[et][0] as i32;
            let wr0 = (ENTWRAPAROUND[et][0] as i32).abs() / sc0;
            let mut v0 = attr1 as i32;
            if wr0 != 0 {
                v0 = ((v0 % wr0) + wr0) % wr0;
            }
            attr1 = (v0 * sc0).clamp(i16::MIN as i32, i16::MAX as i32) as i16;
            // attr2..4
            for (slot, a_ref) in [(1, &mut attr2), (2, &mut attr3), (3, &mut attr4)] {
                let sc = ENTSCALE[et][slot] as i32;
                let wr = (ENTWRAPAROUND[et][slot] as i32).abs() / sc;
                let mut v = *a_ref as i32;
                if wr != 0 {
                    v = ((v % wr) + wr) % wr;
                }
                *a_ref = (v * sc).clamp(0, 255) as u8;
            }
        }

        entities.push(PersistentEntity {
            x, y, z, attr1, ent_type, attr2, attr3, attr4, attr5, attr6, attr7,
        });
    }

    // Entity stats
    let mut entstats = calc_entity_stats(&entities);
    if let Some(ref hx) = hx_modeinfo {
        for i in 0..GMODE_NUM {
            if hx[i].restrict() == 81 {
                entstats.modes_possible &= !(1 << i);
            }
        }
    }

    // RLE world geometry
    let ssize = 1usize << sfactor;
    let layout_len = ssize * ssize;
    let mut world = vec![ServSqr::default(); layout_len];
    let mut idx = 0usize;
    let mut last_idx: Option<usize> = None;

    while idx < layout_len {
        if cursor >= raw.len() {
            return Err("unexpected EOF reading world cubes".into());
        }
        let t = raw[cursor];
        cursor += 1;
        if last_idx.is_none() && t >= MAXTYPE {
            return Err("map file broken at first cube".into());
        }
        match t {
            255 => {
                if cursor >= raw.len() {
                    return Err("EOF in RLE repeat".into());
                }
                let n = raw[cursor] as usize;
                cursor += 1;
                let prev = world[last_idx.ok_or("RLE without previous cube")?];
                if n == 0 || idx + n > layout_len {
                    return Err("invalid RLE count".into());
                }
                for k in 0..n {
                    world[idx + k] = prev;
                }
                last_idx = Some(idx + n - 1);
                idx += n;
            }
            254 => {
                if version > 2 {
                    return Err("tag 254 in v3+ map".into());
                }
                let prev = world[last_idx.ok_or("tag 254 without previous cube")?];
                world[idx] = prev;
                cursor = cursor.saturating_add(2);
                last_idx = Some(idx);
                idx += 1;
            }
            SOLID => {
                // discard wtex (1), read vdelta (1), if v<=2 discard 2
                if cursor + 2 > raw.len() {
                    return Err("EOF in SOLID cube".into());
                }
                let vdelta = raw[cursor + 1];
                cursor += 2;
                if version <= 2 {
                    cursor = cursor.saturating_add(2);
                }
                world[idx] = ServSqr { sqr_type: SOLID, floor: 0, ceil: 0, vdelta };
                last_idx = Some(idx);
                idx += 1;
            }
            253 => {
                return Err("unoptimised map file not allowed on server".into());
            }
            t if t < MAXTYPE => {
                let need = 2 + 3 + (if version <= 2 { 2 } else { 0 }) + 1 + (if version >= 2 { 1 } else { 0 }) + (if version >= 5 { 1 } else { 0 });
                if cursor + need > raw.len() {
                    return Err("EOF in cube data".into());
                }
                let mut floor = raw[cursor] as i8;
                let ceil = raw[cursor + 1] as i8;
                if floor >= ceil {
                    floor = ceil.saturating_sub(1);
                }
                cursor += 2 + 3; // floor, ceil, wtex, ftex, ctex
                if version <= 2 {
                    cursor += 2;
                }
                let vdelta = raw[cursor];
                cursor += 1;
                if version >= 2 {
                    cursor += 1; // utex
                }
                let mut sqr_type = t;
                if version >= 5 {
                    sqr_type |= raw[cursor] & TAGANYCLIP;
                    cursor += 1;
                }
                world[idx] = ServSqr { sqr_type, floor, ceil, vdelta };
                last_idx = Some(idx);
                idx += 1;
            }
            _ => {
                return Err(format!("illegal cube type {t}"));
            }
        }
    }

    // Calc map dims
    let dims = calc_map_dims(&world, ssize)?;

    // Heightfield vdelta merge
    for y in (dims.y1 as usize)..=(dims.y2 as usize) {
        for x in (dims.x1 as usize)..=(dims.x2 as usize) {
            let i = y * ssize + x;
            let base_type = world[i].sqr_type & 0x3F;
            if (base_type == FHF || base_type == CHF) && x + 1 < ssize && y + 1 < ssize {
                let diff = ((world[i].vdelta as i32
                    + world[i + 1].vdelta as i32
                    + world[i + ssize].vdelta as i32
                    + world[i + ssize + 1].vdelta as i32
                    + 15)
                    / 16) as i32;
                if base_type == FHF {
                    world[i].floor = (world[i].floor as i32 - diff).max(-128) as i8;
                } else {
                    world[i].ceil = (world[i].ceil as i32 + diff).min(127) as i8;
                }
            }
        }
    }

    // Player accessibility & playable bounding box
    let mut x1 = ssize as i32;
    let mut x2 = 0i32;
    let mut y1 = ssize as i32;
    let mut y2 = 0i32;
    let mut zmin = 127i32;
    let mut zmax = -128i32;

    for y in 0..ssize {
        for x in 0..ssize {
            let i = y * ssize + x;
            let s = &mut world[i];
            if (s.sqr_type & TAGANYCLIP) != 0 || (s.ceil as i32 - s.floor as i32) < 5 {
                s.sqr_type = SOLID;
            }
            if (s.sqr_type & 0x3F) != SOLID {
                let xi = x as i32;
                let yi = y as i32;
                if xi < x1 { x1 = xi; }
                if xi > x2 { x2 = xi; }
                if yi < y1 { y1 = yi; }
                if yi > y2 { y2 = yi; }
                if (s.floor as i32) < zmin { zmin = s.floor as i32; }
                if (s.ceil as i32) > zmax { zmax = s.ceil as i32; }
            }
        }
    }

    if x2 - x1 < 10 || y2 - y1 < 10 || zmax - zmin < 10 {
        return Err("world layout unplayable".into());
    }
    x1 -= 2;
    y1 -= 2;
    x2 += 2;
    y2 += 2;

    // Compact floorplan
    let mut floorplan = Vec::with_capacity(layout_len);
    for s in &world {
        let b = match s.sqr_type & 0x3F {
            SOLID => 127i8,
            CORNER => zmin.clamp(-128, 127) as i8,
            _ => s.floor,
        };
        floorplan.push(b as u8);
    }
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::best());
    enc.write_all(&floorplan).map_err(|e| format!("floorplan zlib: {e}"))?;
    let layout_gz = enc.finish().map_err(|e| format!("floorplan zlib finish: {e}"))?;

    let mut sm = ServerMap {
        name: name.to_string(),
        origin,
        cgz_path: cgz_path.to_path_buf(),
        cgz_raw,
        cfg_raw,
        cfg_raw_gz,
        cgz_hash,
        cfg_hash,
        version,
        sfactor,
        maprevision,
        maptitle,
        entities,
        entstats,
        x1,
        x2,
        y1,
        y2,
        zmin,
        zmax,
        layout_gz,
        layout_len,
        hx_modeinfo,
        hx_artist,
        modes: [ModeConfigValues::default(); GMODE_NUM],
        modes_allowed: 0,
        modes_auto: 0,
        modes_cr: [0; CR_NUM],
        modes_pn: [0; MAXPLAYERS],
        last_played: -10000,
        mode_last_played: [-10000; GMODE_NUM],
    };
    sm.modes_allowed = sm.entstats.modes_possible & GMMASK_MPNOCOOP;
    sm.modes_auto = if sm.is_autoplay() { sm.modes_allowed } else { 0 };
    for cr in 0..CR_NUM {
        sm.modes_cr[cr] = sm.modes_allowed;
    }
    for pn in 0..MAXPLAYERS {
        sm.modes_pn[pn] = sm.modes_allowed;
    }
    Ok(sm)
}

fn calc_entity_stats(entities: &[PersistentEntity]) -> EntityStats {
    let mut es = EntityStats::default();
    es.flagents = [-1, -1];
    for (idx, e) in entities.iter().enumerate() {
        let t = e.ent_type as usize;
        if t < MAXENTTYPES {
            es.entcnt[t] += 1;
        }
        match e.ent_type {
            ENT_PLAYERSTART => match e.attr2 {
                0 => es.spawns[0] += 1,
                1 => es.spawns[1] += 1,
                100 => es.spawns[2] += 1,
                _ => es.unknownspawns += 1,
            },
            ENT_CTF_FLAG => match e.attr2 {
                0 => {
                    es.flags[0] += 1;
                    es.flagents[0] = idx as i32;
                }
                1 => {
                    es.flags[1] += 1;
                    es.flagents[1] = idx as i32;
                }
                _ => es.unknownflags += 1,
            },
            x if isitem(x) => es.pickups += 1,
            _ => {}
        }
    }
    es.hasffaspawns = es.spawns[2] >= MINSPAWNS;
    es.hasteamspawns = es.spawns[0] >= MINSPAWNS && es.spawns[1] >= MINSPAWNS;
    if es.flags[0] == 1 && es.flags[1] == 1 && es.flagents[0] >= 0 && es.flagents[1] >= 0 {
        let f0 = &entities[es.flagents[0] as usize];
        let f1 = &entities[es.flagents[1] as usize];
        let dx = (f0.x - f1.x) as f32;
        let dy = (f0.y - f1.y) as f32;
        es.flagentdistance = (dx * dx + dy * dy).sqrt() as i32;
        es.hasflags = es.flagentdistance >= MINFLAGDISTANCE;
    }
    es.modes_possible = gmode_possible(es.hasffaspawns, es.hasteamspawns, es.hasflags);
    es
}

fn calc_map_dims(world: &[ServSqr], ssize: usize) -> Result<MapDims, String> {
    let mut d = MapDims {
        x1: ssize as i32,
        x2: 0,
        y1: ssize as i32,
        y2: 0,
        minfloor: 127,
        maxceil: -128,
        xspan: 0,
        yspan: 0,
    };
    let mut found = false;
    for y in 0..ssize {
        for x in 0..ssize {
            let s = &world[y * ssize + x];
            if (s.sqr_type & 0x3F) != SOLID {
                found = true;
                let xi = x as i32;
                let yi = y as i32;
                if xi < d.x1 { d.x1 = xi; }
                if xi > d.x2 { d.x2 = xi; }
                if yi < d.y1 { d.y1 = yi; }
                if yi > d.y2 { d.y2 = yi; }
                if (s.floor as i32) < d.minfloor { d.minfloor = s.floor as i32; }
                if (s.ceil as i32) > d.maxceil { d.maxceil = s.ceil as i32; }
            }
        }
    }
    if !found {
        return Err("map is completely solid".into());
    }
    if d.x1 < MINBORD || d.y1 < MINBORD || d.x2 >= (ssize as i32) - MINBORD || d.y2 >= (ssize as i32) - MINBORD {
        return Err("map violates MINBORD".into());
    }
    d.xspan = d.x2 - d.x1;
    d.yspan = d.y2 - d.y1;
    Ok(d)
}

#[derive(Default)]
pub struct ServerMapStore {
    pub maps: Vec<ServerMap>,
    pub base_dir: PathBuf,
}

impl ServerMapStore {
    pub fn new(base_dir: PathBuf) -> Self {
        Self { maps: Vec::new(), base_dir }
    }

    pub fn scan_all(&mut self) -> (usize, Vec<String>) {
        let dirs = [
            (self.base_dir.join("packages/maps/official"), MapOrigin::Official),
            (self.base_dir.join("packages/maps/servermaps"), MapOrigin::ServerMaps),
            (self.base_dir.join("packages/maps/servermaps/incoming"), MapOrigin::Incoming),
        ];

        let mut loaded = Vec::new();
        let mut errors = Vec::new();

        for (dir, origin) in dirs {
            let Ok(entries) = fs::read_dir(&dir) else { continue; };
            let mut paths: Vec<PathBuf> = entries
                .filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("cgz"))
                .collect();
            paths.sort();

            for path in paths {
                let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else { continue; };
                if loaded.iter().any(|m: &ServerMap| m.name == stem) {
                    continue; // higher-priority directory wins
                }
                match load_server_map(stem, origin, &path) {
                    Ok(sm) => loaded.push(sm),
                    Err(e) => errors.push(format!("{}: {e}", path.display())),
                }
            }
        }
        let count = loaded.len();
        self.maps = loaded;
        (count, errors)
    }

    pub fn get(&self, name: &str) -> Option<&ServerMap> {
        let bare = crate::protocol::behind_path(name);
        self.maps.iter().find(|m| m.name == bare)
    }

    pub fn get_mut(&mut self, name: &str) -> Option<&mut ServerMap> {
        let bare = crate::protocol::behind_path(name);
        self.maps.iter_mut().find(|m| m.name == bare)
    }

    pub fn write_incoming_map(&mut self, name: &str, cgz: &[u8], cfg_raw: &[u8]) -> Result<(), String> {
        if !valid_map_name(name) {
            return Err("invalid map name".into());
        }
        let dir = self.base_dir.join("packages/maps/servermaps/incoming");
        fs::create_dir_all(&dir).map_err(|e| format!("mkdir incoming: {e}"))?;
        let cgz_path = dir.join(format!("{name}.cgz"));
        fs::write(&cgz_path, cgz).map_err(|e| format!("write cgz: {e}"))?;
        let cfg_path = dir.join(format!("{name}.cfg"));
        if !cfg_raw.is_empty() {
            fs::write(&cfg_path, cfg_raw).map_err(|e| format!("write cfg: {e}"))?;
        } else if cfg_path.exists() {
            let _ = fs::remove_file(&cfg_path);
        }
        let sm = load_server_map(name, MapOrigin::Incoming, &cgz_path)?;
        if let Some(pos) = self.maps.iter().position(|m| m.name == name) {
            self.maps[pos] = sm;
        } else {
            self.maps.push(sm);
        }
        Ok(())
    }

    pub fn remove_incoming_map(&mut self, name: &str) -> Result<(), String> {
        let bare = crate::protocol::behind_path(name);
        let pos = self.maps.iter().position(|m| m.name == bare).ok_or("map not found")?;
        if self.maps[pos].is_ro() {
            return Err("map is read-only".into());
        }
        let cgz = self.maps[pos].cgz_path.clone();
        let cfg = cgz.with_extension("cfg");
        let _ = fs::remove_file(&cgz);
        let _ = fs::remove_file(&cfg);
        self.maps.remove(pos);
        Ok(())
    }
}
