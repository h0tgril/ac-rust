use std::collections::HashMap;
use std::fs;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use crate::constants::*;
use crate::crypto::{bin_to_hex, fnv1a_32, gen_pwd_hash, hex_to_bin, Mt19937};
use crate::logging::ACLOG_INFO;
use crate::map::{parse_config_set, ModeConfigValues, ServerMap, MODE_PAR_KEYWORDS};
use crate::protocol::{
    behind_path, escape_string, filter_country_code, filter_richtext, filter_text, gmode_parse,
    ip_to_string,
};

/// Normalizes a config file buffer like AC's `serverconfigfile::load()`:
/// converts `\r`, strips `//` comments, replaces `\t` with `' '`, yields lines.
pub fn load_config_lines(path: &Path) -> Option<(u32, Vec<String>)> {
    let raw = fs::read(path).ok()?;
    let hash = fnv1a_32(&raw);
    let has_nl = raw.contains(&b'\n');
    let mut buf = raw;
    for b in &mut buf {
        if *b == b'\r' {
            *b = if has_nl { b' ' } else { b'\n' };
        }
    }
    // Strip // comments
    let mut i = 0;
    while i + 1 < buf.len() {
        if buf[i] == b'/' && buf[i + 1] == b'/' {
            while i < buf.len() && buf[i] != b'\n' && buf[i] != 0 {
                buf[i] = b' ';
                i += 1;
            }
        } else {
            i += 1;
        }
    }
    for b in &mut buf {
        if *b == b'\t' {
            *b = b' ';
        }
    }
    let text = String::from_utf8_lossy(&buf);
    let lines: Vec<String> = text.split('\n').map(|s| s.to_string()).collect();
    Some((hash, lines))
}

// ===================== CLI Config (`servercommandline` / `scl`) =====================

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub data_dir: PathBuf,
    pub ssk: Option<String>,
    pub masterport: u16,
    pub uprate: u32,
    pub serverport: u16,
    pub ip: String,
    pub master: Option<String>,
    pub logident: String,
    pub loggamestatus: bool,
    pub syslogfacility: i32,
    pub logtimestamp: bool,
    pub filethres: i32,
    pub syslogthres: i32,
    pub logfilepath: String,
    pub parfilepath: String,
    pub vitabasename: String,
    pub maxclients: usize,
    pub kickthreshold: i32,
    pub banthreshold: i32,
    pub afk_limit: i32,
    pub ban_time: i32,
    pub adminpasswd: String,
    pub serverpassword: String,
    pub maxdemos: i32,
    pub demo_interm: bool,
    pub demopath: String,
    pub maprotfile: String,
    pub pwdfile: String,
    pub blfile: String,
    pub geoipfile: String,
    pub nbfile: String,
    pub infopath: String,
    pub motd: String,
    pub motdpath: String,
    pub forbidden: String,
    pub servdesc_full: String,
    pub servdesc_pre: String,
    pub servdesc_suf: String,
    pub voteperm: String,
    pub mapperm: String,
    pub incoming_limit: i64,
    pub verbose: i32,
    pub adminonlymaps: Vec<String>,
    pub run_wizard: bool,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            data_dir: PathBuf::from("."),
            ssk: None,
            masterport: AC_MASTER_PORT,
            uprate: 0,
            serverport: CUBE_DEFAULT_SERVER_PORT,
            ip: String::new(),
            master: None,
            logident: String::new(),
            loggamestatus: true,
            syslogfacility: 6,
            logtimestamp: false,
            filethres: -1,
            syslogthres: -1,
            logfilepath: "logs/".to_string(),
            parfilepath: "config/serverparameters.cfg".to_string(),
            vitabasename: "config/servervita".to_string(),
            maxclients: DEFAULTCLIENTS,
            kickthreshold: -5,
            banthreshold: -6,
            afk_limit: 45_000,
            ban_time: 20 * 60 * 1000,
            adminpasswd: String::new(),
            serverpassword: String::new(),
            maxdemos: -1,
            demo_interm: false,
            demopath: "demos/".to_string(),
            maprotfile: "config/maprot.cfg".to_string(),
            pwdfile: "config/serverpwd.cfg".to_string(),
            blfile: "config/serverblacklist.cfg".to_string(),
            geoipfile: "config/geoip.cfg".to_string(),
            nbfile: "config/nicknameblacklist.cfg".to_string(),
            infopath: "config/serverinfo".to_string(),
            motd: String::new(),
            motdpath: "config/motd".to_string(),
            forbidden: "config/forbidden.cfg".to_string(),
            servdesc_full: String::new(),
            servdesc_pre: String::new(),
            servdesc_suf: String::new(),
            voteperm: String::new(),
            mapperm: String::new(),
            incoming_limit: 10,
            verbose: 0,
            adminonlymaps: Vec::new(),
            run_wizard: false,
        }
    }
}

impl ServerConfig {
    pub fn resolve(&self, rel: &str) -> PathBuf {
        let p = Path::new(rel);
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            self.data_dir.join(p)
        }
    }

    pub fn parse_args(&mut self, args: &[String]) -> Vec<String> {
        let mut warnings = Vec::new();
        for arg in args {
            if arg.starts_with("--wizard") {
                self.run_wizard = true;
                continue;
            }
            if let Some(dir) = arg.strip_prefix("--data-dir=") {
                self.data_dir = PathBuf::from(dir);
                continue;
            }
            if !self.check_arg(arg, 0, &mut warnings) {
                warnings.push(format!("unknown commandline argument \"{arg}\""));
            }
        }
        warnings
    }

    fn check_arg(&mut self, arg: &str, nesting: usize, warnings: &mut Vec<String>) -> bool {
        if arg.starts_with("assaultcube://") {
            return false;
        }
        if let Some(rest) = arg.strip_prefix("--masterport=") {
            let ai: i32 = rest.trim().parse().unwrap_or(0);
            self.masterport = if ai > 0 && ai < 65536 { ai as u16 } else { AC_MASTER_PORT };
            return true;
        }
        if !arg.starts_with('-') || arg.len() < 2 {
            return false;
        }
        let flag = arg.as_bytes()[1] as char;
        let raw_rest = &arg[2..];
        let a = raw_rest.trim_start_matches(' ');
        let ai: i32 = a.parse().unwrap_or_else(|_| {
            // C++ atoi parses leading digits/sign
            let s: String = a
                .chars()
                .enumerate()
                .take_while(|&(i, c)| c.is_ascii_digit() || (i == 0 && (c == '-' || c == '+')))
                .map(|(_, c)| c)
                .collect();
            s.parse().unwrap_or(0)
        });

        match flag {
            'Y' => {
                if a.len() == 64 && a.bytes().all(|b| b == b'A' || b == b'a') {
                    warnings.push("KEY FAILURE: example all-'A' server key rejected".into());
                    self.ssk = None;
                } else if !a.is_empty() {
                    self.ssk = Some(a.to_string());
                }
            }
            'u' => {
                if ai >= 0 {
                    self.uprate = ai as u32;
                }
            }
            'f' => {
                if ai > 0 && ai < 65536 {
                    self.serverport = ai as u16;
                }
            }
            'i' => self.ip = a.to_string(),
            'm' => {
                self.master = Some(if a.is_empty() {
                    AC_MASTER_URI.to_string()
                } else {
                    a.to_string()
                });
            }
            'N' => self.logident = filter_text(a, FTXT_LOGIDENT, MAXSTRLEN),
            'l' => self.loggamestatus = ai != 0,
            'F' => {
                if a.as_bytes().first().map_or(false, u8::is_ascii_digit) && (0..=7).contains(&ai) {
                    self.syslogfacility = ai;
                }
            }
            'T' => self.logtimestamp = true,
            'L' => {
                if let Some(sub) = raw_rest.as_bytes().first().copied() {
                    let val: i32 = raw_rest[1..].trim().parse().unwrap_or(-1);
                    if (0..=5).contains(&val) {
                        if sub == b'F' {
                            self.filethres = val;
                        } else if sub == b'S' {
                            self.syslogthres = val;
                        }
                    }
                }
            }
            'H' => self.logfilepath = a.to_string(),
            'A' => self.parfilepath = a.to_string(),
            'U' => self.vitabasename = a.to_string(),
            'c' => {
                if ai > 0 {
                    self.maxclients = (ai as usize).min(MAXCLIENTS);
                }
            }
            'k' => {
                if raw_rest.starts_with('A') && raw_rest.len() > 1 {
                    let sec: i32 = raw_rest[1..].trim().parse().unwrap_or(0);
                    self.afk_limit = if sec >= 30 { sec * 1000 } else { 0 };
                } else if raw_rest.starts_with('B') && raw_rest.len() > 1 {
                    let min: i32 = raw_rest[1..].trim().parse().unwrap_or(-1);
                    self.ban_time = if min >= 0 { min * 60 * 1000 } else { 0 };
                } else if ai < 0 {
                    self.kickthreshold = ai;
                }
            }
            'y' => {
                if ai < 0 {
                    self.banthreshold = ai;
                }
            }
            'x' => self.adminpasswd = a.to_string(),
            'p' => self.serverpassword = a.to_string(),
            'D' => {
                if raw_rest.starts_with('I') {
                    self.demo_interm = true;
                } else if ai > 0 {
                    self.maxdemos = ai;
                }
            }
            'W' => self.demopath = a.to_string(),
            'r' => self.maprotfile = a.to_string(),
            'X' => self.pwdfile = a.to_string(),
            'B' => self.blfile = a.to_string(),
            'G' => self.geoipfile = a.to_string(),
            'K' => self.nbfile = a.to_string(),
            'I' => self.infopath = a.to_string(),
            'o' => self.motd = filter_richtext(a, MAXSTRLEN),
            'O' => self.motdpath = a.to_string(),
            'g' => self.forbidden = a.to_string(),
            'n' => {
                if let Some(rest) = raw_rest.strip_prefix('1') {
                    let r = filter_richtext(rest.trim_start_matches(' '), MAXSTRLEN);
                    self.servdesc_pre = filter_text(&r, FTXT_SERVDESC, MAXSTRLEN);
                } else if let Some(rest) = raw_rest.strip_prefix('2') {
                    let r = filter_richtext(rest.trim_start_matches(' '), MAXSTRLEN);
                    self.servdesc_suf = filter_text(&r, FTXT_SERVDESC, MAXSTRLEN);
                } else {
                    let r = filter_richtext(a, MAXSTRLEN);
                    self.servdesc_full = filter_text(&r, FTXT_SERVDESC, MAXSTRLEN);
                }
            }
            'P' => self.voteperm.push_str(a),
            'M' => self.mapperm.push_str(a),
            'Z' => {
                if ai >= 0 {
                    self.incoming_limit = ai as i64;
                }
            }
            'V' => self.verbose += 1,
            'C' => {
                if nesting < 3 && !a.is_empty() {
                    let path = self.resolve(a);
                    if let Some((_, lines)) = load_config_lines(&path) {
                        for line in lines {
                            let trimmed = line.trim();
                            if !trimmed.is_empty() && !self.check_arg(trimmed, nesting + 1, warnings) {
                                warnings.push(format!("unknown argument in {a}: \"{trimmed}\""));
                            }
                        }
                    } else {
                        warnings.push(format!("could not read commandline file \"{a}\""));
                    }
                }
            }
            'S' => {} // Win32 service only
            _ => return false,
        }
        true
    }
}

// ===================== Server Parameters (`serverparameters.cfg`) =====================

#[derive(Debug, Clone)]
pub struct ServerParameters {
    pub auth_verify_ip: i32,
    pub mandatory_auth: i32,
    pub vitamaxage: i32,
    pub gamepenalty_cutoff: i32,
    pub gamepenalty_random: i32,
    pub mappenalty_cutoff: i32,
    pub mappenalty_weight: i32,
    pub modepenalty_weight: i32,
    pub use_hx_modeinfo: String,
    pub demo_max_number: i32,
    pub demo_save: i32,
    pub demo_path: String,
    pub demo_filenameformat: String,
    pub demo_timestampformat: String,
    pub demo_debug: i32,
    pub dumpmaprot: i32,
    pub dumpparameters: i32,
    pub dumpsuggestions: i32,
    pub logthreshold_console: i32,
    pub logthreshold_syslog: i32,
    pub logthreshold_file: i32,
    pub file_hash: u32,
}

impl Default for ServerParameters {
    fn default() -> Self {
        Self {
            auth_verify_ip: 0,
            mandatory_auth: 1,
            vitamaxage: 12,
            gamepenalty_cutoff: 60,
            gamepenalty_random: 1,
            mappenalty_cutoff: 60,
            mappenalty_weight: 100,
            modepenalty_weight: 50,
            use_hx_modeinfo: "weight|time|mintime|maxtime|minplayers|maxplayers|maxteamsize|teamthreshold".to_string(),
            demo_max_number: 7,
            demo_save: 1,
            demo_path: "demos/".to_string(),
            demo_filenameformat: "%w_%h_%n_%Mmin_%G".to_string(),
            demo_timestampformat: "%Y%m%d_%H%M".to_string(),
            demo_debug: 1,
            dumpmaprot: 1,
            dumpparameters: 0,
            dumpsuggestions: 1,
            logthreshold_console: ACLOG_INFO,
            logthreshold_syslog: 5,
            logthreshold_file: ACLOG_INFO,
            file_hash: 0,
        }
    }
}

fn parse_bool_int(v: &str) -> Option<i32> {
    if v.eq_ignore_ascii_case("disabled") {
        Some(0)
    } else if v.eq_ignore_ascii_case("enabled") {
        Some(1)
    } else {
        v.parse::<i32>().ok()
    }
}

fn parse_log_level(v: &str) -> Option<i32> {
    match v.to_ascii_lowercase().as_str() {
        "debug" => Some(0),
        "verbose" => Some(1),
        "info" => Some(2),
        "warning" => Some(3),
        "error" => Some(4),
        "disabled" => Some(5),
        _ => v.parse::<i32>().ok(),
    }
}

impl ServerParameters {
    pub fn apply_cli_overrides(&mut self, scl: &ServerConfig) {
        if scl.maxdemos > 0 {
            self.demo_max_number = scl.maxdemos.clamp(5, 23);
        }
        if !scl.demopath.is_empty() {
            self.demo_path = filter_text(&scl.demopath, FTXT_DEMONAME, 63);
        }
        if scl.verbose >= 2 {
            self.logthreshold_console = 0;
        } else if scl.verbose == 1 {
            self.logthreshold_console = 1;
        }
        if (0..=5).contains(&scl.filethres) {
            self.logthreshold_file = scl.filethres;
        }
        if (0..=5).contains(&scl.syslogthres) {
            self.logthreshold_syslog = scl.syslogthres;
        }
    }

    pub fn load_file(&mut self, path: &Path) -> bool {
        let Some((hash, lines)) = load_config_lines(path) else { return false; };
        if hash == self.file_hash {
            return false;
        }
        self.file_hash = hash;
        for line in lines {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let first = trimmed.split_whitespace().next().unwrap_or("");
            if let Some((k, rest)) = first.split_once("::") {
                let decoded = filter_richtext(rest, 256);
                self.set(k, &decoded);
            } else if let Some((k, rest)) = first.split_once(':') {
                self.set(k, rest);
            }
        }
        true
    }

    pub fn set(&mut self, key: &str, val: &str) -> bool {
        match key.to_ascii_lowercase().as_str() {
            "auth_verify_ip" => if let Some(v) = parse_bool_int(val) { self.auth_verify_ip = v.clamp(0, 1); true } else { false },
            "mandatory_auth" => if let Some(v) = parse_bool_int(val) { self.mandatory_auth = v.clamp(0, 1); true } else { false },
            "vitamaxage" => if let Ok(v) = val.parse::<i32>() { self.vitamaxage = v.clamp(3, 120); true } else { false },
            "gamepenalty_cutoff" => if let Ok(v) = val.parse::<i32>() { self.gamepenalty_cutoff = v.clamp(30, 120); true } else { false },
            "gamepenalty_random" => if let Ok(v) = val.parse::<i32>() { self.gamepenalty_random = v.clamp(1, 60); true } else { false },
            "mappenalty_cutoff" => if let Ok(v) = val.parse::<i32>() { self.mappenalty_cutoff = v.clamp(45, 240); true } else { false },
            "mappenalty_weight" => if let Ok(v) = val.parse::<i32>() { self.mappenalty_weight = v.clamp(0, 200); true } else { false },
            "modepenalty_weight" => if let Ok(v) = val.parse::<i32>() { self.modepenalty_weight = v.clamp(-100, 100); true } else { false },
            "use_hx_modeinfo" => { self.use_hx_modeinfo = filter_text(val, FTXT_MAPROT, 159); true }
            "demo_max_number" => if let Ok(v) = val.parse::<i32>() { self.demo_max_number = v.clamp(5, 23); true } else { false },
            "demo_save" => if let Some(v) = parse_bool_int(val) { self.demo_save = v.clamp(0, 1); true } else { false },
            "demo_path" => { self.demo_path = filter_text(val, FTXT_DEMONAME, 63); true }
            "demo_filenameformat" => { self.demo_filenameformat = filter_text(val, FTXT_FORMATSTRING, 63); true }
            "demo_timestampformat" => { self.demo_timestampformat = filter_text(val, FTXT_FORMATSTRING, 23); true }
            "demo_debug" => if let Some(v) = parse_bool_int(val) { self.demo_debug = v.clamp(0, 1); true } else { false },
            "dumpmaprot" => if let Some(v) = parse_bool_int(val) { self.dumpmaprot = v.clamp(0, 1); true } else { false },
            "dumpparameters" => if let Some(v) = parse_bool_int(val) { self.dumpparameters = v.clamp(0, 1); true } else { false },
            "dumpsuggestions" => if let Some(v) = parse_bool_int(val) { self.dumpsuggestions = v.clamp(0, 1); true } else { false },
            "logthreshold_console" => if let Some(v) = parse_log_level(val) { self.logthreshold_console = v.clamp(0, 5); true } else { false },
            "logthreshold_syslog" => if let Some(v) = parse_log_level(val) { self.logthreshold_syslog = v.clamp(0, 5); true } else { false },
            "logthreshold_file" => if let Some(v) = parse_log_level(val) { self.logthreshold_file = v.clamp(0, 5); true } else { false },
            _ => false,
        }
    }

    pub fn get(&self, key: &str) -> Option<String> {
        Some(match key.to_ascii_lowercase().as_str() {
            "auth_verify_ip" => self.auth_verify_ip.to_string(),
            "mandatory_auth" => self.mandatory_auth.to_string(),
            "vitamaxage" => self.vitamaxage.to_string(),
            "gamepenalty_cutoff" => self.gamepenalty_cutoff.to_string(),
            "gamepenalty_random" => self.gamepenalty_random.to_string(),
            "mappenalty_cutoff" => self.mappenalty_cutoff.to_string(),
            "mappenalty_weight" => self.mappenalty_weight.to_string(),
            "modepenalty_weight" => self.modepenalty_weight.to_string(),
            "use_hx_modeinfo" => self.use_hx_modeinfo.clone(),
            "demo_max_number" => self.demo_max_number.to_string(),
            "demo_save" => self.demo_save.to_string(),
            "demo_path" => self.demo_path.clone(),
            "demo_filenameformat" => self.demo_filenameformat.clone(),
            "demo_timestampformat" => self.demo_timestampformat.clone(),
            "demo_debug" => self.demo_debug.to_string(),
            "dumpmaprot" => self.dumpmaprot.to_string(),
            "dumpparameters" => self.dumpparameters.to_string(),
            "dumpsuggestions" => self.dumpsuggestions.to_string(),
            "logthreshold_console" => self.logthreshold_console.to_string(),
            "logthreshold_syslog" => self.logthreshold_syslog.to_string(),
            "logthreshold_file" => self.logthreshold_file.to_string(),
            _ => return None,
        })
    }

    pub fn hx_modeinfo_mask(&self) -> u32 {
        let mut mask = 0u32;
        for part in self.use_hx_modeinfo.split('|') {
            if let Some(idx) = MODE_PAR_KEYWORDS.iter().position(|&k| k.eq_ignore_ascii_case(part)) {
                mask |= 1 << idx;
            }
        }
        mask
    }
}

// ===================== IP Ranges, Blacklist & GeoIP =====================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpRange {
    pub lr: u32, // host byte order
    pub ur: u32, // host byte order
}

/// Parses `a.b.c.d`, `a.b.c.d/m`, or `ip1-ip2` into host-order `(lr, ur)`.
pub fn parse_ip_range(s: &str) -> Option<IpRange> {
    let s = s.trim();
    if let Some((left, right)) = s.split_once('/') {
        let ip = parse_ipv4_host(left.trim())?;
        let m: u32 = right.trim().parse().ok()?;
        if m > 32 {
            return None;
        }
        let bm = if m == 0 { u32::MAX } else if m == 32 { 0 } else { (1u32 << (32 - m)) - 1 };
        Some(IpRange { lr: ip & !bm, ur: ip | bm })
    } else if let Some((left, right)) = s.split_once('-') {
        let lr = parse_ipv4_host(left.trim())?;
        let ur = parse_ipv4_host(right.trim())?;
        if lr <= ur {
            Some(IpRange { lr, ur })
        } else {
            None
        }
    } else {
        let ip = parse_ipv4_host(s)?;
        Some(IpRange { lr: ip, ur: ip })
    }
}

fn parse_ipv4_host(s: &str) -> Option<u32> {
    if let Ok(addr) = s.parse::<Ipv4Addr>() {
        return Some(u32::from(addr));
    }
    if let Ok(n) = s.parse::<u32>() {
        if n > 0x00FF_FFFF {
            return Some(n);
        }
    }
    None
}

#[derive(Default)]
pub struct IpBlacklist {
    pub ranges: Vec<IpRange>,
    pub file_hash: u32,
}

impl IpBlacklist {
    pub fn load_file(&mut self, path: &Path) {
        let Some((hash, lines)) = load_config_lines(path) else { return; };
        if hash == self.file_hash {
            return;
        }
        self.file_hash = hash;
        let mut parsed = Vec::new();
        for line in lines {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(r) = parse_ip_range(trimmed) {
                parsed.push(r);
            }
        }
        parsed.sort_by_key(|r| (r.lr, r.ur));
        self.ranges.clear();
        for r in parsed {
            if let Some(last) = self.ranges.last_mut() {
                if r.lr <= last.ur.saturating_add(1) {
                    if r.ur > last.ur {
                        last.ur = r.ur;
                    }
                    continue;
                }
            }
            self.ranges.push(r);
        }
    }

    pub fn check_host_ip(&self, host_ip: u32) -> bool {
        self.ranges
            .binary_search_by(|r| {
                if host_ip < r.lr {
                    std::cmp::Ordering::Greater
                } else if host_ip > r.ur {
                    std::cmp::Ordering::Less
                } else {
                    std::cmp::Ordering::Equal
                }
            })
            .is_ok()
    }
}

#[derive(Debug, Clone)]
pub struct GeoIpEntry {
    pub range: IpRange,
    pub cc: [u8; 2],
}

#[derive(Default)]
pub struct GeoIpList {
    pub entries: Vec<GeoIpEntry>,
    pub file_hash: u32,
}

impl GeoIpList {
    pub fn load_file(&mut self, path: &Path) {
        let Some((hash, lines)) = load_config_lines(path) else { return; };
        if hash == self.file_hash {
            return;
        }
        self.file_hash = hash;
        let mut list = Vec::new();
        for line in lines {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let parts: Vec<&str> = trimmed.split_whitespace().collect();
            if parts.len() >= 2 {
                if let Some(range) = parse_ip_range(parts[0]) {
                    let cc = filter_country_code(parts[1]);
                    list.push(GeoIpEntry { range, cc });
                }
            }
        }
        list.sort_by_key(|e| (e.range.lr, e.range.ur));
        self.entries = list;
    }

    pub fn lookup(&self, host_ip: u32) -> [u8; 2] {
        if let Ok(idx) = self.entries.binary_search_by(|e| {
            if host_ip < e.range.lr {
                std::cmp::Ordering::Greater
            } else if host_ip > e.range.ur {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Equal
            }
        }) {
            self.entries[idx].cc
        } else {
            [b'-', b'-']
        }
    }
}

// ===================== Nickname Blacklist / Whitelist =====================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NickWhitelistResult {
    Pass,
    Unlisted,
    PwdFail,
    IpFail,
}

#[derive(Default)]
struct NickWhitelistEntry {
    ips: Vec<IpRange>,
    pwds: Vec<String>,
}

struct NickBlockRule {
    line: usize,
    case_insensitive: bool,
    fragments: Vec<String>,
}

#[derive(Default)]
pub struct NickBlacklist {
    whitelist: HashMap<String, NickWhitelistEntry>,
    blocks: Vec<NickBlockRule>,
    pub file_hash: u32,
}

impl NickBlacklist {
    pub fn load_file(&mut self, path: &Path) {
        let Some((hash, lines)) = load_config_lines(path) else { return; };
        if hash == self.file_hash {
            return;
        }
        self.file_hash = hash;
        self.whitelist.clear();
        self.blocks.clear();

        for (idx, line) in lines.iter().enumerate() {
            let toks: Vec<&str> = line.split_whitespace().collect();
            if toks.len() < 2 {
                continue;
            }
            match toks[0] {
                "accept" | "a" => {
                    let entry = self.whitelist.entry(toks[1].to_string()).or_default();
                    for &tok in &toks[2..] {
                        if let Some(ipr) = parse_ip_range(tok) {
                            entry.ips.push(ipr);
                        } else {
                            entry.pwds.push(tok.to_string());
                        }
                    }
                }
                "block" | "b" => {
                    let frags: Vec<String> = toks[1..].iter().take(5).map(|s| s.to_string()).collect();
                    self.blocks.push(NickBlockRule { line: idx + 1, case_insensitive: false, fragments: frags });
                }
                "blocki" | "bi" => {
                    let frags: Vec<String> = toks[1..].iter().take(5).map(|s| s.to_ascii_uppercase()).collect();
                    self.blocks.push(NickBlockRule { line: idx + 1, case_insensitive: true, fragments: frags });
                }
                _ => {}
            }
        }
    }

    pub fn check_whitelist(&self, name: &str, host_ip: u32, pwd_hash: &str, salt: i32) -> NickWhitelistResult {
        let Some(entry) = self.whitelist.get(name) else {
            return NickWhitelistResult::Unlisted;
        };
        if !entry.pwds.is_empty() {
            let matched = entry.pwds.iter().any(|p| gen_pwd_hash(name, p, salt) == pwd_hash);
            if !matched {
                return NickWhitelistResult::PwdFail;
            }
        }
        if !entry.ips.is_empty() {
            let matched = entry.ips.iter().any(|r| host_ip >= r.lr && host_ip <= r.ur);
            if !matched {
                return NickWhitelistResult::IpFail;
            }
        }
        NickWhitelistResult::Pass
    }

    pub fn check_blacklist(&self, name: &str) -> Option<usize> {
        let upper = name.to_ascii_uppercase();
        for rule in &self.blocks {
            let hay = if rule.case_insensitive { &upper } else { name };
            if rule.fragments.iter().all(|f| hay.contains(f.as_str())) {
                return Some(rule.line);
            }
        }
        None
    }
}

// ===================== Forbidden Words (`forbidden.cfg`) =====================

#[derive(Default)]
pub struct ForbiddenList {
    entries: Vec<(String, Option<String>)>,
    pub file_hash: u32,
}

fn is_similar_char(a: u8, b: u8) -> bool {
    let a = a.to_ascii_lowercase();
    let b = b.to_ascii_lowercase();
    if a == b {
        return true;
    }
    matches!(
        (a, b),
        (b'a', b'@' | b'4')
            | (b'@' | b'4', b'a')
            | (b'c', b'k')
            | (b'k', b'c')
            | (b'e', b'3')
            | (b'3', b'e')
            | (b'i', b'!' | b'1')
            | (b'!' | b'1', b'i')
            | (b'o', b'0')
            | (b'0', b'o')
            | (b's', b'$' | b'5')
            | (b'$' | b'5', b's')
            | (b't', b'7')
            | (b'7', b't')
            | (b'u', b'#')
            | (b'#', b'u')
    )
}

fn find_pattern(text: &str, pat: &str) -> bool {
    let tb = text.as_bytes();
    let pb = pat.as_bytes();
    if pb.is_empty() || tb.len() < pb.len() {
        return false;
    }
    for start in 0..tb.len() {
        if !is_similar_char(tb[start], pb[0]) {
            continue;
        }
        let mut ti = start;
        let mut pi = 0;
        let mut hit = 0;
        while ti < tb.len() && pi < pb.len() {
            if is_similar_char(tb[ti], pb[pi]) {
                hit += 1;
                ti += 1;
                pi += 1;
            } else if tb[ti] == b' ' || tb[ti] == b'.' || tb[ti] == b'*' || (ti > start && is_similar_char(tb[ti], tb[ti - 1])) {
                ti += 1;
            } else {
                break;
            }
        }
        if hit > 0 && 5 * hit > 4 * pb.len() {
            return true;
        }
    }
    false
}

impl ForbiddenList {
    pub fn load_file(&mut self, path: &Path) {
        let Some((hash, lines)) = load_config_lines(path) else { return; };
        if hash == self.file_hash {
            return;
        }
        self.file_hash = hash;
        self.entries.clear();
        for line in lines {
            let trimmed = line.trim();
            if trimmed.len() < 3 || trimmed.len() > 128 || self.entries.len() >= 100 {
                continue;
            }
            let mut it = trimmed.split_whitespace();
            if let Some(w1) = it.next() {
                let w1s: String = w1.chars().take(14).collect();
                let w2s = it.next().map(|w2| w2.chars().take(14).collect());
                self.entries.push((w1s, w2s));
            }
        }
    }

    pub fn can_speech(&self, text: &str) -> bool {
        for (w1, w2) in &self.entries {
            if find_pattern(text, w1) {
                if let Some(ref second) = w2 {
                    if find_pattern(text, second) {
                        return false;
                    }
                } else {
                    return false;
                }
            }
        }
        true
    }
}

// ===================== Server Passwords (`serverpwd.cfg` + `-x`) =====================

#[derive(Debug, Clone)]
pub struct AdminPwd {
    pub pwd: String,
    pub line: usize,
    pub denyadmin: bool,
}

#[derive(Default)]
pub struct ServerPasswords {
    pub pwds: Vec<AdminPwd>,
    static_count: usize,
    passguy_ip: u32,
    passtime: i32,
    passtries: i32,
    pub file_hash: u32,
}

impl ServerPasswords {
    pub fn init_static(&mut self, adminpasswd: &str) {
        self.pwds.clear();
        self.static_count = 0;
        if !adminpasswd.is_empty() {
            self.pwds.push(AdminPwd {
                pwd: adminpasswd.to_string(),
                line: 0,
                denyadmin: false,
            });
            self.static_count = 1;
        }
    }

    pub fn load_file(&mut self, path: &Path) {
        let Some((hash, lines)) = load_config_lines(path) else { return; };
        if hash == self.file_hash {
            return;
        }
        self.file_hash = hash;
        self.pwds.truncate(self.static_count);
        for (idx, line) in lines.iter().enumerate() {
            let mut it = line.split_whitespace();
            let Some(pwd) = it.next() else { continue; };
            let denyadmin = it.next().and_then(|s| s.parse::<i32>().ok()).unwrap_or(0) > 0;
            self.pwds.push(AdminPwd {
                pwd: pwd.to_string(),
                line: idx + 1,
                denyadmin,
            });
        }
    }

    /// Returns `Some(denyadmin)` if password matches, else `None`.
    pub fn check(&mut self, name: &str, pwd_hash: &str, salt: i32, ip_net: u32, servmillis: i32) -> Option<bool> {
        if pwd_hash.is_empty() {
            return None;
        }
        if ip_net == self.passguy_ip {
            if self.passtime + 3000 > servmillis || (self.passtries > 5 && self.passtime + 10000 > servmillis) {
                return None;
            }
            if self.passtime + 60000 < servmillis {
                self.passtries = 0;
            }
        } else {
            self.passguy_ip = ip_net;
            self.passtries = 0;
        }
        self.passtime = servmillis;
        self.passtries += 1;

        for entry in &self.pwds {
            if gen_pwd_hash(name, &entry.pwd, salt) == pwd_hash {
                self.passtries = 0;
                return Some(entry.denyadmin);
            }
        }
        None
    }
}

// ===================== Info / MOTD Files =====================

pub struct InfoFile {
    pub lines: Vec<String>,
    pub text: String,
    pub maxlen: usize,
    pub file_hash: u32,
}

impl InfoFile {
    pub fn new(maxlen: usize) -> Self {
        Self {
            lines: Vec::new(),
            text: String::new(),
            maxlen,
            file_hash: 0,
        }
    }

    pub fn load_file(&mut self, path: &Path) {
        let Some((hash, raw_lines)) = load_config_lines(path) else { return; };
        if hash == self.file_hash {
            return;
        }
        self.file_hash = hash;
        self.lines.clear();
        self.text.clear();
        for l in raw_lines {
            let rich = filter_richtext(&l, 256);
            let filt = filter_text(&rich, FTXT_SERVERINFOLINE, 100);
            if filt.is_empty() {
                continue;
            }
            if self.text.len() + filt.len() + 1 > self.maxlen {
                break;
            }
            if !self.text.is_empty() {
                self.text.push('\n');
            }
            self.text.push_str(&filt);
            self.lines.push(filt);
        }
    }
}

// ===================== Vita Store (`servervita.cfg`) =====================

#[derive(Debug, Clone)]
pub struct Vita {
    pub namehist: Vec<String>,
    pub iphist: Vec<u32>,
    pub privatecomment: String,
    pub publiccomment: String,
    pub clan: String,
    pub cchist: Vec<[u8; 2]>,
    pub vs: [i32; VS_NUM],
}

impl Default for Vita {
    fn default() -> Self {
        Self {
            namehist: Vec::new(),
            iphist: Vec::new(),
            privatecomment: String::new(),
            publiccomment: String::new(),
            clan: String::new(),
            cchist: Vec::new(),
            vs: [0; VS_NUM],
        }
    }
}

impl Vita {
    pub fn add_name(&mut self, name: &str) {
        let f = filter_text(name, FTXT_PLAYERNAME, MAXNAMELEN);
        if f.is_empty() {
            return;
        }
        self.namehist.retain(|n| n != &f);
        self.namehist.push(f);
        while self.namehist.len() > 4 {
            self.namehist.remove(0);
        }
    }

    pub fn add_ip(&mut self, host_ip: u32) {
        if host_ip == 0 {
            return;
        }
        self.iphist.retain(|&ip| ip != host_ip);
        self.iphist.push(host_ip);
        while self.iphist.len() > 4 {
            self.iphist.remove(0);
        }
    }

    pub fn add_cc(&mut self, cc: [u8; 2]) {
        if cc == [b'-', b'-'] {
            return;
        }
        self.cchist.retain(|&c| c != cc);
        self.cchist.push(cc);
        while self.cchist.len() > 4 {
            self.cchist.remove(0);
        }
    }

    pub fn check_date(&self, idx: usize, servclock: i32) -> bool {
        let v = self.vs[idx];
        v == 1 || (servclock - v) < 0
    }

    pub fn datecodes_mask(&self, servclock: i32) -> i32 {
        let mut mask = 0;
        for i in 0..VS_NUMCOUNTERS {
            if self.check_date(i, servclock) {
                mask |= 1 << i;
            }
        }
        mask
    }
}

#[derive(Default)]
pub struct VitaStore {
    pub map: HashMap<[u8; 32], Vita>,
    pub dirty: bool,
}

impl VitaStore {
    pub fn load_base(&mut self, base_path: &Path) {
        let main_path = PathBuf::from(format!("{}.cfg", base_path.display()));
        let bak_path = PathBuf::from(format!("{}_bak.cfg", base_path.display()));
        if main_path.exists() {
            self.load_file(&main_path);
        } else if bak_path.exists() {
            self.load_file(&bak_path);
        }
    }

    pub fn check_updates(&mut self, base_path: &Path, servclock: i32) {
        let upd_path = PathBuf::from(format!("{}_update.cfg", base_path.display()));
        if let Ok(meta) = fs::metadata(&upd_path) {
            if meta.len() > 0 {
                let archive = PathBuf::from(format!("{}_update_{servclock}.cfg", base_path.display()));
                if fs::rename(&upd_path, &archive).is_ok() {
                    self.load_file(&archive);
                    self.dirty = true;
                }
            }
        }
    }

    pub fn load_file(&mut self, path: &Path) {
        let Some((_, lines)) = load_config_lines(path) else { return; };
        let mut current_key: Option<[u8; 32]> = None;
        for line in lines {
            let toks: Vec<&str> = line.split_whitespace().collect();
            if toks.is_empty() {
                continue;
            }
            if toks[0] == "PUBKEY" && toks.len() >= 2 {
                let mut key = [0u8; 32];
                if hex_to_bin(&mut key, toks[1]) == 32 {
                    self.map.entry(key).or_default();
                    current_key = Some(key);
                } else {
                    current_key = None;
                }
                continue;
            }
            let Some(key) = current_key else { continue; };
            let Some(vita) = self.map.get_mut(&key) else { continue; };
            match toks[0] {
                "NAME" => {
                    for &t in &toks[1..] {
                        let dec = filter_richtext(t, MAXNAMELEN + 1);
                        vita.add_name(&dec);
                    }
                }
                "IP" => {
                    for &t in &toks[1..] {
                        if let Some(ip) = parse_ipv4_host(t) {
                            vita.add_ip(ip);
                        }
                    }
                }
                "PRIVCOM" if toks.len() >= 2 => {
                    let dec = filter_richtext(toks[1], 64);
                    vita.privatecomment = filter_text(&dec, FTXT_VITACOMMENT, 31);
                }
                "PUBCOM" if toks.len() >= 2 => {
                    let dec = filter_richtext(toks[1], 64);
                    vita.publiccomment = filter_text(&dec, FTXT_VITACOMMENT, 31);
                }
                "CLAN" if toks.len() >= 2 => {
                    let dec = filter_richtext(toks[1], 32);
                    vita.clan = filter_text(&dec, FTXT_VITACLAN, 7);
                }
                "CC" => {
                    for &t in &toks[1..] {
                        vita.add_cc(filter_country_code(t));
                    }
                }
                "STAT" => {
                    for &t in &toks[1..] {
                        if let Some((k, v)) = t.split_once(':') {
                            if let Some(idx) = VS_KEYWORDS.iter().position(|&kw| kw == k) {
                                if let Ok(n) = v.parse::<i32>() {
                                    vita.vs[idx] = n;
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }

    pub fn save_base(&mut self, base_path: &Path, servclock: i32, vitamaxage_months: i32) {
        if !self.dirty {
            return;
        }
        let main_path = PathBuf::from(format!("{}.cfg", base_path.display()));
        let bak_path = PathBuf::from(format!("{}_bak.cfg", base_path.display()));
        if let Some(parent) = main_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if main_path.exists() {
            let _ = fs::copy(&main_path, &bak_path);
        }
        let mut out = String::new();
        for (pk, v) in &self.map {
            let age_months = (servclock - v.vs[VS_LASTLOGIN]) / (60 * 24 * 31);
            let keep = age_months <= vitamaxage_months
                || v.check_date(VS_BAN, servclock)
                || v.check_date(VS_WHITELISTED, servclock)
                || v.check_date(VS_ADMIN, servclock)
                || v.check_date(VS_OWNER, servclock);
            if !keep {
                continue;
            }
            out.push_str(&format!("PUBKEY {}\n", bin_to_hex(pk)));
            if !v.namehist.is_empty() {
                out.push_str("\tNAME");
                for n in &v.namehist {
                    out.push(' ');
                    out.push_str(&escape_string(n, true, true));
                }
                out.push('\n');
            }
            if !v.iphist.is_empty() {
                out.push_str("\tIP");
                for &ip in &v.iphist {
                    out.push(' ');
                    out.push_str(&ip_to_string(ip));
                }
                out.push('\n');
            }
            if !v.privatecomment.is_empty() {
                out.push_str(&format!("\tPRIVCOM {}\n", escape_string(&v.privatecomment, true, true)));
            }
            if !v.publiccomment.is_empty() {
                out.push_str(&format!("\tPUBCOM {}\n", escape_string(&v.publiccomment, true, true)));
            }
            if !v.clan.is_empty() {
                out.push_str(&format!("\tCLAN {}\n", escape_string(&v.clan, true, true)));
            }
            if !v.cchist.is_empty() {
                out.push_str("\tCC");
                for cc in &v.cchist {
                    out.push(' ');
                    out.push(cc[0] as char);
                    out.push(cc[1] as char);
                }
                out.push('\n');
            }
            out.push_str("\tSTAT");
            for i in 0..VS_NUM {
                if v.vs[i] != 0 {
                    out.push_str(&format!(" {}:{}", VS_KEYWORDS[i], v.vs[i]));
                }
            }
            out.push('\n');
        }
        if fs::write(&main_path, out).is_ok() {
            self.dirty = false;
        }
    }
}

// ===================== Map Rotation (`maprot.cfg`) =====================

#[derive(Debug, Clone)]
pub struct MapRotRule {
    pub mapname: String,
    pub prefix_len: Option<usize>, // Some(n) if '*' at position n
    pub mode_mask: i32,
    pub values: ModeConfigValues,
}

#[derive(Debug, Clone)]
pub struct MapRot {
    pub base: [ModeConfigValues; GMODE_NUM],
    pub rules: Vec<MapRotRule>,
    pub mode_last_played: [i32; GMODE_NUM],
    pub file_hash: u32,
}

impl Default for MapRot {
    fn default() -> Self {
        Self {
            base: [ModeConfigValues::default(); GMODE_NUM],
            rules: Vec::new(),
            mode_last_played: [-10000; GMODE_NUM],
            file_hash: 0,
        }
    }
}

impl MapRot {
    pub fn load_file(&mut self, path: &Path) -> bool {
        let Some((hash, lines)) = load_config_lines(path) else { return false; };
        if hash == self.file_hash {
            return false;
        }
        self.file_hash = hash;
        self.base = [ModeConfigValues::default(); GMODE_NUM];
        self.rules.clear();

        for line in lines {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let mut it = trimmed.split_whitespace();
            let Some(raw_map) = it.next() else { continue; };
            let Some(raw_modes) = it.next() else { continue; };
            let rest: Vec<&str> = it.collect();
            let rest_str = rest.join(" ");

            let mode_mask = gmode_parse(raw_modes);
            if mode_mask == 0 {
                continue;
            }
            let mut vals = ModeConfigValues::default();
            parse_config_set(&rest_str, &mut vals);

            let bare = behind_path(raw_map);
            if bare.starts_with('*') {
                for m in 0..GMODE_NUM {
                    if (mode_mask & (1 << m)) != 0 {
                        self.base[m].add(&vals);
                    }
                }
            } else {
                let prefix_len = bare.find('*');
                let cleaned = if let Some(pos) = prefix_len {
                    filter_text(&bare[..pos], FTXT_MAPNAME_CLASS, MAXMAPNAMELEN)
                } else {
                    filter_text(bare, FTXT_MAPNAME_CLASS, MAXMAPNAMELEN)
                };
                self.rules.push(MapRotRule {
                    mapname: cleaned,
                    prefix_len,
                    mode_mask,
                    values: vals,
                });
            }
        }
        true
    }

    pub fn apply_to_maps(&self, maps: &mut [ServerMap], hx_mask: u32) {
        for m in maps.iter_mut() {
            m.modes = self.base;
            if let Some(ref hx) = m.hx_modeinfo {
                for gm in 0..GMODE_NUM {
                    let mut filtered = ModeConfigValues::default();
                    for p in 0..CONFIG_MAXPAR {
                        if (hx_mask & (1 << p)) != 0 {
                            filtered.par[p] = hx[gm].par[p];
                        }
                    }
                    m.modes[gm].add(&filtered);
                }
            }
            for rule in &self.rules {
                let matches = if let Some(plen) = rule.prefix_len {
                    m.name.len() >= plen && m.name.as_bytes()[..plen] == rule.mapname.as_bytes()[..plen]
                } else {
                    m.name == rule.mapname
                };
                if matches {
                    for gm in 0..GMODE_NUM {
                        if (rule.mode_mask & (1 << gm)) != 0 {
                            m.modes[gm].add(&rule.values);
                        }
                    }
                }
            }
            m.modes_allowed = m.entstats.modes_possible & GMMASK_MPNOCOOP;
            let mut manual_mask = 0;
            for gm in 0..GMODE_NUM {
                if m.modes[gm].manual() > 0 {
                    manual_mask |= 1 << gm;
                }
            }
            m.modes_auto = if m.is_autoplay() { m.modes_allowed & !manual_mask } else { 0 };
            for cr in 0..CR_NUM {
                let mut mask = 0;
                for gm in 0..GMODE_NUM {
                    if (m.modes_allowed & (1 << gm)) != 0 && (cr as i32) >= m.modes[gm].restrict().max(0) {
                        mask |= 1 << gm;
                    }
                }
                m.modes_cr[cr] = mask;
            }
            for pn in 0..MAXPLAYERS {
                let mut mask = 0;
                for gm in 0..GMODE_NUM {
                    if (m.modes_allowed & (1 << gm)) != 0 {
                        let lb = (m.modes[gm].minplayers() - 1).max(0) as usize;
                        let ub = if m.modes[gm].maxplayers() < 1 || m.modes[gm].maxplayers() > MAXPLAYERS as i32 {
                            MAXPLAYERS
                        } else {
                            m.modes[gm].maxplayers() as usize
                        };
                        if pn >= lb && pn < ub {
                            mask |= 1 << gm;
                        }
                    }
                }
                m.modes_pn[pn] = mask;
            }
        }
    }

    /// Selects the next `(map_name, mode, time_minutes)` using AC's weighted penalty algorithm.
    pub fn pick_next(
        &self,
        maps: &[ServerMap],
        num_players: usize,
        cur_map: &str,
        servclock: i32,
        pars: &ServerParameters,
        rng: &mut Mt19937,
    ) -> (String, i32, i32) {
        if maps.is_empty() {
            return ("ac_complex".to_string(), GMODE_TEAMDEATHMATCH, 15);
        }
        let pn_idx = num_players.saturating_sub(1).min(MAXPLAYERS - 1);
        let mut best_score = i32::MIN;
        let mut best: Option<(String, i32, i32)> = None;

        for m in maps {
            let mut candidates = m.modes_auto & m.modes_pn[pn_idx];
            if candidates == 0 {
                candidates = m.modes_auto;
            }
            if candidates == 0 {
                continue;
            }
            let map_age = (servclock - m.last_played).max(0);
            let mappenalty = if map_age < pars.mappenalty_cutoff {
                ((pars.mappenalty_cutoff - map_age) * 100) / pars.mappenalty_cutoff.max(1)
            } else {
                0
            };
            let same_map_pen = if m.name == cur_map && maps.len() > 1 { 5000 } else { 0 };

            for gm in 0..GMODE_NUM {
                if (candidates & (1 << gm)) == 0 {
                    continue;
                }
                let cfg = m.modes[gm];
                let gp_age = (servclock - m.mode_last_played[gm]).max(0);
                let game_pen = if gp_age < pars.gamepenalty_cutoff {
                    ((pars.gamepenalty_cutoff - gp_age) * 100) / pars.gamepenalty_cutoff.max(1)
                } else {
                    0
                };
                let mode_age = (servclock - self.mode_last_played[gm]).max(0);
                let mode_pen = if mode_age < pars.gamepenalty_cutoff {
                    ((pars.gamepenalty_cutoff - mode_age) * pars.modepenalty_weight) / pars.gamepenalty_cutoff.max(1)
                } else {
                    0
                };
                let rand_pen = rng.rnd((pars.gamepenalty_random * 100).max(1));
                let penalty = game_pen + mode_pen + rand_pen + same_map_pen - cfg.weight() * 100
                    + ((pars.mappenalty_weight + 1) * mappenalty) / 100;
                let score = -penalty;
                if score > best_score {
                    best_score = score;
                    let time = if cfg.time() > 0 { cfg.time() } else { default_game_limit(gm as i32) };
                    best = Some((m.name.clone(), gm as i32, time));
                }
            }
        }

        best.unwrap_or_else(|| {
            let m = &maps[0];
            (m.name.clone(), GMODE_TEAMDEATHMATCH, 15)
        })
    }
}
