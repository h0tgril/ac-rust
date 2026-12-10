use std::fs;
use std::io::Write;
use std::path::Path;
use chrono::Local;
use flate2::write::GzEncoder;
use flate2::Compression;
use crate::constants::*;
use crate::crypto::{bin_to_hex, ServerKeypair, TigerHasher};
use crate::protocol::{mode_str, PacketWriter};

pub struct ActiveDemo {
    pub sequence: i32,
    pub mapname: String,
    pub gmode: i32,
    pub timestamp: i32,
    pub info: String,
    gz: GzEncoder<Vec<u8>>,
    tiger: TigerHasher,
    pub error: bool,
    pub clients_waiting: Vec<i32>,
}

#[derive(Debug, Clone)]
pub struct FinishedDemo {
    pub sequence: i32,
    pub info: String,
    pub mapname: String,
    pub gmode: i32,
    pub timeplayed: i32,
    pub timeremain: i32,
    pub timestamp: i32,
    pub data: Vec<u8>,
    pub clients_waiting: Vec<i32>,
    pub clients_served: Vec<i32>,
}

pub struct DemoManager {
    pub active: Option<ActiveDemo>,
    pub demos: Vec<FinishedDemo>,
    next_seq: i32,
}

impl Default for DemoManager {
    fn default() -> Self {
        Self {
            active: None,
            demos: Vec::new(),
            next_seq: 0,
        }
    }
}

fn build_demo_header(desc: &str, plist: &str) -> [u8; 426] {
    let mut hdr = [0u8; 426];
    hdr[0..16].copy_from_slice(DEMO_MAGIC);
    hdr[16..20].copy_from_slice(&DEMO_VERSION.to_le_bytes());
    hdr[20..24].copy_from_slice(&PROTOCOL_VERSION.to_le_bytes());
    let db = desc.as_bytes();
    let dlen = db.len().min(79);
    hdr[24..24 + dlen].copy_from_slice(&db[..dlen]);
    let pb = plist.as_bytes();
    let plen = pb.len().min(321);
    hdr[104..104 + plen].copy_from_slice(&pb[..plen]);
    hdr
}

impl DemoManager {
    fn alloc_sequence(&mut self) -> i32 {
        self.next_seq = (self.next_seq % 126) + 1;
        self.next_seq
    }

    pub fn is_recording(&self) -> bool {
        self.active.is_some()
    }

    pub fn active_sequence(&self) -> Option<i32> {
        self.active.as_ref().map(|a| a.sequence)
    }

    pub fn start_recording(
        &mut self,
        mapname: &str,
        gmode: i32,
        servdesc: &str,
        welcome_packet: &[u8],
    ) -> i32 {
        self.active = None;
        let seq = self.alloc_sequence();
        let now = Local::now();
        let timestamp = now.timestamp() as i32;
        let info = format!(
            "{}: {}, {}",
            now.format("%Y-%m-%d %H:%M"),
            mode_str(gmode, false),
            mapname
        );
        let desc = format!("{}, {}, {}", mode_str(gmode, false), mapname, servdesc);
        let hdr = build_demo_header(&desc, "");

        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        let mut tiger = TigerHasher::new();
        let mut error = false;
        if gz.write_all(&hdr).is_err() {
            error = true;
        }
        tiger.update(&hdr);

        let mut demo = ActiveDemo {
            sequence: seq,
            mapname: mapname.to_string(),
            gmode,
            timestamp,
            info,
            gz,
            tiger,
            error,
            clients_waiting: Vec::new(),
        };
        if !welcome_packet.is_empty() {
            Self::write_pkt_inner(&mut demo, 0, 1, welcome_packet);
        }
        self.active = Some(demo);
        seq
    }

    fn write_pkt_inner(demo: &mut ActiveDemo, gamemillis: i32, chan: i32, data: &[u8]) {
        if demo.error {
            return;
        }
        let mut stamp = [0u8; 12];
        stamp[0..4].copy_from_slice(&gamemillis.to_le_bytes());
        stamp[4..8].copy_from_slice(&chan.to_le_bytes());
        stamp[8..12].copy_from_slice(&(data.len() as i32).to_le_bytes());
        if demo.gz.write_all(&stamp).is_err() || demo.gz.write_all(data).is_err() {
            demo.error = true;
            return;
        }
        demo.tiger.update(&stamp);
        demo.tiger.update(data);
    }

    pub fn record_packet(&mut self, gamemillis: i32, chan: i32, data: &[u8]) {
        if let Some(ref mut demo) = self.active {
            Self::write_pkt_inner(demo, gamemillis, chan, data);
        }
    }

    pub fn begin_intermission(&mut self) -> Option<[u8; TIGERHASHSIZE]> {
        let demo = self.active.as_mut()?;
        if demo.error {
            return None;
        }
        let finished_hasher = std::mem::take(&mut demo.tiger);
        Some(finished_hasher.finalize())
    }

    pub fn finish_recording(
        &mut self,
        gamemillis: i32,
        minremain: i32,
        keypair: &ServerKeypair,
        save_to_disk: bool,
        demo_dir: &Path,
        max_demos: usize,
    ) -> Option<i32> {
        let mut demo = self.active.take()?;
        if demo.error || gamemillis < DEMO_MINTIME {
            return None;
        }

        // Append signed Tiger trailer: stamp {-1, -1, 88} + tiger[24] + sig[64]
        let tiger_digest = demo.tiger.finalize();
        let sign_msg = format!("SERVDEMOEND{}", bin_to_hex(&tiger_digest));
        let sig = keypair.sign(sign_msg.as_bytes());
        let mut trailer_stamp = [0u8; 12];
        trailer_stamp[0..4].copy_from_slice(&(-1i32).to_le_bytes());
        trailer_stamp[4..8].copy_from_slice(&(-1i32).to_le_bytes());
        trailer_stamp[8..12].copy_from_slice(&((TIGERHASHSIZE + 64) as i32).to_le_bytes());
        let _ = demo.gz.write_all(&trailer_stamp);
        let _ = demo.gz.write_all(&tiger_digest);
        let _ = demo.gz.write_all(&sig);

        let Ok(compressed) = demo.gz.finish() else {
            return None;
        };
        if compressed.len() > MAXDEMOSENDSIZE {
            return None;
        }

        if save_to_disk {
            let _ = fs::create_dir_all(demo_dir);
            let now = Local::now();
            let fname = format!(
                "{}_{}_{}_{}min_{}.dmo",
                now.format("%Y%m%d_%H%M"),
                demo.mapname,
                mode_str(demo.gmode, true),
                (gamemillis / 60000).max(1),
                demo.sequence
            );
            let _ = fs::write(demo_dir.join(fname), &compressed);
        }

        let seq = demo.sequence;
        let finished = FinishedDemo {
            sequence: seq,
            info: demo.info,
            mapname: demo.mapname,
            gmode: demo.gmode,
            timeplayed: gamemillis / 1000,
            timeremain: minremain,
            timestamp: demo.timestamp,
            data: compressed,
            clients_waiting: demo.clients_waiting,
            clients_served: Vec::new(),
        };

        let cap = max_demos.clamp(1, MAXDEMOS);
        while self.demos.len() >= cap {
            self.demos.remove(0);
        }
        self.demos.push(finished);
        Some(seq)
    }

    pub fn clear_demos(&mut self, num: i32) -> usize {
        if num == 0 {
            let n = self.demos.len();
            self.demos.clear();
            n
        } else {
            let before = self.demos.len();
            self.demos.retain(|d| d.sequence != num);
            before - self.demos.len()
        }
    }

    pub fn build_list_packet(&self) -> Vec<u8> {
        let mut sorted: Vec<&FinishedDemo> = self.demos.iter().collect();
        sorted.sort_by_key(|d| d.timestamp);
        let mut w = PacketWriter::new();
        w.put_int(SV_SENDDEMOLIST);
        w.put_int(sorted.len() as i32);
        for d in sorted {
            w.put_int(d.sequence);
            w.put_string(&d.info);
            w.put_int(d.data.len() as i32);
            w.put_string(&d.mapname);
            w.put_int(d.gmode);
            w.put_int(d.timeplayed);
            w.put_int(d.timeremain);
            w.put_int(d.timestamp);
        }
        w.into_vec()
    }

    /// Queues a demo for download by `clientsequence`. Returns `Ok(true)` if queued,
    /// `Ok(false)` if already served/waiting, `Err(msg)` if not found.
    pub fn request_demo(&mut self, seq: i32, clientsequence: i32) -> Result<bool, &'static str> {
        if let Some(d) = self.demos.iter_mut().find(|d| d.sequence == seq) {
            if d.clients_served.contains(&clientsequence) || d.clients_waiting.contains(&clientsequence) {
                return Ok(false);
            }
            d.clients_waiting.push(clientsequence);
            return Ok(true);
        }
        if let Some(ref mut a) = self.active {
            if a.sequence == seq {
                if !a.clients_waiting.contains(&clientsequence) {
                    a.clients_waiting.push(clientsequence);
                    return Ok(true);
                }
                return Ok(false);
            }
        }
        Err("demo not found")
    }

    /// Pops one pending `(clientsequence, SV_SENDDEMO packet bytes)` for chan 2 transmission.
    pub fn pop_next_transmission(&mut self) -> Option<(i32, Vec<u8>)> {
        for d in &mut self.demos {
            if let Some(cseq) = d.clients_waiting.pop() {
                d.clients_served.push(cseq);
                let mut w = PacketWriter::with_capacity(d.data.len() + 128);
                w.put_int(SV_SENDDEMO);
                w.put_int(d.sequence);
                w.put_string(&d.mapname);
                w.put_int(d.gmode);
                w.put_int(d.timeplayed);
                w.put_int(d.timeremain);
                w.put_int(d.timestamp);
                w.put_int(d.data.len() as i32);
                w.put_bytes(&d.data);
                return Some((cseq, w.into_vec()));
            }
        }
        None
    }
}
