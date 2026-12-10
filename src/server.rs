use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use rusty_enet::{Host, HostSettings, Packet, PacketKind, PeerID};
use crate::client::*;
use crate::config::*;
use crate::constants::*;
use crate::crypto::{Mt19937, ServerKeypair};
use crate::demo::DemoManager;
use crate::logging::Logger;
use crate::map::{ServerMap, ServerMapStore};
use crate::master::{MasterCommand, PongContext, ServerMs};
use crate::protocol::*;
use crate::vote::*;

pub struct ServerGame {
    pub mastermode: i32,
    pub autoteam: bool,
    pub matchteamsize: i32,
    pub forceintermission: bool,
    pub servdesc_current: String,
    pub servdesc_caller_ip: u32,
    pub custom_servdesc: bool,
    pub sispaused: i32,
    pub smapname: String,
    pub nextmapname: String,
    pub smode: i32,
    pub nextgamemode: i32,
    pub srvgamesalt: i32,
    pub interm: i32,
    pub minremain: i32,
    pub gamemillis: i32,
    pub gamelimit: i32,
    pub arenaround: i32,
    pub arenaroundstartmillis: i32,
    pub lastfillup: i32,
    pub sents: Vec<ServerEntity>,
    pub flags: [FlagInfo; 2],
    pub recordpackets: bool,
    pub demosequence: i32,
    pub layout: Option<Vec<i8>>,
    pub coop_mapdata: Option<(Vec<u8>, Vec<u8>, usize)>, // (cgz, cfg_gz, cfg_raw_len)
}

impl Default for ServerGame {
    fn default() -> Self {
        Self {
            mastermode: MM_OPEN,
            autoteam: true,
            matchteamsize: 0,
            forceintermission: false,
            servdesc_current: String::new(),
            servdesc_caller_ip: 0,
            custom_servdesc: false,
            sispaused: 0,
            smapname: String::new(),
            nextmapname: String::new(),
            smode: GMODE_TEAMDEATHMATCH,
            nextgamemode: GMODE_TEAMDEATHMATCH,
            srvgamesalt: 0,
            interm: 0,
            minremain: 0,
            gamemillis: 0,
            gamelimit: 0,
            arenaround: 0,
            arenaroundstartmillis: 0,
            lastfillup: 0,
            sents: Vec::new(),
            flags: [FlagInfo::default(), FlagInfo::default()],
            recordpackets: false,
            demosequence: 0,
            layout: None,
            coop_mapdata: None,
        }
    }
}

pub struct Server {
    pub host: Host<UdpSocket>,
    pub scl: ServerConfig,
    pub pars: ServerParameters,
    pub keypair: ServerKeypair,
    pub logger: Logger,
    pub rng: Mt19937,
    pub map_store: ServerMapStore,
    pub maprot: MapRot,
    pub passwords: ServerPasswords,
    pub ip_blacklist: IpBlacklist,
    pub geoip: GeoIpList,
    pub nick_blacklist: NickBlacklist,
    pub forbidden: ForbiddenList,
    pub server_info: InfoFile,
    pub motd_file: InfoFile,
    pub vitas: VitaStore,
    pub demo_mgr: DemoManager,
    pub ms: ServerMs,
    pub sg: ServerGame,
    pub clients: Vec<Client>,
    pub peer_to_cn: HashMap<PeerID, usize>,
    pub savedscores: Vec<SavedScore>,
    pub bans: Vec<Ban>,
    pub gbans: Vec<GlobalBan>,
    pub curvote: Option<VoteInfo>,
    pub map_queued: bool,
    pub chokelog: Vec<u8>,
    pub start_time: Instant,
    pub servmillis: i32,
    pub servclock: i32,
    pub last_worldstate_send: i32,
    pub last_status_log: i32,
    pub last_config_reload: i32,
    pub next_afk_check: i32,
    pub reliable_messages: bool,
    pub totalclients: usize,
    pub next_client_seq: i32,
    pub servownip: u32,
    pub last_eventeams_millis: i32,
    pub shuffleskillthreshold: i32,
    pub cn2boot: i32,
}

impl Server {
    pub fn new(scl: ServerConfig) -> Result<Self, String> {
        let mut logger = Logger::new();
        let keypair = ServerKeypair::from_hex(scl.ssk.as_deref());

        let mut pars = ServerParameters::default();
        let par_path = scl.resolve(&scl.parfilepath);
        pars.load_file(&par_path);
        pars.apply_cli_overrides(&scl);

        let log_ident = if !scl.logident.is_empty() {
            scl.logident.clone()
        } else {
            let ip_part = if scl.ip.is_empty() { "local" } else { &scl.ip };
            format!("{ip_part}#{}", scl.serverport)
        };
        let log_prefix = if scl.logfilepath.is_empty() {
            String::new()
        } else {
            scl.resolve(&scl.logfilepath).to_string_lossy().into_owned()
        };
        logger.init(
            &log_ident,
            &log_prefix,
            scl.syslogfacility,
            pars.logthreshold_console,
            pars.logthreshold_file,
            pars.logthreshold_syslog,
            scl.logtimestamp,
        );

        let seed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| (d.as_secs() ^ d.subsec_nanos() as u64) as u32)
            .unwrap_or(0x1337_BEEF);
        let rng = Mt19937::new(seed);

        let ms = ServerMs::init(&scl, &mut logger)?;

        // Bind ENet UDP socket
        let bind_ip: Ipv4Addr = if scl.ip.is_empty() {
            Ipv4Addr::UNSPECIFIED
        } else {
            scl.ip.parse().unwrap_or(Ipv4Addr::UNSPECIFIED)
        };
        let enet_sock = UdpSocket::bind(SocketAddrV4::new(bind_ip, scl.serverport))
            .map_err(|e| format!("could not bind ENet server socket on port {}: {e}", scl.serverport))?;

        let settings = HostSettings {
            peer_limit: scl.maxclients + 1,
            channel_limit: 3,
            incoming_bandwidth_limit: None,
            outgoing_bandwidth_limit: if scl.uprate > 0 { Some(scl.uprate) } else { None },
            ..Default::default()
        };
        let host = Host::new(enet_sock, settings)
            .map_err(|e| format!("failed to create ENet host: {e:?}"))?;

        let mut map_store = ServerMapStore::new(scl.data_dir.clone());
        let (map_count, map_errs) = map_store.scan_all();
        for err in map_errs {
            logger.warn(&format!("map load error: {err}"));
        }
        logger.info(&format!("loaded {map_count} maps from {}", scl.data_dir.display()));

        let mut maprot = MapRot::default();
        maprot.load_file(&scl.resolve(&scl.maprotfile));
        maprot.apply_to_maps(&mut map_store.maps, pars.hx_modeinfo_mask());

        let mut passwords = ServerPasswords::default();
        passwords.init_static(&scl.adminpasswd);
        passwords.load_file(&scl.resolve(&scl.pwdfile));

        let mut ip_blacklist = IpBlacklist::default();
        ip_blacklist.load_file(&scl.resolve(&scl.blfile));

        let mut geoip = GeoIpList::default();
        geoip.load_file(&scl.resolve(&scl.geoipfile));

        let mut nick_blacklist = NickBlacklist::default();
        nick_blacklist.load_file(&scl.resolve(&scl.nbfile));

        let mut forbidden = ForbiddenList::default();
        forbidden.load_file(&scl.resolve(&scl.forbidden));

        let mut server_info = InfoFile::new(MAXTRANS / 2);
        server_info.load_file(&scl.resolve(&format!("{}_en.txt", scl.infopath)));

        let mut motd_file = InfoFile::new(MAXSTRLEN - 5);
        motd_file.load_file(&scl.resolve(&format!("{}_en.txt", scl.motdpath)));

        let mut vitas = VitaStore::default();
        vitas.load_base(&scl.resolve(&scl.vitabasename));

        let servclock = Self::current_clock_minutes();
        let servdesc_init = scl.servdesc_full.clone();
        let mut sg = ServerGame::default();
        sg.servdesc_current = servdesc_init;

        let maxclients = scl.maxclients;
        logger.info(&format!(
            "AssaultCube Rust server (protocol {}) listening on port {} (servinfo {}, maxclients {})",
            PROTOCOL_VERSION,
            scl.serverport,
            cube_servinfo_port(scl.serverport),
            maxclients
        ));
        logger.info(&format!("server public key: {}", keypair.pubkey_hex));

        let mut srv = Self {
            host,
            scl,
            pars,
            keypair,
            logger,
            rng,
            map_store,
            maprot,
            passwords,
            ip_blacklist,
            geoip,
            nick_blacklist,
            forbidden,
            server_info,
            motd_file,
            vitas,
            demo_mgr: DemoManager::default(),
            ms,
            sg,
            clients: Vec::new(),
            peer_to_cn: HashMap::new(),
            savedscores: Vec::new(),
            bans: Vec::new(),
            gbans: Vec::new(),
            curvote: None,
            map_queued: false,
            chokelog: vec![0u8; MAXCLIENTS + 1],
            start_time: Instant::now(),
            servmillis: 0,
            servclock,
            last_worldstate_send: 0,
            last_status_log: 0,
            last_config_reload: 0,
            next_afk_check: 200,
            reliable_messages: false,
            totalclients: 0,
            next_client_seq: 1,
            servownip: 0,
            last_eventeams_millis: 0,
            shuffleskillthreshold: 200,
            cn2boot: -1,
        };
        srv.reset_server_if_empty();
        Ok(srv)
    }

    pub fn current_clock_minutes() -> i32 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| (d.as_secs() / 60) as i32)
            .unwrap_or(0)
    }

    pub fn shutdown(&mut self) {
        self.logger.info("shutting down server...");
        if self.demo_mgr.is_recording() {
            let demo_dir = self.scl.resolve(&self.pars.demo_path);
            let _ = self.demo_mgr.finish_recording(
                self.sg.gamemillis,
                self.sg.minremain,
                &self.keypair,
                self.pars.demo_save != 0,
                &demo_dir,
                self.pars.demo_max_number as usize,
            );
        }
        self.vitas.save_base(
            &self.scl.resolve(&self.scl.vitabasename),
            self.servclock,
            self.pars.vitamaxage,
        );
    }

    /// Executes one server tick (equivalent to C++ `serverslice(5)`).
    pub fn slice(&mut self) {
        let nextmillis = self.start_time.elapsed().as_millis() as i32;
        let diff = nextmillis.saturating_sub(self.servmillis);
        if self.sg.sispaused == 0 {
            self.sg.gamemillis = self.sg.gamemillis.saturating_add(diff);
        }
        let prev_gamemillis = self.sg.gamemillis - if self.sg.sispaused == 0 { diff } else { 0 };
        self.servmillis = nextmillis;
        self.servclock = Self::current_clock_minutes();

        // 1. Active gameplay tick
        if self.sg.minremain > 0 && self.sg.sispaused == 0 {
            self.process_events();
            self.check_item_spawns(diff);
            self.update_flag_timers();
            if m_arena(self.sg.smode) {
                self.arena_check();
            } else if m_autospawn(self.sg.smode) {
                self.autospawn_check();
            }
            if self.scl.afk_limit > 0
                && self.sg.mastermode == MM_OPEN
                && self.next_afk_check < self.servmillis
                && self.sg.gamemillis > 20_000
            {
                self.check_afk();
            }
        }

        // 2. Vote timeout
        if let Some(ref v) = self.curvote {
            if !v.is_alive(self.servmillis) {
                self.evaluate_vote(true);
            }
        }
        if self.curvote.as_ref().map_or(false, |v| v.result != VOTE_NEUTRAL) {
            self.curvote = None;
        }

        // 3. Minute / Intermission checks
        if self.sg.forceintermission
            || (!m_demo(self.sg.smode)
                && !m_coop(self.sg.smode)
                && self.sg.gamemillis / 60_000 != prev_gamemillis / 60_000)
        {
            self.check_intermission();
        }
        if self.sg.interm > 0 {
            let end_at = if self.scl.demo_interm {
                self.sg.interm.saturating_mul(2)
            } else {
                self.sg.interm
            };
            if self.sg.gamemillis > end_at {
                self.finish_intermission();
            }
        }

        // 4. Reset server if empty
        self.reset_server_if_empty();

        // 5. Pending demo downloads (chan 2)
        self.check_demo_transmissions();

        // 6. Periodic config reload & vita maintenance (every 60s)
        if self.servmillis - self.last_config_reload > 60_000 {
            self.last_config_reload = self.servmillis;
            self.reload_configs();
        }

        // 7. Masterserver & UDP serverinfo ping/pong
        self.poll_master_and_pongs();

        // 8. Periodic team refill (every 5s)
        if self.sg.autoteam
            && m_teammode(self.sg.smode)
            && !m_arena(self.sg.smode)
            && self.sg.interm == 0
            && self.servmillis - self.sg.lastfillup > 5000
        {
            self.sg.lastfillup = self.servmillis;
            self.refill_teams(false, FTR_AUTOTEAM);
        }

        // 9. Per-minute status log & vita counters
        if self.servmillis - self.last_status_log > 60_000 {
            self.last_status_log = self.servmillis;
            self.minute_status_tick();
        }

        // 10. Drain ENet network events
        self.poll_enet_events();

        // 11. Worldstate flush (every 40ms / 25 Hz)
        self.send_worldstate();
    }

    pub fn run_forever(&mut self, running: &std::sync::atomic::AtomicBool) {
        while running.load(std::sync::atomic::Ordering::Relaxed) {
            let tick_start = Instant::now();
            self.slice();
            let elapsed = tick_start.elapsed();
            if elapsed < Duration::from_millis(5) {
                std::thread::sleep(Duration::from_millis(5) - elapsed);
            }
        }
        self.shutdown();
    }

    // ===================== ENet Event Handling =====================

    fn poll_enet_events(&mut self) {
        let mut events = Vec::new();
        while let Some(ev) = self.host.check_events() {
            events.push(ev.no_ref());
        }
        loop {
            match self.host.service() {
                Ok(Some(ev)) => events.push(ev.no_ref()),
                Ok(None) => break,
                Err(_) => break,
            }
        }

        for ev in events {
            match ev {
                rusty_enet::EventNoRef::Connect { peer, .. } => {
                    self.handle_enet_connect(peer);
                }
                rusty_enet::EventNoRef::Receive { peer, channel_id, packet } => {
                    if let Some(&cn) = self.peer_to_cn.get(&peer) {
                        let reliable = matches!(packet.kind(), PacketKind::Reliable);
                        if reliable {
                            self.reliable_messages = true;
                        }
                        let data = packet.data().to_vec();
                        self.process_packet(cn, channel_id, &data);
                    }
                }
                rusty_enet::EventNoRef::Disconnect { peer, .. } => {
                    if let Some(cn) = self.peer_to_cn.remove(&peer) {
                        self.disconnect_client(cn, -1);
                    }
                }
            }
        }
    }

    fn handle_enet_connect(&mut self, peer_id: PeerID) {
        let addr = self.host.peer(peer_id).address();
        let (host_ip, port) = match addr {
            Some(SocketAddr::V4(v4)) => (u32::from(*v4.ip()), v4.port()),
            _ => (0, 0),
        };
        let ip_net = host_to_net_ip(host_ip);
        let hostname = ip_to_string(host_ip);

        // Allocate client slot (reuse empty or push)
        let cn = if let Some(pos) = self.clients.iter().position(|c| c.is_empty()) {
            pos
        } else {
            let pos = self.clients.len();
            self.clients.push(Client::new(pos));
            pos
        };

        let salt = (self.rng.rnd(0x100_0000).wrapping_mul((self.servmillis % 1000) + 1))
            ^ self.rng.rnd(0x100_0000);
        let cc = self.geoip.lookup(host_ip);
        let cseq = self.next_client_seq;
        self.next_client_seq += 1;
        let needsauth = self.ms.use_master || self.pars.mandatory_auth != 0;

        {
            let cl = &mut self.clients[cn];
            cl.reset(self.servmillis);
            cl.ctype = ClientType::TcpIp;
            cl.clientnum = cn;
            cl.clientsequence = cseq;
            cl.peer_id = Some(peer_id);
            cl.hostname = hostname.clone();
            cl.ip = host_ip;
            cl.ip_net = ip_net;
            cl.port = port;
            cl.ip_censored = host_ip & !((1u32 << CLIENTIPCENSOR) - 1);
            cl.connectclock = self.servclock;
            cl.connectmillis = self.servmillis;
            cl.country = cc;
            cl.salt = salt;
            cl.needsauth = needsauth;
        }
        self.peer_to_cn.insert(peer_id, cn);
        self.totalclients += 1;

        self.logger.info(&format!("[{hostname}] client connected (cn {cn})"));
        self.send_serv_info(cn);
    }

    pub fn disconnect_client(&mut self, cn: usize, reason: i32) {
        if cn >= self.clients.len() || self.clients[cn].is_empty() {
            return;
        }
        self.drop_flag_if_held(cn);
        self.clients[cn].state.lastdisc = self.servmillis;

        let hostname = self.clients[cn].hostname.clone();
        let name = self.clients[cn].name.clone();
        let had_welcome = self.clients[cn].haswelcome;
        let peer_opt = self.clients[cn].peer_id;
        let ip_net = self.clients[cn].ip_net;
        let team = self.clients[cn].team;
        let state_copy = self.clients[cn].state.clone();

        if had_welcome && !name.is_empty() {
            self.save_client_score(&name, ip_net, &state_copy, team);
        }

        if let Some(pid) = peer_opt {
            self.peer_to_cn.remove(&pid);
            if reason >= 0 {
                if let Some(peer) = self.host.get_peer_mut(pid) {
                    peer.disconnect(reason as u32);
                }
            }
        }
        self.clients[cn].zap();
        self.totalclients = self.totalclients.saturating_sub(1);

        if reason >= 0 {
            self.logger.info(&format!(
                "[{hostname}] disconnecting client {name} (cn {cn}) ({})",
                disc_reason_str(reason)
            ));
        } else {
            self.logger.info(&format!("[{hostname}] disconnected client {name} (cn {cn})"));
        }

        let mut w = PacketWriter::new();
        w.put_int(SV_CDIS);
        w.put_int(cn as i32);
        self.send_packet(-1, 1, &w.into_vec(), true, -1);

        if self.curvote.is_some() {
            self.evaluate_vote(false);
        }
        if had_welcome && self.sg.mastermode == MM_MATCH {
            self.send_disconnected_scores(-1);
        }
    }

    // ===================== Packet Sending & Worldstate =====================

    pub fn send_packet(&mut self, cn: i32, chan: u8, data: &[u8], reliable: bool, exclude: i32) {
        if data.is_empty() {
            return;
        }
        if cn < 0 && self.sg.recordpackets {
            self.demo_mgr.record_packet(self.sg.gamemillis, chan as i32, data);
        }
        let kind = if reliable {
            PacketKind::Reliable
        } else {
            PacketKind::Unreliable { sequenced: true }
        };
        let pkt = Packet::new(data, kind);
        if cn >= 0 {
            let idx = cn as usize;
            if idx < self.clients.len() && !self.clients[idx].is_empty() {
                if let Some(pid) = self.clients[idx].peer_id {
                    if let Some(peer) = self.host.get_peer_mut(pid) {
                        let _ = peer.send(chan, &pkt);
                    }
                }
            }
        } else {
            for c in &self.clients {
                if c.is_empty() || !c.isauthed || c.clientnum as i32 == exclude {
                    continue;
                }
                if let Some(pid) = c.peer_id {
                    if let Some(peer) = self.host.get_peer_mut(pid) {
                        let _ = peer.send(chan, &pkt);
                    }
                }
            }
        }
    }

    pub fn send_serv_msg(&mut self, msg: &str, cn: i32) {
        let mut w = PacketWriter::new();
        w.put_int(SV_SERVMSG);
        w.put_string(msg);
        self.send_packet(cn, 1, &w.into_vec(), true, -1);
    }

    pub fn send_serv_msg_verb(&mut self, msg: &str, cn: i32) {
        let mut w = PacketWriter::new();
        w.put_int(SV_SERVMSGVERB);
        w.put_string(msg);
        self.send_packet(cn, 1, &w.into_vec(), true, -1);
    }

    /// 25 Hz (40ms) worldstate builder & per-client broadcast (matches `buildworldstate`/`sendworldstate`).
    fn send_worldstate(&mut self) {
        let curtime = self.servmillis - self.last_worldstate_send;
        if curtime < 40 {
            return;
        }
        self.last_worldstate_send += curtime - (curtime % 40);

        let mut pos_slices: Vec<(usize, usize, usize)> = Vec::new(); // (cn, offset, len)
        let mut msg_slices: Vec<(usize, usize, usize)> = Vec::new();
        let mut all_pos: Vec<u8> = Vec::new();
        let mut all_msg: Vec<u8> = Vec::new();

        for c in &mut self.clients {
            if c.is_empty() || !c.isauthed {
                continue;
            }
            c.overflow = 0;
            if !c.position.is_empty() {
                let off = all_pos.len();
                let len = c.position.len();
                all_pos.extend_from_slice(&c.position);
                c.position.clear();
                pos_slices.push((c.clientnum, off, len));
            }
            if !c.messages.is_empty() {
                let off = all_msg.len();
                let mut w = PacketWriter::with_capacity(c.messages.len() + 8);
                w.put_int(SV_CLIENT);
                w.put_int(c.clientnum as i32);
                w.put_uint(c.messages.len() as i32);
                w.put_bytes(&c.messages);
                let wrapped = w.into_vec();
                let len = wrapped.len();
                all_msg.extend_from_slice(&wrapped);
                c.messages.clear();
                msg_slices.push((c.clientnum, off, len));
            }
        }

        if self.sg.recordpackets {
            if !all_pos.is_empty() {
                self.demo_mgr.record_packet(self.sg.gamemillis, 0, &all_pos);
            }
            if !all_msg.is_empty() {
                self.demo_mgr.record_packet(self.sg.gamemillis, 1, &all_msg);
            }
        }

        let pos_total = all_pos.len();
        let msg_total = all_msg.len();
        let mut sent_any = false;

        if pos_total > 0 {
            let mut doubled = Vec::with_capacity(pos_total * 2);
            doubled.extend_from_slice(&all_pos);
            doubled.extend_from_slice(&all_pos);

            for c in &self.clients {
                if c.is_empty() || !c.isauthed {
                    continue;
                }
                let (start, len) = pos_slices
                    .iter()
                    .find(|&&(cn, _, _)| cn == c.clientnum)
                    .map(|&(_, off, l)| (off + l, pos_total - l))
                    .unwrap_or((0, pos_total));
                if len == 0 {
                    continue;
                }
                if let Some(pid) = c.peer_id {
                    if let Some(peer) = self.host.get_peer_mut(pid) {
                        let pkt = Packet::unreliable(&doubled[start..start + len]);
                        let _ = peer.send(0, &pkt);
                        sent_any = true;
                    }
                }
            }
        }

        if msg_total > 0 {
            let mut doubled = Vec::with_capacity(msg_total * 2);
            doubled.extend_from_slice(&all_msg);
            doubled.extend_from_slice(&all_msg);
            let kind = if self.reliable_messages {
                PacketKind::Reliable
            } else {
                PacketKind::Unreliable { sequenced: true }
            };

            for c in &self.clients {
                if c.is_empty() || !c.isauthed {
                    continue;
                }
                let (start, len) = msg_slices
                    .iter()
                    .find(|&&(cn, _, _)| cn == c.clientnum)
                    .map(|&(_, off, l)| (off + l, msg_total - l))
                    .unwrap_or((0, msg_total));
                if len == 0 {
                    continue;
                }
                if let Some(pid) = c.peer_id {
                    if let Some(peer) = self.host.get_peer_mut(pid) {
                        let pkt = Packet::new(&doubled[start..start + len], kind);
                        let _ = peer.send(1, &pkt);
                        sent_any = true;
                    }
                }
            }
        }

        self.reliable_messages = false;
        if sent_any {
            self.host.flush();
        }
        if self.demo_mgr.is_recording() {
            self.sg.recordpackets = true;
        }
    }

    // ===================== Helpers & Client Counts =====================

    pub fn valid_client(&self, cn: i32) -> bool {
        cn >= 0 && (cn as usize) < self.clients.len() && !self.clients[cn as usize].is_empty()
    }

    pub fn num_clients(&self) -> usize {
        self.clients.iter().filter(|c| !c.is_empty()).count()
    }

    pub fn num_active_clients(&self) -> usize {
        self.clients
            .iter()
            .filter(|c| !c.is_empty() && c.isauthed && team_isactive(c.team))
            .count()
    }

    pub fn num_team_clients(&self) -> [usize; 2] {
        let mut counts = [0usize; 2];
        for c in &self.clients {
            if !c.is_empty() && c.isauthed && team_isactive(c.team) {
                counts[team_base(c.team) as usize] += 1;
            }
        }
        counts
    }

    pub fn find_cn_by_ip_net(&self, ip_net: u32) -> Option<usize> {
        self.clients
            .iter()
            .find(|c| !c.is_empty() && c.ip_net == ip_net)
            .map(|c| c.clientnum)
    }

    pub fn client_has_flag(&self, cn: usize) -> Option<usize> {
        if !m_flags(self.sg.smode) {
            return None;
        }
        for i in 0..2 {
            if self.sg.flags[i].state == CTFF_STOLEN && self.sg.flags[i].actor_cn == cn as i32 {
                return Some(i);
            }
        }
        None
    }

    pub fn cur_map(&self) -> Option<&ServerMap> {
        self.map_store.get(&self.sg.smapname)
    }

    pub fn get_motd(&self) -> String {
        if !self.scl.motd.is_empty() {
            self.scl.motd.clone()
        } else {
            self.motd_file.text.clone()
        }
    }

    pub fn current_server_mode_bits(&self) -> i32 {
        (if self.sg.autoteam { 1 } else { 0 })
            | ((self.sg.mastermode & MM_MASK) << 2)
            | (self.sg.matchteamsize << 4)
    }

    pub fn send_server_mode(&mut self) {
        let mut w = PacketWriter::new();
        w.put_int(SV_SERVERMODE);
        w.put_int(self.current_server_mode_bits());
        self.send_packet(-1, 1, &w.into_vec(), true, -1);
    }

    pub fn set_pause_mode(&mut self, mode: i32) {
        self.sg.sispaused = if mode != 0 { 1 } else { 0 };
        let mut w = PacketWriter::new();
        w.put_int(SV_PAUSEMODE);
        w.put_int(self.sg.sispaused);
        self.send_packet(-1, 1, &w.into_vec(), true, -1);
    }

    pub fn update_serv_desc(&mut self, desc: &str, caller_ip_net: u32) {
        let filtered = filter_text(desc, FTXT_SERVDESC, 100);
        if filtered.is_empty() {
            self.sg.servdesc_current = self.scl.servdesc_full.clone();
            self.sg.custom_servdesc = false;
        } else {
            self.sg.servdesc_current = format!("{}{}{}", self.scl.servdesc_pre, filtered, self.scl.servdesc_suf);
            self.sg.servdesc_caller_ip = caller_ip_net;
            self.sg.custom_servdesc = true;
        }
    }

    pub fn update_desc_allowed(&self) -> bool {
        !self.scl.servdesc_pre.is_empty() || !self.scl.servdesc_suf.is_empty()
    }

    // ===================== Saved Scores & Bans =====================

    pub fn save_client_score(&mut self, name: &str, ip_net: u32, cs: &ClientState, team: i32) {
        if let Some(sc) = self.savedscores.iter_mut().find(|s| s.ip_net == ip_net && s.name == name) {
            sc.save(cs, team);
        } else {
            let mut sc = SavedScore::new(name.to_string(), ip_net);
            sc.save(cs, team);
            self.savedscores.push(sc);
        }
    }

    pub fn restore_client_score(&mut self, cn: usize) -> Option<i32> {
        let ip_net = self.clients[cn].ip_net;
        let name = self.clients[cn].name.clone();
        if let Some(sc) = self.savedscores.iter_mut().find(|s| s.valid && s.ip_net == ip_net && s.name == name) {
            let saved_team = sc.team;
            sc.restore(&mut self.clients[cn].state);
            sc.valid = false;
            self.clients[cn].state.reconnections += 1;
            return Some(saved_team);
        }
        None
    }

    pub fn is_banned(&mut self, ip_net: u32, host_ip: u32, pubkey: Option<&[u8; 32]>) -> i32 {
        // Expire old temporary bans
        let ban_time = self.scl.ban_time;
        let now = self.servmillis;
        self.bans.retain(|b| ban_time == 0 || now - b.millis < ban_time);

        for g in &self.gbans {
            if (ip_net & g.mask_net) == g.ip_net {
                return BAN_MASTER;
            }
        }
        if let Some(pk) = pubkey {
            if let Some(v) = self.vitas.map.get(pk) {
                if v.check_date(VS_BAN, self.servclock) {
                    return BAN_VITA;
                }
            }
        }
        if self.ip_blacklist.check_host_ip(host_ip) {
            return BAN_BLACKLIST;
        }
        if let Some(b) = self.bans.iter().find(|b| b.ip_net == ip_net) {
            return b.ban_type;
        }
        BAN_NONE
    }

    pub fn add_ban(&mut self, cn: usize, reason: i32, ban_type: i32) {
        if cn >= self.clients.len() || self.clients[cn].is_empty() {
            return;
        }
        let ip_net = self.clients[cn].ip_net;
        self.bans.push(Ban {
            ip_net,
            millis: self.servmillis,
            ban_type,
        });
        self.disconnect_client(cn, reason);
    }

    // ===================== Map / Game Lifecycle =====================

    pub fn reset_server(&mut self, newname: &str, newmode: i32, newtime: i32) {
        let demo_dir = self.scl.resolve(&self.pars.demo_path);
        if self.demo_mgr.is_recording() {
            let _ = self.demo_mgr.finish_recording(
                self.sg.gamemillis,
                self.sg.minremain,
                &self.keypair,
                self.pars.demo_save != 0,
                &demo_dir,
                self.pars.demo_max_number as usize,
            );
        }
        self.sg.layout = None;
        self.sg.coop_mapdata = None;
        self.sg.smode = newmode;
        self.sg.smapname = newname.to_string();
        self.sg.srvgamesalt = self.rng.rnd(0x100_0000);
        self.sg.minremain = if newtime > 0 { newtime } else { default_game_limit(newmode) };
        self.sg.gamemillis = 0;
        self.sg.gamelimit = self.sg.minremain * 60_000;
        self.sg.arenaround = 0;
        self.sg.arenaroundstartmillis = 0;
        self.sg.interm = 0;
        self.sg.forceintermission = false;
        self.sg.nextmapname.clear();
        self.sg.sents.clear();
        self.sg.sispaused = 0;
        self.sg.recordpackets = false;
        self.map_queued = false;
        self.ctf_reset();

        if self.sg.mastermode == MM_PRIVATE {
            for s in &mut self.savedscores {
                s.valid = false;
            }
        } else {
            self.savedscores.clear();
        }
    }

    pub fn start_game(&mut self, newname: &str, newmode: i32, newtime: i32, notify: bool) {
        let prev_teammode = m_teammode(self.sg.smode);
        let target_name = if newname.is_empty() {
            let (m, _, _) = self.maprot.pick_next(
                &self.map_store.maps,
                self.num_clients(),
                &self.sg.smapname,
                self.servclock,
                &self.pars,
                &mut self.rng,
            );
            m
        } else {
            newname.to_string()
        };

        // Reset custom servdesc if caller is gone
        if self.sg.custom_servdesc && self.find_cn_by_ip_net(self.sg.servdesc_caller_ip).is_none() {
            self.sg.servdesc_current = self.scl.servdesc_full.clone();
            self.sg.custom_servdesc = false;
        }

        self.reset_server(&target_name, newmode, newtime);

        // Load map entities, layout, flag coords
        let (cgzlen, maprev) = if let Some(sm) = self.map_store.get(&target_name).cloned() {
            self.sg.layout = sm.decompress_layout();
            if sm.entstats.hasflags {
                for f in 0..2 {
                    let eidx = sm.entstats.flagents[f] as usize;
                    self.sg.flags[f].x = sm.entities[eidx].x;
                    self.sg.flags[f].y = sm.entities[eidx].y;
                }
            } else {
                for f in 0..2 {
                    self.sg.flags[f].x = -1;
                    self.sg.flags[f].y = -1;
                }
            }
            for e in &sm.entities {
                let mut pe = *e;
                pe.transform_type(newmode);
                let fits = pe.fits_mode(newmode);
                self.sg.sents.push(ServerEntity {
                    ent_type: pe.ent_type,
                    spawned: fits,
                    legalpickup: fits,
                    twice: false,
                    spawntime: 0,
                    x: pe.x,
                    y: pe.y,
                });
            }
            if sm.is_distributable() {
                (sm.cgz_raw.len() as i32, sm.maprevision)
            } else {
                (0, 0)
            }
        } else {
            (0, 0)
        };

        self.logger.info(&format!(
            "starting game: map '{}', mode '{}' ({}), time {} min",
            self.sg.smapname,
            mode_str(newmode, false),
            newmode,
            self.sg.minremain
        ));

        if notify {
            let mut w = PacketWriter::new();
            w.put_int(SV_MAPCHANGE);
            w.put_string(&self.sg.smapname);
            w.put_int(self.sg.smode);
            w.put_int(cgzlen);
            w.put_int(maprev);
            w.put_int(self.sg.srvgamesalt);
            self.send_packet(-1, 1, &w.into_vec(), true, -1);

            if !m_demo(newmode) && !m_coop(newmode) {
                let mut tw = PacketWriter::new();
                tw.put_int(SV_TIMEUP);
                tw.put_int(0);
                tw.put_int(self.sg.gamelimit);
                self.send_packet(-1, 1, &tw.into_vec(), true, -1);
            }
        }

        // Always broadcast SV_ITEMLIST (+ flags)
        let mut iw = PacketWriter::new();
        self.write_item_list(&mut iw);
        self.send_packet(-1, 1, &iw.into_vec(), true, -1);

        if m_arena(newmode) {
            self.distribute_spawns();
        }

        if notify {
            if m_teammode(newmode) {
                if !prev_teammode {
                    self.shuffle_teams(FTR_INFO);
                } else if self.sg.autoteam {
                    self.refill_teams(true, FTR_INFO);
                }
            }
            let cns: Vec<usize> = self
                .clients
                .iter()
                .filter(|c| !c.is_empty())
                .map(|c| c.clientnum)
                .collect();
            for cn in cns {
                self.clients[cn].mapchange(self.servmillis, false);
                self.force_death(cn);
            }
        }

        if self.num_clients() > 0 && m_mp(newmode) && !m_coop(newmode) {
            let welcome = self.build_welcome_packet(None);
            let seq = self.demo_mgr.start_recording(
                &self.sg.smapname,
                newmode,
                &self.sg.servdesc_current,
                &welcome,
            );
            self.sg.demosequence = seq;
        }
        if m_ktf(newmode) {
            self.send_flag_info(0, -1);
            self.send_flag_info(1, -1);
        }
        self.send_disconnected_scores(-1);
    }

    fn reset_server_if_empty(&mut self) {
        if self.num_clients() > 0 {
            return;
        }
        if !self.sg.smapname.is_empty() || self.sg.mastermode != MM_OPEN || !self.sg.autoteam || self.sg.matchteamsize != 0 {
            self.vitas.save_base(
                &self.scl.resolve(&self.scl.vitabasename),
                self.servclock,
                self.pars.vitamaxage,
            );
            self.reset_server("", GMODE_TEAMDEATHMATCH, 10);
            self.sg.matchteamsize = 0;
            self.sg.autoteam = true;
            self.change_master_mode(MM_OPEN);
        }
    }

    fn check_intermission(&mut self) {
        self.sg.minremain = if self.sg.gamemillis >= self.sg.gamelimit || self.sg.forceintermission {
            0
        } else {
            (self.sg.gamelimit - self.sg.gamemillis + 59_999) / 60_000
        };
        let shown_millis = if self.sg.gamemillis >= self.sg.gamelimit || self.sg.forceintermission {
            self.sg.gamelimit
        } else {
            self.sg.gamemillis
        };
        let mut w = PacketWriter::new();
        w.put_int(SV_TIMEUP);
        w.put_int(shown_millis);
        w.put_int(self.sg.gamelimit);
        self.send_packet(-1, 1, &w.into_vec(), true, -1);

        if let Some(seq) = self.demo_mgr.active_sequence() {
            if self.sg.gamemillis > 100_000 {
                self.sg.demosequence = seq;
            }
        }

        if self.sg.interm == 0 && self.sg.minremain <= 0 {
            self.sg.interm = self.sg.gamemillis + 10_000;
            self.sg.forceintermission = false;
            if let Some(tiger) = self.demo_mgr.begin_intermission() {
                let mut cw = PacketWriter::new();
                cw.put_int(SV_DEMOCHECKSUM);
                cw.put_bytes(&tiger);
                self.send_packet(-1, 1, &cw.into_vec(), true, -1);
            }
            self.vitas.dirty = true;
        }
    }

    fn finish_intermission(&mut self) {
        self.sg.interm = 0;
        let demo_dir = self.scl.resolve(&self.pars.demo_path);
        if let Some(seq) = self.demo_mgr.finish_recording(
            self.sg.gamemillis,
            self.sg.minremain,
            &self.keypair,
            self.pars.demo_save != 0,
            &demo_dir,
            self.pars.demo_max_number as usize,
        ) {
            self.sg.demosequence = seq;
        }
        let (next_map, next_mode, next_time) = if !self.sg.nextmapname.is_empty() {
            (self.sg.nextmapname.clone(), self.sg.nextgamemode, -1)
        } else {
            self.maprot.pick_next(
                &self.map_store.maps,
                self.num_clients(),
                &self.sg.smapname,
                self.servclock,
                &self.pars,
                &mut self.rng,
            )
        };
        self.sg.nextmapname.clear();
        self.map_queued = false;
        self.start_game(&next_map, next_mode, next_time, true);
    }

    // ===================== Combat & Event Queue =====================

    fn process_events(&mut self) {
        let gm_millis = self.sg.gamemillis;
        let num_clients = self.clients.len();
        for cn in 0..num_clients {
            if self.clients[cn].is_empty() {
                continue;
            }
            if self.clients[cn].state.akimbomillis > 0
                && self.clients[cn].state.akimbomillis < gm_millis
            {
                self.clients[cn].state.akimbomillis = 0;
                self.clients[cn].state.ps.akimbo = false;
            }

            loop {
                if self.clients[cn].events.is_empty() {
                    break;
                }
                if let Some(ev_millis) = self.clients[cn].events[0].timed_millis() {
                    if ev_millis > gm_millis {
                        break;
                    }
                    if ev_millis < self.clients[cn].lastevent {
                        self.clear_front_event(cn);
                        continue;
                    }
                    self.clients[cn].lastevent = ev_millis;
                }

                // Pop front event and its trailing Hit events
                let ev = self.clients[cn].events.remove(0);
                let mut hits = Vec::new();
                while self.clients[cn].events.first().map_or(false, GameEvent::is_hit) {
                    hits.push(self.clients[cn].events.remove(0));
                }

                match ev {
                    GameEvent::Shot { millis, id, gun, to, .. } => {
                        self.process_shot_event(cn, millis, id, gun, to, hits);
                    }
                    GameEvent::Explode { id, gun, .. } => {
                        self.process_explode_event(cn, id, gun, hits);
                    }
                    GameEvent::Akimbo { millis, .. } => {
                        if self.clients[cn].state.is_alive(gm_millis)
                            && self.clients[cn].state.akimbomillis == 0
                        {
                            self.clients[cn].state.akimbomillis = millis + 30_000;
                        }
                    }
                    GameEvent::Reload { millis, gun, .. } => {
                        self.process_reload_event(cn, millis, gun);
                    }
                    GameEvent::Suicide => {
                        self.server_damage(cn, cn, i32::MAX, GUN_KNIFE, false, Vec3::default());
                    }
                    GameEvent::Pickup { ent } => {
                        if !m_mp(self.sg.smode) || self.clients[cn].state.is_alive(gm_millis) {
                            self.server_pickup(ent, cn);
                        }
                    }
                    GameEvent::Hit { .. } => {}
                }
            }
        }
    }

    fn clear_front_event(&mut self, cn: usize) {
        if self.clients[cn].events.is_empty() {
            return;
        }
        let mut n = 1;
        while n < self.clients[cn].events.len() && self.clients[cn].events[n].is_hit() {
            n += 1;
        }
        self.clients[cn].events.drain(..n);
    }

    fn process_shot_event(
        &mut self,
        cn: usize,
        millis: i32,
        id: i32,
        gun: i32,
        to: Vec3,
        hits: Vec<GameEvent>,
    ) {
        let gm_millis = self.sg.gamemillis;
        {
            let gs = &mut self.clients[cn].state;
            let wait = millis - gs.lastshot;
            if !gs.is_alive(gm_millis)
                || !valid_weapon(gun)
                || wait < gs.ps.gunwait[gun as usize]
                || gs.ps.mag[gun as usize] <= 0
            {
                return;
            }
            if gun == GUN_AKIMBO && gs.akimbomillis < gm_millis {
                return;
            }
            let gi = gun as usize;
            if gun != GUN_KNIFE {
                gs.ps.mag[gi] -= 1;
            }
            for w in &mut gs.ps.gunwait {
                if *w > 0 {
                    *w = (*w - wait).max(0);
                }
            }
            gs.lastshot = millis;
            gs.ps.gunwait[gi] = GUNS[gi].attackdelay;
            if gun == GUN_PISTOL && gs.akimbomillis > gm_millis {
                gs.ps.gunwait[gi] /= 2;
            }
            gs.shotdamage += GUNS[gi].damage * if gun == GUN_SHOTGUN { SGMAXDMGLOC } else { 1 };
        }

        // Broadcast SV_SHOTFX excluding actor
        let mut w = PacketWriter::new();
        w.put_int(SV_SHOTFX);
        w.put_int(cn as i32);
        w.put_int(gun);
        w.put_int((to.x * DMF) as i32);
        w.put_int((to.y * DMF) as i32);
        w.put_int((to.z * DMF) as i32);
        self.send_packet(-1, 1, &w.into_vec(), true, cn as i32);

        if gun == GUN_GRENADE {
            self.clients[cn].state.grenades.add(id);
            return;
        }

        let mut totalrays = 0;
        let maxrays = if gun == GUN_SHOTGUN { 3 * SGRAYS } else { 1 };
        let (mut tothits_c, mut tothits_m, mut tothits_o) = (0, 0, 0);

        for hit in hits {
            let GameEvent::Hit { target, lifesequence, info, dir, .. } = hit else { continue; };
            if !self.valid_client(target) {
                continue;
            }
            let tcn = target as usize;
            if self.clients[tcn].state.state != CS_ALIVE
                || lifesequence != self.clients[tcn].state.lifesequence
            {
                continue;
            }

            let (rays, damage, gib) = if gun == GUN_SHOTGUN {
                let bonusdist = info & 0xFF;
                let nc = (info >> 8) & 0xFF;
                let nm = (info >> 16) & 0xFF;
                let no = ((info as u32) >> 24) as i32;
                tothits_c += nc;
                tothits_m += nm;
                tothits_o += no;
                let rays = nc + nm + no;
                if rays < 1
                    || tothits_c > SGRAYS
                    || tothits_m > SGRAYS
                    || tothits_o > SGRAYS
                    || bonusdist > SGDMGBONUS
                {
                    continue;
                }
                let gib = rays == maxrays;
                let fdamage = (SGDMGTOTAL / (21.0 * 100.0))
                    * (no as f32 * SGCODMG / 10.0
                        + nm as f32 * SGCMDMG / 10.0
                        + nc as f32 * SGCCDMG / 10.0)
                    + bonusdist as f32;
                (rays, fdamage.ceil() as i32, gib)
            } else {
                let mut dmg = GUNS[gun as usize].damage;
                let mut gib = gun == GUN_KNIFE;
                if gun == GUN_SNIPER && info != 0 {
                    gib = true;
                    dmg *= 3;
                }
                (1, dmg, gib)
            };

            totalrays += rays;
            if totalrays > maxrays {
                continue;
            }
            self.server_damage(tcn, cn, damage, gun, gib, dir);
        }
    }

    fn process_explode_event(&mut self, cn: usize, id: i32, gun: i32, hits: Vec<GameEvent>) {
        if gun != GUN_GRENADE {
            return;
        }
        if !self.clients[cn].state.grenades.remove(id) {
            return;
        }
        let mut seen_targets = Vec::new();
        for hit in hits {
            let GameEvent::Hit { target, lifesequence, dist, dir, .. } = hit else { continue; };
            if !self.valid_client(target) || seen_targets.contains(&target) {
                continue;
            }
            let tcn = target as usize;
            if self.clients[tcn].state.state != CS_ALIVE
                || lifesequence != self.clients[tcn].state.lifesequence
                || dist < 0.0
                || dist > EXPDAMRAD
            {
                continue;
            }
            seen_targets.push(target);
            let mut damage = (GUNS[gun as usize].damage as f32 * (1.0 - dist / EXPDAMRAD)) as i32;
            if dir.x + dir.y + dir.z == 0.0 && dist < 2.0 && cn == tcn {
                damage = i32::MAX; // nade suicide
            }
            self.server_damage(tcn, cn, damage, gun, true, dir);
        }
    }

    fn process_reload_event(&mut self, cn: usize, millis: i32, gun: i32) {
        let gm_millis = self.sg.gamemillis;
        {
            let gs = &mut self.clients[cn].state;
            if !gs.is_alive(gm_millis)
                || !valid_weapon(gun)
                || !reloadable_gun(gun)
                || gs.ps.ammo[gun as usize] <= 0
            {
                return;
            }
            if gun == GUN_AKIMBO && gs.akimbomillis < gm_millis {
                return;
            }
            let gi = gun as usize;
            let akimbo = gun == GUN_PISTOL && gs.akimbomillis > millis;
            let mag = (if akimbo { 2 } else { 1 }) * GUNS[gi].magsize;
            let numbullets = gs.ps.ammo[gi].min(mag - gs.ps.mag[gi]);
            if numbullets <= 0 {
                return;
            }
            gs.ps.mag[gi] += numbullets;
            gs.ps.ammo[gi] -= numbullets;

            let wait = millis - gs.lastshot;
            if gs.ps.gunwait[gi] > 0 && wait < gs.ps.gunwait[gi] {
                gs.ps.gunwait[gi] += GUNS[gi].reloadtime;
            } else {
                for w in &mut gs.ps.gunwait {
                    if *w > 0 {
                        *w = (*w - wait).max(0);
                    }
                }
                gs.lastshot = millis;
                gs.ps.gunwait[gi] += GUNS[gi].reloadtime;
            }
        }

        let mut w = PacketWriter::new();
        w.put_int(SV_RELOAD);
        w.put_int(cn as i32);
        w.put_int(gun);
        self.send_packet(-1, 1, &w.into_vec(), true, -1);
    }

    pub fn server_damage(
        &mut self,
        target_cn: usize,
        actor_cn: usize,
        damage: i32,
        gun: i32,
        gib: bool,
        mut hitpush: Vec3,
    ) {
        if m_arena(self.sg.smode)
            && gun == GUN_GRENADE
            && self.sg.arenaroundstartmillis + 2000 > self.sg.gamemillis
            && target_cn != actor_cn
        {
            return;
        }
        let target_team = self.clients[target_cn].team;
        let actor_team = self.clients[actor_cn].team;
        let same_team = isteam(self.sg.smode, target_team, actor_team);

        self.clients[target_cn].state.ps.do_damage(damage, gun);
        let t_armour = self.clients[target_cn].state.ps.armour;
        let t_health = self.clients[target_cn].state.ps.health;

        if damage < i32::MAX {
            self.clients[actor_cn].state.damage += damage;
            let mut w = PacketWriter::new();
            w.put_int(if gib { SV_GIBDAMAGE } else { SV_DAMAGE });
            w.put_int(target_cn as i32);
            w.put_int(actor_cn as i32);
            w.put_int(gun);
            w.put_int(damage);
            w.put_int(t_armour);
            w.put_int(t_health);
            self.send_packet(-1, 1, &w.into_vec(), true, -1);

            if !same_team {
                self.clients[actor_cn].state.enemyfire += damage;
                self.inc_vita(actor_cn, VS_DAMAGE, damage);
            } else if target_cn != actor_cn {
                self.clients[actor_cn].state.friendlyfire += damage;
                self.inc_vita(actor_cn, VS_FRIENDLYDAMAGE, damage);
            }

            if target_cn != actor_cn && !hitpush.is_zero() {
                hitpush.normalize();
                let mut pw = PacketWriter::new();
                pw.put_int(SV_HITPUSH);
                pw.put_int(gun);
                pw.put_int(damage);
                pw.put_int((hitpush.x * DNF) as i32);
                pw.put_int((hitpush.y * DNF) as i32);
                pw.put_int((hitpush.z * DNF) as i32);
                self.send_packet(target_cn as i32, 1, &pw.into_vec(), true, -1);
            }
        }

        if t_health <= 0 {
            self.clients[target_cn].state.deaths += 1;
            self.inc_vita(target_cn, VS_DEATHS, 1);

            let (tk, suic) = if target_cn == actor_cn {
                self.clients[actor_cn].state.frags -= 1;
                self.clients[actor_cn].state.suicides += 1;
                self.inc_vita(actor_cn, VS_SUICIDES, 1);
                (false, true)
            } else if same_team {
                self.clients[actor_cn].state.frags -= 1;
                self.clients[actor_cn].state.teamkills += 1;
                self.inc_vita(actor_cn, VS_TKS, 1);
                (true, false)
            } else {
                let delta = if gib && gun != GUN_GRENADE && gun != GUN_SHOTGUN { 2 } else { 1 };
                self.clients[actor_cn].state.frags += delta;
                self.inc_vita(actor_cn, VS_FRAGS, 1);
                (false, false)
            };

            let actor_frags = self.clients[actor_cn].state.frags;
            let mut dw = PacketWriter::new();
            dw.put_int(if gib { SV_GIBDIED } else { SV_DIED });
            dw.put_int(target_cn as i32);
            dw.put_int(actor_cn as i32);
            dw.put_int(actor_frags);
            dw.put_int(gun);
            self.send_packet(-1, 1, &dw.into_vec(), true, -1);

            let target_flag = self.client_has_flag(target_cn);
            if (suic || tk) && (m_htf(self.sg.smode) || m_ktf(self.sg.smode)) && target_flag.is_some() {
                self.clients[actor_cn].state.flagscore -= 1;
                self.clients[actor_cn].state.antiflags += 1;
                self.inc_vita(actor_cn, VS_ANTIFLAGS, 1);
                let mut fw = PacketWriter::new();
                fw.put_int(SV_FLAGCNT);
                fw.put_int(actor_cn as i32);
                fw.put_int(self.clients[actor_cn].state.flagscore);
                self.send_packet(-1, 1, &fw.into_vec(), true, -1);
            }

            self.clients[target_cn].position.clear();
            self.clients[target_cn].state.state = CS_DEAD;
            self.clients[target_cn].state.lastdeath = self.sg.gamemillis;

            if let Some(fl) = target_flag {
                if m_ctf(self.sg.smode) {
                    self.flag_action(fl, if tk { FA_RESET } else { FA_LOST }, -1);
                } else if m_htf(self.sg.smode) {
                    self.flag_action(fl, FA_LOST, -1);
                } else if m_ktf(self.sg.smode) {
                    self.flag_action(fl, FA_RESET, -1);
                }
            }

            // Auto-kick / auto-ban on excessive teamkills
            if tk {
                let frags = self.clients[actor_cn].state.frags;
                let tks = self.clients[actor_cn].state.teamkills;
                let bt = self.scl.banthreshold;
                let kt = self.scl.kickthreshold;
                if frags < bt || (tks >= -bt && tks * 30_000 > self.sg.gamemillis && frags < 4 * tks) {
                    self.add_ban(actor_cn, DISC_AUTOBAN, BAN_AUTO);
                } else if frags < kt || (tks >= -kt && tks * 60_000 > self.sg.gamemillis && frags < 4 * tks) {
                    self.disconnect_client(actor_cn, DISC_AUTOKICK);
                }
            }
        } else if target_cn != actor_cn && same_team && self.sg.mastermode == MM_OPEN {
            // Non-lethal friendly fire check
            self.clients[actor_cn].ffire += damage;
            if self.clients[actor_cn].ffire > 300
                && self.clients[actor_cn].ffire * 600 > self.sg.gamemillis
            {
                let msg = format!("{} kicked for excessive friendly fire", self.clients[actor_cn].name);
                self.send_serv_msg(&msg, -1);
                self.disconnect_client(actor_cn, DISC_FFKICK);
            }
        }
    }

    pub fn inc_vita(&mut self, cn: usize, stat: usize, amount: i32) {
        if self.clients[cn].has_pubkey {
            let pk = self.clients[cn].pubkey;
            if let Some(v) = self.vitas.map.get_mut(&pk) {
                v.vs[stat] += amount;
                self.vitas.dirty = true;
            }
        }
    }

    pub fn check_vita_date(&self, cn: usize, stat: usize) -> bool {
        if !self.clients[cn].has_pubkey {
            return false;
        }
        self.vitas
            .map
            .get(&self.clients[cn].pubkey)
            .map_or(false, |v| v.check_date(stat, self.servclock))
    }

    // ===================== Spawning & Arena =====================

    pub fn send_spawn(&mut self, cn: usize) {
        if team_isspect(self.clients[cn].team) {
            return;
        }
        let smode = self.sg.smode;
        let gm = self.sg.gamemillis;
        let (ls, health, armour, primary, gunselect, spawnidx, ammo, mag) = {
            let cl = &mut self.clients[cn];
            cl.state.respawn();
            cl.state.ps.spawn_state(smode);
            cl.state.lifesequence += 1;
            cl.state.lastspawn = gm;
            (
                cl.state.lifesequence,
                cl.state.ps.health,
                cl.state.ps.armour,
                cl.state.ps.primary,
                cl.state.ps.gunselect,
                if m_arena(smode) { cl.spawnindex } else { -1 },
                cl.state.ps.ammo,
                cl.state.ps.mag,
            )
        };
        let mut w = PacketWriter::new();
        w.put_int(SV_SPAWNSTATE);
        w.put_int(ls);
        w.put_int(health);
        w.put_int(armour);
        w.put_int(primary);
        w.put_int(gunselect);
        w.put_int(spawnidx);
        for a in ammo {
            w.put_int(a);
        }
        for m in mag {
            w.put_int(m);
        }
        self.send_packet(cn as i32, 1, &w.into_vec(), true, -1);
    }

    pub fn force_death(&mut self, cn: usize) {
        self.clients[cn].state.state = CS_DEAD;
        self.clients[cn].state.lastdeath = self.sg.gamemillis;
        self.clients[cn].position.clear();
        let mut w = PacketWriter::new();
        w.put_int(SV_FORCEDEATH);
        w.put_int(cn as i32);
        self.send_packet(-1, 1, &w.into_vec(), true, -1);
    }

    pub fn can_spawn(&self, cn: usize) -> i32 {
        if cn >= self.clients.len() || self.clients[cn].is_empty() || !self.clients[cn].isauthed {
            return SP_OK_NUM;
        }
        let c = &self.clients[cn];
        if !team_isvalid(c.team) && c.team != TEAM_ANYACTIVE {
            return SP_OK_NUM;
        }
        let min_wait = if m_arena(self.sg.smode) {
            0
        } else if m_flags(self.sg.smode) {
            5000
        } else {
            2000
        };
        let elapsed = if c.state.lastdeath > 0 {
            self.sg.gamemillis - c.state.lastdeath
        } else {
            self.servmillis - c.connectmillis
        };
        if elapsed < min_wait {
            return SP_OK_NUM;
        }
        let failwild = self.totalclients > 3
            && self.sg.gamemillis > 10_000
            && !team_isspect(c.team)
            && (self.servmillis - c.connectmillis < 1000 + c.state.reconnections * 2000);
        if failwild {
            return SP_OK_NUM;
        }
        if !c.isonrightmap {
            return SP_WRONGMAP;
        }
        if self.sg.mastermode == MM_MATCH && self.sg.matchteamsize > 0 {
            if c.team == TEAM_SPECT || (team_isspect(c.team) && !m_teammode(self.sg.smode)) {
                return SP_SPECT;
            }
            if c.team == TEAM_CLA_SPECT || c.team == TEAM_RVSF_SPECT {
                let sizes = self.num_team_clients();
                if sizes[team_base(c.team) as usize] >= self.sg.matchteamsize as usize {
                    return SP_SPECT;
                } else {
                    return SP_REFILLMATCH;
                }
            }
        }
        SP_OK
    }

    fn autospawn_check(&mut self) {
        if self.sg.mastermode != MM_MATCH || self.sg.interm > 0 {
            return;
        }
        let cns: Vec<usize> = self
            .clients
            .iter()
            .filter(|c| {
                !c.is_empty()
                    && c.isauthed
                    && team_isactive(c.team)
                    && (c.state.state == CS_DEAD || c.state.state == CS_SPECTATE)
                    && !c.autospawn
            })
            .map(|c| c.clientnum)
            .collect();
        for cn in cns {
            if self.can_spawn(cn) == SP_OK {
                self.send_spawn(cn);
                self.clients[cn].autospawn = true;
            }
        }
    }

    fn distribute_spawns(&mut self) {
        let mut spawn_counts = [1i32; 3];
        if let Some(sm) = self.cur_map() {
            spawn_counts = [
                sm.entstats.spawns[0].max(1),
                sm.entstats.spawns[1].max(1),
                sm.entstats.spawns[2].max(1),
            ];
        }
        let is_team = m_teammode(self.sg.smode);
        let mut pools: [Vec<i32>; 3] = [Vec::new(), Vec::new(), Vec::new()];
        for k in 0..3 {
            pools[k] = (0..spawn_counts[k]).collect();
        }
        for c in &mut self.clients {
            if c.is_empty() || !c.isauthed || !team_isactive(c.team) {
                continue;
            }
            let slot = if is_team { team_base(c.team) as usize } else { 2 };
            if pools[slot].is_empty() {
                pools[slot] = (0..spawn_counts[slot]).collect();
            }
            let pick = self.rng.rnd(pools[slot].len() as i32) as usize;
            c.spawnindex = pools[slot].swap_remove(pick);
        }
    }

    fn arena_check(&mut self) {
        if self.sg.interm > 0 || self.sg.gamemillis < self.sg.arenaround || self.num_active_clients() == 0 {
            return;
        }
        if self.sg.arenaround != 0 {
            self.sg.arenaround = 0;
            self.sg.arenaroundstartmillis = self.sg.gamemillis;
            self.distribute_spawns();
            self.check_item_spawns(60_000);
            let cns: Vec<usize> = self
                .clients
                .iter()
                .filter(|c| !c.is_empty() && c.isauthed && team_isactive(c.team) && c.isonrightmap)
                .map(|c| c.clientnum)
                .collect();
            for cn in cns {
                self.send_spawn(cn);
            }
            return;
        }

        let mut alive: Option<usize> = None;
        let mut dead = false;
        let mut lastdeath = 0;
        let is_team = m_teammode(self.sg.smode);

        for c in &self.clients {
            if c.is_empty() || !c.isauthed || !team_isactive(c.team) {
                continue;
            }
            if c.state.state == CS_ALIVE
                || ((c.state.state == CS_DEAD || c.state.state == CS_SPECTATE) && c.state.lastspawn >= 0)
            {
                if let Some(prev) = alive {
                    if !is_team || self.clients[prev].team != c.team {
                        return; // Round still in progress
                    }
                } else {
                    alive = Some(c.clientnum);
                }
            } else if c.state.lastspawn < 0 {
                dead = true;
                if c.state.lastdeath > lastdeath {
                    lastdeath = c.state.lastdeath;
                }
            }
        }

        if self.sg.autoteam && is_team && self.sg.mastermode != MM_MATCH {
            let sizes = self.num_team_clients();
            if (sizes[0] == 0 && sizes[1] > 1) || (sizes[1] == 0 && sizes[0] > 1) {
                self.refill_teams(true, FTR_AUTOTEAM);
            }
        }

        if !dead || self.sg.gamemillis < lastdeath + 500 {
            return;
        }

        let mut w = PacketWriter::new();
        w.put_int(SV_ARENAWIN);
        w.put_int(alive.map_or(-1, |cn| cn as i32));
        self.send_packet(-1, 1, &w.into_vec(), true, -1);
        self.sg.arenaround = self.sg.gamemillis + 5000;
        if self.sg.autoteam && is_team {
            self.refill_teams(true, FTR_AUTOTEAM);
        }
    }

    // ===================== Items & Pickups =====================

    fn item_spawn_time(&self, item_type: u8) -> i32 {
        let n = self.num_active_clients();
        let np = if n < 3 { 4 } else if n > 4 { 2 } else { 3 };
        let secs = match item_type {
            I_CLIPS | I_AMMO => np * 2,
            I_GRENADE => np + 5,
            I_HEALTH => np * 5,
            I_HELMET | I_ARMOUR => 25,
            I_AKIMBO => 60,
            _ => 10,
        };
        secs * 1000
    }

    pub fn server_pickup(&mut self, idx: i32, cn: usize) {
        if idx < 0 || (idx as usize) >= self.sg.sents.len() {
            return;
        }
        let ei = idx as usize;
        if !self.sg.sents[ei].spawned {
            return;
        }
        let ent_type = self.sg.sents[ei].ent_type;
        let ex = self.sg.sents[ei].x as f32;
        let ey = self.sg.sents[ei].y as f32;

        {
            let cl = &self.clients[cn];
            if cl.state.state != CS_ALIVE || !cl.state.ps.can_pickup(ent_type) {
                return;
            }
            let dist = cl.state.o.dist_xy(ex, ey);
            let delay = 9.0 + (cl.ping as f32) * 0.02 + (cl.spj as f32) * 0.025;
            if dist > 1.5 * delay {
                return;
            }
        }

        let mut w = PacketWriter::new();
        w.put_int(SV_ITEMACC);
        w.put_int(idx);
        w.put_int(cn as i32);
        self.send_packet(-1, 1, &w.into_vec(), true, -1);

        self.clients[cn].state.ps.pickup(ent_type);
        if m_lss(self.sg.smode) && ent_type == I_GRENADE {
            self.clients[cn].state.ps.pickup(ent_type);
        }

        let spawntime = if !m_lms(self.sg.smode) {
            self.item_spawn_time(ent_type)
        } else {
            0
        };
        self.sg.sents[ei].spawned = false;
        self.sg.sents[ei].spawntime = spawntime;
    }

    fn check_item_spawns(&mut self, diff: i32) {
        if diff <= 0 {
            return;
        }
        let mut spawned_indices = Vec::new();
        for (i, e) in self.sg.sents.iter_mut().enumerate() {
            if e.spawntime > 0 {
                e.spawntime -= diff;
                if e.spawntime <= 0 {
                    e.spawntime = 0;
                    e.spawned = true;
                    spawned_indices.push(i as i32);
                }
            }
        }
        for idx in spawned_indices {
            let mut w = PacketWriter::new();
            w.put_int(SV_ITEMSPAWN);
            w.put_int(idx);
            self.send_packet(-1, 1, &w.into_vec(), true, -1);
        }
    }

    // ===================== Flag Modes (CTF / HTF / KTF) =====================

    fn ctf_reset(&mut self) {
        let idle = if m_ktf(self.sg.smode) { self.rng.rnd(2) as usize } else { 99 };
        for i in 0..2 {
            self.sg.flags[i].state = if i == idle { CTFF_IDLE } else { CTFF_INBASE };
            self.sg.flags[i].actor_cn = -1;
            self.sg.flags[i].lastupdate = -1;
            self.sg.flags[i].stolentime = 0;
        }
    }

    pub fn drop_flag_if_held(&mut self, cn: usize) {
        if let Some(fl) = self.client_has_flag(cn) {
            self.flag_action(fl, if m_ktf(self.sg.smode) { FA_RESET } else { FA_LOST }, -1);
        }
    }

    fn check_flag_distance(&self, flag: usize, cn: usize) -> bool {
        let c = &self.clients[cn];
        if c.ping > 1000 || c.spj > 100 {
            return false;
        }
        let f = &self.sg.flags[flag];
        let (fx, fy) = if f.state == CTFF_INBASE {
            (f.x as f32, f.y as f32)
        } else if f.state == CTFF_DROPPED {
            (f.pos[0], f.pos[1])
        } else {
            return false;
        };
        let dist = c.state.o.dist_xy(fx, fy);
        let delay = 9.0 + (c.ping as f32) * 0.02 + (c.spj as f32) * 0.025;
        dist < 1.5 * delay
    }

    pub fn flag_action(&mut self, flag: usize, action: i32, mut actor: i32) {
        if flag > 1 || !m_flags(self.sg.smode) {
            return;
        }
        let opp = flag ^ 1;
        let smode = self.sg.smode;
        let mut score = 0;
        let mut message = FM_NUM;
        let mut abort = false;

        let actor_valid_alive = |s: &Self, a: i32| -> bool {
            s.valid_client(a)
                && s.clients[a as usize].state.state == CS_ALIVE
                && team_isactive(s.clients[a as usize].team)
        };

        if m_ctf(smode) || m_htf(smode) {
            match action {
                FA_STEAL | FA_PICKUP => {
                    let want_state = if action == FA_STEAL { CTFF_INBASE } else { CTFF_DROPPED };
                    if actor_valid_alive(self, actor)
                        && self.sg.flags[flag].state == want_state
                        && self.check_flag_distance(flag, actor as usize)
                    {
                        let tb = team_base(self.clients[actor as usize].team) as usize;
                        let allowed_flag = if m_ctf(smode) { tb ^ 1 } else { tb };
                        if flag == allowed_flag {
                            self.sg.flags[flag].state = CTFF_STOLEN;
                            self.sg.flags[flag].actor_cn = actor;
                            message = FM_PICKUP;
                        } else {
                            abort = true;
                        }
                    } else {
                        abort = true;
                    }
                }
                FA_LOST | FA_DROP => {
                    if actor == -1 {
                        actor = self.sg.flags[flag].actor_cn;
                    }
                    if self.sg.flags[flag].state == CTFF_STOLEN && self.sg.flags[flag].actor_cn == actor {
                        self.sg.flags[flag].state = CTFF_DROPPED;
                        if self.valid_client(actor) {
                            let o = self.clients[actor as usize].state.o;
                            self.sg.flags[flag].pos = [o.x, o.y, o.z];
                        }
                        self.sg.flags[flag].actor_cn = -1;
                        message = if action == FA_LOST { FM_LOST } else { FM_DROP };
                    } else {
                        abort = true;
                    }
                }
                FA_RETURN => {
                    if self.sg.flags[flag].state == CTFF_DROPPED && !m_htf(smode) {
                        self.sg.flags[flag].state = CTFF_INBASE;
                        self.sg.flags[flag].actor_cn = -1;
                        message = FM_RETURN;
                    } else {
                        abort = true;
                    }
                }
                FA_SCORE => {
                    if m_ctf(smode) {
                        if self.sg.flags[flag].state == CTFF_STOLEN
                            && self.sg.flags[flag].actor_cn == actor
                            && self.sg.flags[opp].state == CTFF_INBASE
                            && actor_valid_alive(self, actor)
                            && self.check_flag_distance(opp, actor as usize)
                        {
                            score = 1;
                            message = FM_SCORE;
                            self.sg.flags[flag].state = CTFF_INBASE;
                            self.sg.flags[flag].actor_cn = -1;
                        } else {
                            abort = true;
                        }
                    } else {
                        // HTF score on dropped enemy flag
                        if self.sg.flags[flag].state == CTFF_DROPPED
                            && actor_valid_alive(self, actor)
                            && self.check_flag_distance(flag, actor as usize)
                        {
                            score = if self.sg.flags[opp].state == CTFF_STOLEN { 1 } else { 0 };
                            if self.sg.flags[opp].actor_cn == actor {
                                score *= 2;
                            }
                            message = if score > 0 { FM_SCORE } else { FM_SCOREFAIL };
                            self.sg.flags[flag].state = CTFF_INBASE;
                            self.sg.flags[flag].actor_cn = -1;
                        } else {
                            abort = true;
                        }
                    }
                }
                FA_RESET => {
                    self.sg.flags[flag].state = CTFF_INBASE;
                    self.sg.flags[flag].actor_cn = -1;
                    message = FM_RESET;
                }
                _ => abort = true,
            }
        } else if m_ktf(smode) {
            let mut do_reset = false;
            match action {
                FA_STEAL => {
                    if actor_valid_alive(self, actor)
                        && self.sg.flags[flag].state == CTFF_INBASE
                        && self.check_flag_distance(flag, actor as usize)
                    {
                        self.sg.flags[flag].state = CTFF_STOLEN;
                        self.sg.flags[flag].actor_cn = actor;
                        self.sg.flags[flag].stolentime = self.sg.gamemillis;
                        message = FM_PICKUP;
                    } else {
                        abort = true;
                    }
                }
                FA_SCORE => {
                    if actor == -1 && self.sg.flags[flag].state == CTFF_STOLEN {
                        let carrier = self.sg.flags[flag].actor_cn;
                        if actor_valid_alive(self, carrier) {
                            actor = carrier;
                            score = 1;
                            message = FM_KTFSCORE;
                        } else {
                            do_reset = true;
                        }
                    } else {
                        abort = true;
                    }
                }
                FA_LOST | FA_DROP | FA_RESET => {
                    do_reset = true;
                }
                _ => abort = true,
            }
            if do_reset {
                if self.sg.flags[flag].state == CTFF_STOLEN {
                    actor = self.sg.flags[flag].actor_cn;
                    message = FM_LOST;
                } else {
                    message = FM_RESET;
                }
                self.sg.flags[flag].state = CTFF_IDLE;
                self.sg.flags[flag].actor_cn = -1;
                self.sg.flags[opp].state = CTFF_INBASE;
                self.sg.flags[opp].actor_cn = -1;
                self.send_flag_info(opp, -1);
            }
        }

        if abort {
            self.send_flag_info(0, -1);
            self.send_flag_info(1, -1);
            return;
        }

        if score > 0 && self.valid_client(actor) {
            let acn = actor as usize;
            self.clients[acn].state.flagscore += score;
            self.clients[acn].state.goodflags += score;
            self.inc_vita(acn, VS_FLAGS, score);
            let mut fw = PacketWriter::new();
            fw.put_int(SV_FLAGCNT);
            fw.put_int(actor);
            fw.put_int(self.clients[acn].state.flagscore);
            self.send_packet(-1, 1, &fw.into_vec(), true, -1);
        }

        self.sg.flags[flag].lastupdate = self.sg.gamemillis;
        self.send_flag_info(flag, -1);
        if message < FM_NUM {
            self.send_flag_msg(flag, message, actor);
        }
    }

    fn update_flag_timers(&mut self) {
        if !m_flags(self.sg.smode) {
            return;
        }
        let smode = self.sg.smode;
        let gm = self.sg.gamemillis;
        let has_flags = self.cur_map().map_or(false, |m| m.entstats.hasflags);

        for i in 0..2 {
            let state = self.sg.flags[i].state;
            let last = self.sg.flags[i].lastupdate;
            if state == CTFF_DROPPED && gm - last > if m_ctf(smode) { 30_000 } else { 10_000 } {
                self.flag_action(i, FA_RESET, -1);
            } else if m_htf(smode) && state == CTFF_INBASE && gm - last > if has_flags { 10_000 } else { 1000 } {
                self.htf_force_flag(i);
            } else if m_ktf(smode) && state == CTFF_STOLEN && gm - last > 15_000 {
                self.flag_action(i, FA_SCORE, -1);
            }
        }
        if m_ktf(smode) {
            let active = (0..2).any(|i| matches!(self.sg.flags[i].state, CTFF_INBASE | CTFF_STOLEN));
            if !active {
                let pick = self.rng.rnd(2) as usize;
                self.flag_action(pick, FA_RESET, -1);
            }
        }
    }

    fn htf_force_flag(&mut self, flag: usize) {
        let mut best_hp = -1;
        let mut candidates = Vec::new();
        for c in &self.clients {
            if c.is_empty() || !c.isauthed || c.state.state != CS_ALIVE || c.team != flag as i32 {
                continue;
            }
            if c.state.ps.health > best_hp {
                best_hp = c.state.ps.health;
                candidates.clear();
                candidates.push(c.clientnum);
            } else if c.state.ps.health == best_hp {
                candidates.push(c.clientnum);
            }
        }
        if candidates.is_empty() {
            return;
        }
        let pick = candidates[self.rng.rnd(candidates.len() as i32) as usize];
        self.sg.flags[flag].state = CTFF_STOLEN;
        self.sg.flags[flag].actor_cn = pick as i32;
        self.sg.flags[flag].lastupdate = self.sg.gamemillis;
        self.send_flag_info(flag, -1);
        self.send_flag_msg(flag, FM_PICKUP, pick as i32);
    }

    // ===================== Teams, Mastermode & Balancing =====================

    pub fn change_master_mode(&mut self, newmode: i32) {
        let oldmode = self.sg.mastermode;
        self.sg.mastermode = newmode.clamp(0, MM_NUM - 1);
        self.send_disconnected_scores(-1);
        if oldmode == MM_MATCH && self.sg.mastermode != MM_MATCH {
            let to_spec: Vec<usize> = self
                .clients
                .iter()
                .filter(|c| !c.is_empty() && (c.team == TEAM_CLA_SPECT || c.team == TEAM_RVSF_SPECT))
                .map(|c| c.clientnum)
                .collect();
            for cn in to_spec {
                self.update_client_team(cn, TEAM_SPECT, FTR_SILENTFORCE);
            }
        }
        if self.sg.mastermode == MM_MATCH && self.sg.matchteamsize > 0 {
            self.enforce_match_team_size();
        }
        self.send_server_mode();
    }

    pub fn enforce_match_team_size(&mut self) {
        if self.sg.mastermode != MM_MATCH || self.sg.matchteamsize <= 0 {
            return;
        }
        let limit = self.sg.matchteamsize as usize;
        for t in [TEAM_CLA, TEAM_RVSF] {
            let members: Vec<usize> = self
                .clients
                .iter()
                .filter(|c| !c.is_empty() && c.team == t)
                .map(|c| c.clientnum)
                .collect();
            for &cn in members.iter().skip(limit) {
                self.update_client_team(cn, team_tospec(t), FTR_SILENTFORCE);
            }
        }
    }

    pub fn update_client_team(&mut self, cn: usize, mut newteam: i32, ftr: i32) -> bool {
        if cn >= self.clients.len() || self.clients[cn].is_empty() {
            return false;
        }
        let oldteam = self.clients[cn].team;
        if ftr == FTR_PLAYERWISH
            && self.sg.mastermode == MM_OPEN
            && self.clients[cn].state.forced
            && newteam < TEAM_SPECT
            && team_base(oldteam) != team_base(newteam)
        {
            return false;
        }

        if newteam == TEAM_ANYACTIVE {
            if self.sg.mastermode == MM_MATCH && oldteam < TEAM_SPECT {
                newteam = team_base(oldteam);
            } else {
                let sizes = self.num_team_clients();
                if self.sg.autoteam && sizes[0] != sizes[1] {
                    newteam = if sizes[0] < sizes[1] { TEAM_CLA } else { TEAM_RVSF };
                } else {
                    let sum = self.calc_scores();
                    if sum == 0 {
                        newteam = self.rng.rnd(2);
                    } else {
                        let mut ts = [0i32; 2];
                        for c in &self.clients {
                            if !c.is_empty() && team_isactive(c.team) {
                                ts[team_base(c.team) as usize] += c.at3_score;
                            }
                        }
                        newteam = if ts[0] <= ts[1] { TEAM_CLA } else { TEAM_RVSF };
                    }
                }
            }
        }

        if !team_isvalid(newteam) {
            return false;
        }

        if ftr == FTR_PLAYERWISH {
            if self.sg.mastermode == MM_MATCH
                && self.sg.matchteamsize > 0
                && m_teammode(self.sg.smode)
                && newteam != TEAM_SPECT
                && oldteam != TEAM_SPECT
                && team_base(oldteam) != team_base(newteam)
            {
                return false;
            }
            if team_isactive(newteam) {
                if !m_teammode(self.sg.smode) && self.clients[cn].state.state == CS_ALIVE {
                    return false;
                }
                let sizes = self.num_team_clients();
                if self.sg.mastermode == MM_MATCH && self.sg.matchteamsize > 0 {
                    if sizes[newteam as usize] >= self.sg.matchteamsize as usize {
                        return false;
                    }
                } else if m_teammode(self.sg.smode)
                    && self.sg.autoteam
                    && sizes[newteam as usize] > sizes[(newteam ^ 1) as usize]
                {
                    return false;
                }
            } else if !(self.sg.mastermode == MM_MATCH && m_teammode(self.sg.smode)) {
                newteam = TEAM_SPECT;
            }
        }

        if newteam == oldteam && ftr != FTR_INFO {
            return false;
        }

        if newteam != oldteam {
            self.drop_flag_if_held(cn);
        }
        self.clients[cn].team = newteam;
        if ftr == FTR_SILENTFORCE {
            self.clients[cn].state.forced = true;
        }
        if ftr != FTR_INFO && (team_isspect(newteam) || (team_isactive(newteam) && team_isactive(oldteam))) {
            self.force_death(cn);
        }

        let sent_ftr = if ftr == FTR_SILENTFORCE { FTR_INFO } else { ftr };
        let mut w = PacketWriter::new();
        w.put_int(SV_SETTEAM);
        w.put_int(cn as i32);
        w.put_int(newteam | (sent_ftr << 4));
        self.send_packet(-1, 1, &w.into_vec(), true, -1);

        if ftr != FTR_INFO && !team_isspect(newteam) && team_isspect(oldteam) {
            self.send_spawn(cn);
        }
        if team_isspect(newteam) {
            self.clients[cn].state.state = CS_SPECTATE;
            self.clients[cn].state.lastdeath = self.sg.gamemillis;
        }
        true
    }

    pub fn calc_scores(&mut self) -> i32 {
        let np = self.num_active_clients() as i32;
        if np == 0 {
            return 0;
        }
        let mut vitasum = 0i32;
        let mut matchsum = 0i32;
        let mut nsp = 0i32;
        let mut vita_scores = vec![0i32; self.clients.len()];
        let mut match_scores = vec![0i32; self.clients.len()];

        for c in &self.clients {
            if c.is_empty() || !c.isauthed || !team_isactive(c.team) {
                continue;
            }
            if c.has_pubkey {
                if let Some(v) = self.vitas.map.get(&c.pubkey) {
                    if v.vs[VS_MINUTESACTIVE] > 0 {
                        let vs = ((v.vs[VS_FRAGS] * 100 + v.vs[VS_DAMAGE] * 2 + v.vs[VS_FLAGS] * 10)
                            - (v.vs[VS_DEATHS] * 50
                                + v.vs[VS_FRIENDLYDAMAGE] * 3
                                + v.vs[VS_ANTIFLAGS] * 15
                                + v.vs[VS_TKS] * 100
                                + v.vs[VS_SUICIDES] * 100))
                            / v.vs[VS_MINUTESACTIVE];
                        vita_scores[c.clientnum] = vs;
                        vitasum += vs;
                    }
                }
            }
            let cs = &c.state;
            let ms = (cs.frags * 100 + cs.enemyfire * 2 + cs.goodflags * 10)
                - (cs.deaths * 50 + cs.friendlyfire * 3 + cs.antiflags * 15 + cs.teamkills * 100 + cs.suicides * 100);
            match_scores[c.clientnum] = ms;
            matchsum += ms;
            if ms < 100 {
                nsp += 1;
            }
        }

        if vitasum / np > self.shuffleskillthreshold {
            for c in &mut self.clients {
                c.at3_score = vita_scores[c.clientnum];
            }
            vitasum
        } else if matchsum > -100 * np || nsp >= np / 2 {
            0
        } else {
            for c in &mut self.clients {
                c.at3_score = match_scores[c.clientnum];
            }
            matchsum
        }
    }

    pub fn shuffle_teams(&mut self, ftr: i32) {
        let sum = self.calc_scores();
        let mut active: Vec<usize> = self
            .clients
            .iter()
            .filter(|c| !c.is_empty() && c.isauthed && team_isactive(c.team))
            .map(|c| c.clientnum)
            .collect();
        if active.len() < 2 {
            return;
        }
        if sum == 0 {
            // Fisher-Yates random shuffle
            for i in (1..active.len()).rev() {
                let j = self.rng.rnd((i + 1) as i32) as usize;
                active.swap(i, j);
            }
            for (idx, &cn) in active.iter().enumerate() {
                self.update_client_team(cn, (idx & 1) as i32, ftr);
            }
        } else {
            active.sort_by_key(|&cn| self.clients[cn].at3_score);
            let base = team_base(self.clients[active[0]].team);
            for (idx, &cn) in active.iter().enumerate() {
                let t = if idx == active.len() - 1 && (active.len() & 1) == 1 {
                    ((idx - 1) & 1) as i32 ^ base
                } else {
                    (idx & 1) as i32 ^ base
                };
                self.update_client_team(cn, t, ftr);
            }
        }
        if m_ctf(self.sg.smode) || m_htf(self.sg.smode) {
            self.flag_action(0, FA_RESET, -1);
            self.flag_action(1, FA_RESET, -1);
        }
    }

    pub fn refill_teams(&mut self, now: bool, ftr: i32) -> bool {
        if self.sg.mastermode == MM_MATCH {
            return false;
        }
        let sizes = self.num_team_clients();
        let diff = (sizes[0] as i32 - sizes[1] as i32).abs();
        let all = sizes[0] + sizes[1];
        if diff <= 1 {
            self.last_eventeams_millis = self.sg.gamemillis;
            return false;
        }
        if !now
            && self.sg.gamemillis - self.last_eventeams_millis <= 8000 + (all as i32) * 1000
            && diff <= 2 + (all as i32) / 10
        {
            return false;
        }
        let big = if sizes[0] > sizes[1] { TEAM_CLA } else { TEAM_RVSF };
        let small = big ^ 1;
        let moves = (diff / 2) as usize;
        let mut moved = false;
        for _ in 0..moves {
            let candidate = self
                .clients
                .iter()
                .filter(|c| {
                    !c.is_empty()
                        && c.isauthed
                        && c.team == big
                        && self.client_has_flag(c.clientnum).is_none()
                })
                .min_by_key(|c| {
                    let recent_pen = if c.at3_lastforce > 0 && self.servmillis - c.at3_lastforce < 300_000 {
                        10_000
                    } else {
                        0
                    };
                    recent_pen + c.state.frags
                })
                .map(|c| c.clientnum);
            if let Some(cn) = candidate {
                self.clients[cn].at3_lastforce = self.servmillis;
                self.update_client_team(cn, small, ftr);
                moved = true;
            }
        }
        moved
    }

    // ===================== Voting =====================

    pub fn evaluate_vote(&mut self, force_end: bool) {
        let Some(v) = self.curvote.as_ref() else { return; };
        let mut yes = 0;
        let mut no = 0;
        let mut neutral = 0;
        let mut admin_vote = VOTE_NEUTRAL;

        for c in &self.clients {
            if c.is_empty() || !c.isauthed {
                continue;
            }
            match c.vote {
                VOTE_YES => yes += 1,
                VOTE_NO => no += 1,
                _ => neutral += 1,
            }
            if c.role >= CR_ADMIN && c.vote != VOTE_NEUTRAL {
                admin_vote = c.vote;
            }
        }

        let total = yes + no + neutral;
        let min_time = self.servmillis - v.callmillis > 10_000;
        let yes_cond = (min_time && (yes - no) as f32 > 0.34 * total as f32 && self.totalclients > 4)
            || (yes as f32 > 0.51 * total as f32);
        let owner_valid = self.valid_client(v.owner as i32);
        let no_cond = force_end || !owner_valid || no >= yes + neutral || admin_vote == VOTE_NO;
        let boot_cond = v.boot == 0
            || (self.valid_client(v.num1) && self.clients[v.num1 as usize].ip_net == v.target_ip_net);
        let owner_is_admin = owner_valid && self.clients[v.owner].role >= CR_ADMIN;

        let outcome = if (yes_cond || owner_is_admin || admin_vote == VOTE_YES) && boot_cond {
            VOTE_YES
        } else if no_cond || (min_time && !boot_cond) {
            VOTE_NO
        } else {
            VOTE_NEUTRAL
        };

        if outcome == VOTE_NEUTRAL {
            return;
        }

        let vote_taken = self.curvote.take().unwrap();
        for c in &mut self.clients {
            c.vote = VOTE_NEUTRAL;
        }

        let mut w = PacketWriter::new();
        w.put_int(SV_VOTERESULT);
        w.put_int(outcome);
        self.send_packet(-1, 1, &w.into_vec(), true, -1);

        if outcome == VOTE_YES {
            if self.valid_client(vote_taken.owner as i32) {
                self.clients[vote_taken.owner].lastvotecall = 0;
            }
            self.logger.info(&format!("vote passed: {}", vote_taken.desc));
            self.perform_action(vote_taken.action);
        } else {
            self.logger.info(&format!("vote failed: {}", vote_taken.desc));
        }
    }

    pub fn perform_action(&mut self, action: ServerAction) {
        match action {
            ServerAction::Kick { ip_net, .. } => {
                if let Some(cn) = self.find_cn_by_ip_net(ip_net) {
                    self.disconnect_client(cn, DISC_VOTEKICK);
                }
            }
            ServerAction::Ban { ip_net, .. } => {
                if let Some(cn) = self.find_cn_by_ip_net(ip_net) {
                    self.add_ban(cn, DISC_VOTEBAN, BAN_VOTE);
                }
            }
            ServerAction::RemoveBans => {
                self.bans.clear();
            }
            ServerAction::MasterMode { mode } => {
                self.change_master_mode(mode);
            }
            ServerAction::AutoTeam { enable } => {
                self.sg.autoteam = enable;
                self.send_server_mode();
                if m_teammode(self.sg.smode) && enable {
                    self.refill_teams(true, FTR_AUTOTEAM);
                }
            }
            ServerAction::ForceTeam { cn, team } => {
                self.update_client_team(cn, team, FTR_SILENTFORCE);
            }
            ServerAction::GiveAdmin { cn } => {
                self.change_client_role(cn, CR_ADMIN, None, true);
            }
            ServerAction::Map { map, mode, time, queue } => {
                if queue {
                    self.sg.nextgamemode = mode;
                    self.sg.nextmapname = map;
                    self.map_queued = true;
                } else if self.num_clients() > 2
                    && self.sg.smode >= GMODE_TEAMDEATHMATCH
                    && self.sg.smode != GMODE_COOPEDIT
                    && (self.sg.gamemillis > self.sg.gamelimit / 4 || self.scl.demo_interm)
                {
                    self.sg.forceintermission = true;
                    self.sg.nextgamemode = mode;
                    self.sg.nextmapname = map;
                } else {
                    self.start_game(&map, mode, time, true);
                }
            }
            ServerAction::RecordDemo { .. } => {}
            ServerAction::ClearDemos { demo } => {
                self.demo_mgr.clear_demos(demo);
            }
            ServerAction::ServerDesc { desc, caller_ip_net } => {
                self.update_serv_desc(&desc, caller_ip_net);
            }
            ServerAction::ShuffleTeams => {
                let mut w = PacketWriter::new();
                w.put_int(SV_SERVERMODE);
                w.put_int(self.current_server_mode_bits() | AT_SHUFFLE);
                self.send_packet(-1, 1, &w.into_vec(), true, -1);
                self.shuffle_teams(FTR_AUTOTEAM);
                self.vitas.dirty = true;
            }
            ServerAction::Pause { mode } => {
                self.set_pause_mode(mode);
            }
        }
    }

    pub fn change_client_role(&mut self, cn: usize, role: i32, pwd: Option<&str>, force: bool) {
        if cn >= self.clients.len() || self.clients[cn].is_empty() {
            return;
        }
        if role == CR_DEFAULT {
            self.clients[cn].role = CR_DEFAULT;
            self.send_serv_op_info(-1);
            return;
        }
        let ok = force
            || self.check_vita_date(cn, VS_ADMIN)
            || self.check_vita_date(cn, VS_OWNER)
            || pwd.map_or(false, |p| {
                matches!(
                    self.passwords.check(
                        &self.clients[cn].name,
                        p,
                        self.clients[cn].salt,
                        self.clients[cn].ip_net,
                        self.servmillis
                    ),
                    Some(false)
                )
            });
        if !ok {
            self.disconnect_client(cn, DISC_SOPLOGINFAIL);
            return;
        }
        // Only one admin at a time
        for c in &mut self.clients {
            c.role = CR_DEFAULT;
        }
        self.clients[cn].role = role;
        self.send_serv_op_info(-1);
        self.send_ip_list(cn, None);
        if self.curvote.is_some() {
            self.evaluate_vote(false);
        }
    }

    // ===================== Periodic Checks & Maintenance =====================

    fn check_afk(&mut self) {
        self.next_afk_check = self.servmillis + 7000;
        if self.totalclients < 5
            || (self.totalclients < self.scl.maxclients && !m_teammode(self.sg.smode))
        {
            return;
        }
        let mut to_kick = Vec::new();
        for c in &self.clients {
            if c.is_empty()
                || c.role > CR_DEFAULT
                || c.connectmillis + 60_000 > self.servmillis
                || self.client_has_flag(c.clientnum).is_some()
            {
                continue;
            }
            let dead_afk = c.state.state == CS_DEAD
                && !m_arena(self.sg.smode)
                && (c.state.lastdeath + self.scl.afk_limit) < self.sg.gamemillis;
            let alive_afk = c.state.state == CS_ALIVE
                && c.state.lastclaction > 0
                && (c.state.lastclaction + self.scl.afk_limit) < self.sg.gamemillis;
            if dead_afk || alive_afk {
                to_kick.push((c.clientnum, c.name.clone()));
            }
        }
        for (cn, name) in to_kick {
            self.send_serv_msg(&format!("{name} is afk"), -1);
            self.disconnect_client(cn, DISC_AFK);
        }
    }

    fn check_demo_transmissions(&mut self) {
        if let Some((cseq, pkt)) = self.demo_mgr.pop_next_transmission() {
            if let Some(cn) = self
                .clients
                .iter()
                .find(|c| !c.is_empty() && c.clientsequence == cseq)
                .map(|c| c.clientnum)
            {
                self.send_packet(cn as i32, 2, &pkt, true, -1);
            }
        }
    }

    fn reload_configs(&mut self) {
        if self.pars.load_file(&self.scl.resolve(&self.scl.parfilepath)) {
            self.pars.apply_cli_overrides(&self.scl);
        }
        if self.maprot.load_file(&self.scl.resolve(&self.scl.maprotfile)) {
            self.maprot.apply_to_maps(&mut self.map_store.maps, self.pars.hx_modeinfo_mask());
        }
        self.passwords.load_file(&self.scl.resolve(&self.scl.pwdfile));
        self.ip_blacklist.load_file(&self.scl.resolve(&self.scl.blfile));
        self.geoip.load_file(&self.scl.resolve(&self.scl.geoipfile));
        self.nick_blacklist.load_file(&self.scl.resolve(&self.scl.nbfile));
        self.forbidden.load_file(&self.scl.resolve(&self.scl.forbidden));
        self.server_info.load_file(&self.scl.resolve(&format!("{}_en.txt", self.scl.infopath)));
        self.motd_file.load_file(&self.scl.resolve(&format!("{}_en.txt", self.scl.motdpath)));
        self.vitas.check_updates(&self.scl.resolve(&self.scl.vitabasename), self.servclock);
    }

    fn minute_status_tick(&mut self) {
        let gm = self.sg.smode;
        let clock = self.servclock;
        if (0..GMODE_NUM as i32).contains(&gm) && self.num_clients() > 0 {
            self.maprot.mode_last_played[gm as usize] = clock;
            if let Some(m) = self.map_store.get_mut(&self.sg.smapname) {
                m.last_played = clock;
                m.mode_last_played[gm as usize] = clock;
            }
        }
        let mut to_inc_conn = Vec::new();
        let mut to_inc_act = Vec::new();
        for c in &self.clients {
            if c.is_empty() || !c.isauthed {
                continue;
            }
            to_inc_conn.push(c.clientnum);
            if team_isactive(c.team) {
                to_inc_act.push(c.clientnum);
            }
        }
        for cn in to_inc_conn {
            self.inc_vita(cn, VS_MINUTESCONNECTED, 1);
        }
        for cn in to_inc_act {
            self.inc_vita(cn, VS_MINUTESACTIVE, 1);
        }
        if self.scl.loggamestatus && self.num_clients() > 0 {
            self.logger.info(&format!(
                "Status: {} clients, map '{}', mode '{}', {} min remain",
                self.num_clients(),
                self.sg.smapname,
                mode_str(self.sg.smode, true),
                self.sg.minremain
            ));
        }
    }

    fn poll_master_and_pongs(&mut self) {
        let ctx = PongContext {
            protocol_version: PROTOCOL_VERSION,
            mode: self.sg.smode,
            num_players: self.num_clients() as i32,
            min_remain: self.sg.minremain,
            map_name: &self.sg.smapname,
            serv_desc: &self.sg.servdesc_current,
            serv_millis: self.servmillis,
            is_interm: self.sg.interm > 0,
            master_mode: self.sg.mastermode,
            max_clients: self.scl.maxclients,
            has_password: !self.scl.serverpassword.is_empty(),
            clients: &self.clients,
            bans: &self.bans,
            ip_blacklist: &self.ip_blacklist,
            server_info: &self.server_info,
            chokelog: &self.chokelog,
            serv_pubkey_hex: &self.keypair.pubkey_hex,
            has_ssk: self.keypair.has_custom_key,
            server_port: self.scl.serverport,
        };
        let cmds = self.ms.poll(&ctx, &mut self.logger);
        for cmd in cmds {
            match cmd {
                MasterCommand::ClearGbans => self.gbans.clear(),
                MasterCommand::AddGban { ip_net, mask_net } => {
                    self.gbans.push(GlobalBan { ip_net, mask_net });
                }
            }
        }
    }
}
