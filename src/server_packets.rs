use crate::client::*;
use crate::config::NickWhitelistResult;
use crate::constants::*;
use crate::crypto::{bin_to_hex, ed25519_verify, gen_pwd_hash};
use crate::map::peek_map_revision;
use crate::protocol::*;
use crate::server::Server;
use crate::vote::{role_conf, ServerAction, VoteInfo};

impl Server {
    // ===================== Outgoing Packet Builders =====================

    pub fn send_serv_info(&mut self, cn: usize) {
        let cl = &self.clients[cn];
        let mut w = PacketWriter::new();
        w.put_int(SV_SERVINFO);
        w.put_int(cn as i32);
        w.put_int(PROTOCOL_VERSION);
        w.put_int(if cl.needsauth { 1 } else { 0 });
        w.put_int(if !self.scl.serverpassword.is_empty() { 1 } else { 0 });
        w.put_int(cl.salt);
        w.put_ip4(self.servownip);
        w.put_ip4(cl.ip);
        w.put_ip4(cl.ip_censored);
        w.put_int(cl.connectclock);
        w.put_int(cl.country[0] as i32);
        w.put_int(cl.country[1] as i32);
        w.put_bytes(&self.keypair.pubkey);
        self.send_packet(cn as i32, 1, &w.into_vec(), true, -1);
    }

    pub fn write_item_list(&self, w: &mut PacketWriter) {
        w.put_int(SV_ITEMLIST);
        for (i, e) in self.sg.sents.iter().enumerate() {
            if e.spawned {
                w.put_int(i as i32);
            }
        }
        w.put_int(-1);
        if m_flags(self.sg.smode) {
            for f in 0..2 {
                self.write_flag_info(w, f);
            }
        }
    }

    pub fn write_flag_info(&self, w: &mut PacketWriter, flag: usize) {
        let f = &self.sg.flags[flag];
        w.put_int(SV_FLAGINFO);
        w.put_int(flag as i32);
        w.put_int(f.state);
        match f.state {
            CTFF_STOLEN => w.put_int(f.actor_cn),
            CTFF_DROPPED => {
                for p in f.pos {
                    w.put_uint((p * DMF) as i32);
                }
            }
            _ => {}
        }
    }

    pub fn send_flag_info(&mut self, flag: usize, receiver: i32) {
        let mut w = PacketWriter::new();
        self.write_flag_info(&mut w, flag);
        self.send_packet(receiver, 1, &w.into_vec(), true, -1);
    }

    pub fn send_flag_msg(&mut self, flag: usize, message: i32, actor: i32) {
        let mut w = PacketWriter::new();
        w.put_int(SV_FLAGMSG);
        w.put_int(flag as i32);
        w.put_int(message);
        w.put_int(actor);
        if message == FM_KTFSCORE {
            let secs = (self.sg.gamemillis - self.sg.flags[flag].stolentime) / 1000;
            w.put_int(secs);
        }
        self.send_packet(-1, 1, &w.into_vec(), true, -1);
    }

    pub fn write_init_client(&self, w: &mut PacketWriter, cn: usize) {
        let c = &self.clients[cn];
        w.put_int(SV_INITCLIENT);
        w.put_int(cn as i32);
        w.put_string(&c.name);
        w.put_int(c.skin[0]);
        w.put_int(c.skin[1]);
        w.put_int(c.team);
        w.put_int(c.maxroll);
        w.put_int(c.maxrolleffect);
        w.put_int(c.ffov);
        w.put_int(c.scopefov);
        w.put_int(c.ip_censored as i32);
    }

    pub fn send_init_client(&mut self, cn: usize) {
        let mut w = PacketWriter::new();
        self.write_init_client(&mut w, cn);
        self.send_packet(-1, 1, &w.into_vec(), true, cn as i32);
    }

    pub fn send_serv_op_info(&mut self, receiver: i32) {
        let op = self.clients.iter().find(|c| !c.is_empty() && c.role > CR_DEFAULT);
        let mut w = PacketWriter::new();
        w.put_int(SV_SERVOPINFO);
        if let Some(c) = op {
            w.put_int(c.clientnum as i32);
            w.put_int(c.role);
        } else {
            w.put_int(-1);
            w.put_int(-1);
        }
        self.send_packet(receiver, 1, &w.into_vec(), true, -1);
    }

    pub fn send_ip_list(&mut self, receiver: usize, only_cn: Option<usize>) {
        if receiver >= self.clients.len() || self.clients[receiver].role < CR_ADMIN {
            return;
        }
        let mut w = PacketWriter::new();
        w.put_int(SV_IPLIST);
        for c in &self.clients {
            if c.is_empty() || !c.isauthed {
                continue;
            }
            if let Some(t) = only_cn {
                if c.clientnum != t {
                    continue;
                }
            }
            w.put_int(c.clientnum as i32);
            w.put_int(c.ip as i32);
        }
        w.put_int(-1);
        self.send_packet(receiver as i32, 1, &w.into_vec(), true, -1);
    }

    pub fn send_disconnected_scores(&mut self, receiver: i32) {
        let mut w = PacketWriter::new();
        w.put_int(SV_DISCSCORES);
        if self.sg.mastermode == MM_MATCH {
            for s in &self.savedscores {
                if s.valid {
                    w.put_int(s.team);
                    w.put_string(&s.name);
                    w.put_int(s.flagscore);
                    w.put_int(s.frags);
                    w.put_int(s.deaths);
                }
            }
        }
        w.put_int(-1);
        self.send_packet(receiver, 1, &w.into_vec(), true, -1);
    }

    /// Builds compound `SV_WELCOME` packet (`welcomepacket`, `server.cpp:2920-2993`).
    pub fn build_welcome_packet(&mut self, target_cn: Option<usize>) -> Vec<u8> {
        let mut w = PacketWriter::new();
        let has_map = !self.sg.smapname.is_empty() && !m_demo(self.sg.smode);
        w.put_int(SV_WELCOME);
        w.put_int(if has_map { self.num_clients() as i32 } else { -1 });

        if has_map {
            let (cgzlen, maprev) = self
                .cur_map()
                .filter(|m| m.is_distributable())
                .map(|m| (m.cgz_raw.len() as i32, m.maprevision))
                .unwrap_or((0, 0));
            w.put_int(SV_MAPCHANGE);
            w.put_string(&self.sg.smapname);
            w.put_int(self.sg.smode);
            w.put_int(cgzlen);
            w.put_int(maprev);
            w.put_int(self.sg.srvgamesalt);

            if !m_coop(self.sg.smode) {
                w.put_int(SV_TIMEUP);
                let shown = if self.sg.gamemillis >= self.sg.gamelimit || self.sg.forceintermission {
                    self.sg.gamelimit
                } else {
                    self.sg.gamemillis
                };
                w.put_int(shown);
                w.put_int(self.sg.gamelimit);
            }
            self.write_item_list(&mut w);
        }

        if let Some(cn) = target_cn {
            if self.clients.iter().any(|c| !c.is_empty() && c.role > CR_DEFAULT) {
                self.send_serv_op_info(cn as i32);
            }
            let team = self.clients[cn].team;
            w.put_int(SV_SETTEAM);
            w.put_int(cn as i32);
            w.put_int(team | (FTR_INFO << 4));
            w.put_int(SV_FORCEDEATH);
            w.put_int(cn as i32);
            // Also notify others of forcedeath
            let mut fdw = PacketWriter::new();
            fdw.put_int(SV_FORCEDEATH);
            fdw.put_int(cn as i32);
            self.send_packet(-1, 1, &fdw.into_vec(), true, cn as i32);
        }

        if target_cn.is_none() || self.clients.len() > 1 {
            // SV_RESUME
            w.put_int(SV_RESUME);
            for c in &self.clients {
                if c.is_empty() || Some(c.clientnum) == target_cn {
                    continue;
                }
                w.put_int(c.clientnum as i32);
                w.put_int(c.state.state);
                w.put_int(c.state.lifesequence);
                w.put_int(c.state.ps.primary);
                w.put_int(c.state.ps.gunselect);
                w.put_int(c.state.flagscore);
                w.put_int(c.state.frags);
                w.put_int(c.state.deaths);
                w.put_int(c.state.ps.health);
                w.put_int(c.state.ps.armour);
                w.put_int(c.state.teamkills);
                for a in c.state.ps.ammo {
                    w.put_int(a);
                }
                for m in c.state.ps.mag {
                    w.put_int(m);
                }
            }
            w.put_int(-1);

            // SV_INITCLIENT for other authed clients
            for c in &self.clients {
                if c.is_empty() || !c.isauthed || Some(c.clientnum) == target_cn {
                    continue;
                }
                self.write_init_client(&mut w, c.clientnum);
            }
        }

        w.put_int(SV_SERVERMODE);
        w.put_int(self.current_server_mode_bits());
        w.put_int(SV_PAUSEMODE);
        w.put_int(self.sg.sispaused);

        let motd = self.get_motd();
        if !motd.is_empty() {
            w.put_int(SV_TEXT);
            w.put_string(&motd);
        }

        w.into_vec()
    }

    pub fn send_welcome(&mut self, cn: usize, chan: u8) {
        let pkt = self.build_welcome_packet(Some(cn));
        self.send_packet(cn as i32, chan, &pkt, true, -1);
        self.clients[cn].haswelcome = true;
    }

    // ===================== Incoming Packet Dispatcher =====================

    pub fn process_packet(&mut self, sender: usize, chan: u8, data: &[u8]) {
        if sender >= self.clients.len() || self.clients[sender].is_empty() {
            return;
        }
        let mut p = PacketReader::new(data);

        // Pre-auth gate
        if !self.clients[sender].isauthed {
            if chan == 0 {
                return;
            }
            if chan != 1 {
                self.disconnect_client(sender, DISC_TAGT);
                return;
            }
            let first_type = p.get_int();
            if p.overread() {
                self.disconnect_client(sender, DISC_EOP);
                return;
            }
            match first_type {
                SV_SERVINFO_RESPONSE => {
                    self.handle_servinfo_response(sender, &mut p);
                    return;
                }
                SV_CONNECT => {
                    if !self.handle_connect(sender, &mut p) {
                        return;
                    }
                    // Authenticated! Fall through to process any remaining messages in this packet.
                }
                _ => {
                    self.disconnect_client(sender, DISC_TAGT);
                    return;
                }
            }
        }

        // Main message loop
        while p.remaining() > 0 && !p.overread() {
            if self.clients[sender].is_empty() {
                return;
            }
            let msg_start = p.pos;
            let msg_type = p.get_int();
            if p.overread() {
                self.disconnect_client(sender, DISC_EOP);
                return;
            }

            // checktype()
            if msg_type < 0 || msg_type >= SV_NUM || is_server_only_msg(msg_type) {
                self.disconnect_client(sender, DISC_TAGT);
                return;
            }
            if is_edit_msg(msg_type) && self.sg.smode != GMODE_COOPEDIT {
                self.disconnect_client(sender, DISC_TAGT);
                return;
            }
            self.clients[sender].overflow += 1;
            if self.clients[sender].overflow >= 200 {
                self.disconnect_client(sender, DISC_OVERFLOW);
                return;
            }
            if is_last_client_action(msg_type) {
                self.clients[sender].state.lastclaction = self.sg.gamemillis;
            }

            match msg_type {
                SV_POS => {
                    if !self.handle_pos(sender, &mut p, msg_start) {
                        return;
                    }
                }
                SV_POSC | SV_POSC2 | SV_POSC3 | SV_POSC4 => {
                    if !self.handle_posc(sender, msg_type, &mut p, msg_start) {
                        return;
                    }
                }
                SV_TEXT | SV_TEXTME => self.handle_text(sender, msg_type, &mut p),
                SV_TEAMTEXT | SV_TEAMTEXTME => self.handle_team_text(sender, msg_type, &mut p),
                SV_TEXTPRIVATE => self.handle_private_text(sender, &mut p),
                SV_VOICECOM | SV_VOICECOMTEAM => self.handle_voicecom(sender, msg_type, &mut p),
                SV_SHOOT => self.handle_shoot(sender, &mut p),
                SV_EXPLODE => self.handle_explode(sender, &mut p),
                SV_SUICIDE => self.clients[sender].add_event(GameEvent::Suicide),
                SV_AKIMBO => {
                    let id = p.get_int();
                    let millis = self.set_event_millis(sender, id);
                    self.clients[sender].add_event(GameEvent::Akimbo { millis, id });
                }
                SV_RELOAD => {
                    let id = p.get_int();
                    let gun = p.get_int();
                    let millis = self.set_event_millis(sender, id);
                    self.clients[sender].add_event(GameEvent::Reload { millis, id, gun });
                }
                SV_TRYSPAWN => self.handle_tryspawn(sender),
                SV_SPAWN => self.handle_spawn(sender, &mut p),
                SV_ITEMPICKUP => {
                    let ent = p.get_int();
                    if self.sg.arenaround == 0 || self.sg.arenaround - self.sg.gamemillis > 2000 {
                        self.clients[sender].add_event(GameEvent::Pickup { ent });
                    }
                }
                SV_PING => {
                    let millis = p.get_int();
                    let mut w = PacketWriter::new();
                    w.put_int(SV_PONG);
                    w.put_int(millis);
                    self.send_packet(sender as i32, 1, &w.into_vec(), false, -1);
                }
                SV_CLIENTPING => {
                    let ping = p.get_int();
                    let cl = &mut self.clients[sender];
                    cl.ping = if cl.ping == 9999 { ping } else { (cl.ping * 4 + ping) / 5 };
                    cl.messages.extend_from_slice(&data[msg_start..p.pos]);
                }
                SV_EDITBLOCK => {
                    for _ in 0..5 {
                        let _ = p.get_uint();
                    }
                    if p.get_gzbuf().is_some() {
                        self.clients[sender].messages.extend_from_slice(&data[msg_start..p.pos]);
                    }
                }
                SV_SENDMAP => self.handle_sendmap(sender, &mut p),
                SV_RECVMAP => self.handle_recvmap(sender),
                SV_REMOVEMAP => self.handle_removemap(sender, &mut p),
                SV_WEAPCHANGE => {
                    let gun = p.get_int();
                    if valid_weapon(gun) {
                        self.clients[sender].state.ps.gunselect = gun;
                        self.clients[sender].messages.extend_from_slice(&data[msg_start..p.pos]);
                    }
                }
                SV_PRIMARYWEAP => {
                    let gun = p.get_int();
                    if valid_weapon(gun) {
                        self.clients[sender].state.ps.nextprimary = gun;
                    }
                }
                SV_FLAGACTION => {
                    let action = p.get_int();
                    let flag = p.get_int();
                    if m_flags(self.sg.smode) && (0..=1).contains(&flag) && (0..=FA_NUM).contains(&action) {
                        self.flag_action(flag as usize, action, sender as i32);
                    }
                }
                SV_SETADMIN => {
                    let claim = p.get_int();
                    let pwd = if claim != 0 {
                        Some(p.get_string(MAXTRANS))
                    } else {
                        None
                    };
                    self.change_client_role(
                        sender,
                        if claim != 0 { CR_ADMIN } else { CR_DEFAULT },
                        pwd.as_deref(),
                        false,
                    );
                }
                SV_CALLVOTE => self.handle_callvote(sender, &mut p, msg_start),
                SV_VOTE => self.handle_vote(sender, &mut p, msg_start),
                SV_SPECTCN => {
                    let scn = p.get_int();
                    self.clients[sender].spectcn = scn;
                    self.clients[sender].messages.extend_from_slice(&data[msg_start..p.pos]);
                }
                SV_LISTDEMOS => {
                    let pkt = self.demo_mgr.build_list_packet();
                    self.send_packet(sender as i32, 1, &pkt, true, -1);
                }
                SV_GETDEMO => {
                    let mut seq = p.get_int();
                    if seq < 1 {
                        seq = self.sg.demosequence;
                    }
                    let cseq = self.clients[sender].clientsequence;
                    if let Err(msg) = self.demo_mgr.request_demo(seq, cseq) {
                        self.send_serv_msg(msg, sender as i32);
                    }
                }
                SV_SWITCHNAME => self.handle_switch_name(sender, &mut p),
                SV_SWITCHSKIN => {
                    let s0 = p.get_int();
                    let s1 = p.get_int();
                    self.clients[sender].skin = [s0, s1];
                    self.clients[sender].messages.extend_from_slice(&data[msg_start..p.pos]);
                    self.check_profile_spam(sender);
                }
                SV_SWITCHTEAM => {
                    let req = p.get_int();
                    let target_team = if team_isvalid(req) { req } else { TEAM_SPECT };
                    if !self.update_client_team(sender, target_team, FTR_PLAYERWISH) {
                        let mut w = PacketWriter::new();
                        w.put_int(SV_TEAMDENY);
                        w.put_int(req);
                        self.send_packet(sender as i32, 1, &w.into_vec(), true, -1);
                    }
                }
                SV_EXTENSION => self.handle_extension(sender, &mut p),
                SV_MAPIDENT => {
                    self.handle_mapident(sender, &mut p);
                    self.clients[sender].messages.extend_from_slice(&data[msg_start..p.pos]);
                }
                SV_DEMOSIGNATURE => {
                    let _ = p.get_int();
                    let _ = p.get_ip4();
                    let _ = p.get_bytes(64);
                    if !p.overread() {
                        self.clients[sender].messages.extend_from_slice(&data[msg_start..p.pos]);
                    }
                }
                SV_PAUSEMODE => {}
                SV_GETVITA => self.handle_getvita(sender, &mut p),
                other => {
                    // Fixed-size relayed messages (SV_SOUND, SV_THROWNADE, SV_EDITMODE, SV_EDITENT, SV_EDITXY, SV_EDITARCH, SV_EDITD, SV_EDITE, SV_NEWMAP)
                    let sz = msg_size_lookup(other);
                    if sz <= 0 {
                        self.disconnect_client(sender, DISC_TAGT);
                        return;
                    }
                    for _ in 1..sz {
                        let _ = p.get_int();
                    }
                    if p.overread() {
                        self.disconnect_client(sender, DISC_EOP);
                        return;
                    }
                    self.clients[sender].messages.extend_from_slice(&data[msg_start..p.pos]);
                }
            }
        }
    }

    // ===================== Auth Handshake & Connect =====================

    fn handle_servinfo_response(&mut self, sender: usize, p: &mut PacketReader<'_>) {
        let clientsalt = p.get_int();
        let clientclock = p.get_int();
        let curpeerport = p.get_int();
        let curpeerip = p.get_ip4();
        let wantauth = p.get_int();
        if p.overread() {
            self.disconnect_client(sender, DISC_EOP);
            return;
        }

        let needsauth = self.clients[sender].needsauth;
        if (wantauth == 0 && needsauth)
            || (self.servownip != 0 && self.servownip != curpeerip && self.pars.auth_verify_ip != 0)
        {
            self.disconnect_client(sender, DISC_AUTH);
            return;
        }

        if wantauth == 0 {
            let mut w = PacketWriter::new();
            w.put_int(SV_SERVINFO_CONTD);
            w.put_int(0);
            self.send_packet(sender as i32, 1, &w.into_vec(), true, -1);
            return;
        }

        let Some(pk_slice) = p.get_bytes(32) else {
            self.disconnect_client(sender, DISC_EOP);
            return;
        };
        let Some(sig_slice) = p.get_bytes(64) else {
            self.disconnect_client(sender, DISC_EOP);
            return;
        };
        let mut client_pk = [0u8; 32];
        let mut client_sig = [0u8; 64];
        client_pk.copy_from_slice(pk_slice);
        client_sig.copy_from_slice(sig_slice);

        let cl = &self.clients[sender];
        let cc_str = std::str::from_utf8(&cl.country).unwrap_or("--");
        let challenge = format!(
            "SERVINFOCHALLENGE<({}) cn: {} c: {} ({}) s: {}:{} {} st: {} ct: {} ({})>",
            cl.salt,
            sender,
            ip_to_string(cl.ip_censored),
            cc_str,
            ip_to_string(self.servownip),
            curpeerport,
            self.keypair.pubkey_hex,
            cl.connectclock,
            clientclock,
            clientsalt
        );

        if !ed25519_verify(&client_pk, challenge.as_bytes(), &client_sig) {
            self.logger.warn(&format!("[{}] Ed25519 auth verification failed", cl.hostname));
            self.disconnect_client(sender, DISC_AUTH);
            return;
        }

        let sig_hex = bin_to_hex(&client_sig);
        let server_msg = format!("SERVINFOSIGNED<{sig_hex}>");
        let server_sig = self.keypair.sign(server_msg.as_bytes());

        // Lookup / create Vita record
        let host_ip = self.clients[sender].ip;
        let cc = self.clients[sender].country;
        let clock = self.servclock;
        let (datecodes, clan, pubcom) = {
            let v = self.vitas.map.entry(client_pk).or_default();
            if v.vs[VS_FIRSTLOGIN] == 0 {
                v.vs[VS_FIRSTLOGIN] = clock;
            }
            v.vs[VS_LASTLOGIN] = clock;
            v.add_ip(host_ip);
            v.add_cc(cc);
            self.vitas.dirty = true;
            (v.datecodes_mask(clock), v.clan.clone(), v.publiccomment.clone())
        };

        let cl_mut = &mut self.clients[sender];
        cl_mut.has_pubkey = true;
        cl_mut.pubkey = client_pk;
        cl_mut.pubkey_hex = bin_to_hex(&client_pk);
        cl_mut.needsauth = true;

        let mut w = PacketWriter::new();
        w.put_int(SV_SERVINFO_CONTD);
        w.put_int(1);
        w.put_bytes(&server_sig);
        w.put_int(datecodes);
        w.put_string(&clan);
        w.put_string(&pubcom);
        self.send_packet(sender as i32, 1, &w.into_vec(), true, -1);
    }

    fn handle_connect(&mut self, sender: usize, p: &mut PacketReader<'_>) -> bool {
        let acversion = p.get_int();
        let acbuildtype = p.get_int();
        let raw_name = p.get_string(MAXNAMELEN + 1);
        let pwd = p.get_string(MAXTRANS);
        let raw_lang = p.get_string(3);
        let wantrole = p.get_int();
        let nextprimary = p.get_int();
        let skin0 = p.get_int();
        let skin1 = p.get_int();
        let maxroll = p.get_int();
        let maxrolleffect = p.get_int();
        let ffov = p.get_int();
        let scopefov = p.get_int();
        if p.overread() {
            self.disconnect_client(sender, DISC_EOP);
            return false;
        }

        let mut name = filter_text(&raw_name, FTXT_PLAYERNAME, MAXNAMELEN);
        if name.is_empty() {
            name = "unarmed".to_string();
        }
        let lang = filter_lang(&raw_lang);

        let host_ip = self.clients[sender].ip;
        let ip_net = self.clients[sender].ip_net;
        let port = self.clients[sender].port;
        let salt = self.clients[sender].salt;
        let pubkey_opt = if self.clients[sender].has_pubkey {
            Some(self.clients[sender].pubkey)
        } else {
            None
        };

        // Update vita name history
        if let Some(pk) = pubkey_opt {
            if let Some(v) = self.vitas.map.get_mut(&pk) {
                v.add_name(&name);
                self.vitas.dirty = true;
            }
        }

        // Duplicate (ip, port) check
        let dup_cn = self
            .clients
            .iter()
            .find(|c| !c.is_empty() && c.clientnum != sender && c.ip_net == ip_net && c.port == port)
            .map(|c| c.clientnum);
        if let Some(dcn) = dup_cn {
            self.disconnect_client(dcn, DISC_DUP);
        }

        let mut ban_type = self.is_banned(ip_net, host_ip, pubkey_opt.as_ref());
        let vitawhitelist = self.check_vita_date(sender, VS_WHITELISTED);
        if vitawhitelist && ban_type != BAN_MASTER {
            ban_type = BAN_NONE;
        }
        let banned = ban_type != BAN_NONE;
        let srvfull = self.num_clients() > self.scl.maxclients;
        let srvprivate = self.sg.mastermode == MM_PRIVATE;

        // Check nick whitelist / blacklist
        let nwl = self.nick_blacklist.check_whitelist(&name, host_ip, &pwd, salt);
        let badnick = matches!(nwl, NickWhitelistResult::IpFail | NickWhitelistResult::PwdFail)
            || (nwl == NickWhitelistResult::Unlisted
                && self.nick_blacklist.check_blacklist(&name).is_some());

        let match_reconnect = self.sg.mastermode == MM_MATCH
            && self
                .savedscores
                .iter()
                .any(|s| s.valid && s.ip_net == ip_net && s.name == name);

        let admin_pwd_res = if ban_type != BAN_MASTER {
            self.passwords.check(&name, &pwd, salt, ip_net, self.servmillis)
        } else {
            None
        };
        let vita_admin = ban_type != BAN_MASTER
            && wantrole == CR_ADMIN
            && (self.check_vita_date(sender, VS_ADMIN) || self.check_vita_date(sender, VS_OWNER));

        let mut grant_role = CR_DEFAULT;

        if match_reconnect && !banned {
            // Allowed match reconnect
        } else if badnick {
            self.disconnect_client(sender, DISC_BADNICK);
            return false;
        } else if let Some(denyadmin) = admin_pwd_res {
            if !denyadmin && wantrole == CR_ADMIN {
                grant_role = CR_ADMIN;
            }
            if ban_type == BAN_VOTE {
                self.bans.retain(|b| b.ip_net != ip_net);
            }
            if srvfull {
                if let Some(victim) = self.pick_client_to_boot_for_admin(sender) {
                    self.disconnect_client(victim, DISC_MAXCLIENTS);
                }
            }
        } else if vita_admin {
            grant_role = CR_ADMIN;
            if srvfull {
                if let Some(victim) = self.pick_client_to_boot_for_admin(sender) {
                    self.disconnect_client(victim, DISC_MAXCLIENTS);
                }
            }
        } else if !self.scl.serverpassword.is_empty() && !(srvprivate || srvfull || banned) {
            let expected = gen_pwd_hash(&name, &self.scl.serverpassword, salt);
            if pwd != expected {
                self.disconnect_client(sender, DISC_WRONGPW);
                return false;
            }
        } else if srvprivate {
            self.disconnect_client(sender, DISC_PRIVATE);
            return false;
        } else if srvfull {
            self.disconnect_client(sender, DISC_MAXCLIENTS);
            return false;
        } else if banned {
            let reason = if ban_type == BAN_BLACKLIST { DISC_BLACKLISTED } else { DISC_BANNED };
            self.disconnect_client(sender, reason);
            return false;
        }

        // Accept client!
        {
            let cl = &mut self.clients[sender];
            cl.acversion = acversion;
            cl.acbuildtype = acbuildtype;
            cl.name = name.clone();
            cl.pwd = pwd;
            cl.lang = lang;
            cl.state.ps.nextprimary = if valid_weapon(nextprimary) { nextprimary } else { GUN_ASSAULT };
            cl.skin = [skin0, skin1];
            cl.maxroll = maxroll;
            cl.maxrolleffect = maxrolleffect;
            cl.ffov = ffov;
            cl.scopefov = scopefov;
            cl.isauthed = true;
            cl.team = TEAM_SPECT;
        }

        // Start a game automatically if first client joins an idle server
        if self.sg.smapname.is_empty() {
            let (map, mode, time) = self.maprot.pick_next(
                &self.map_store.maps,
                self.num_clients(),
                "",
                self.servclock,
                &self.pars,
                &mut self.rng,
            );
            self.start_game(&map, mode, time, false);
        }

        // Restore saved score if any
        if let Some(saved_team) = self.restore_client_score(sender) {
            if team_isvalid(saved_team) {
                self.clients[sender].team = saved_team;
            }
        } else if self.sg.mastermode != MM_MATCH {
            let assigned = if m_teammode(self.sg.smode) {
                let sizes = self.num_team_clients();
                if sizes[0] <= sizes[1] { TEAM_CLA } else { TEAM_RVSF }
            } else {
                self.rng.rnd(2)
            };
            self.clients[sender].team = assigned;
        }

        self.logger.info(&format!(
            "[{}] {} logged in (cn {sender}, version {acversion})",
            self.clients[sender].hostname, name
        ));

        self.send_welcome(sender, 1);
        self.send_init_client(sender);

        if grant_role > CR_DEFAULT {
            self.change_client_role(sender, grant_role, None, true);
        } else {
            // Send new client's IP to any existing admin
            let admins: Vec<usize> = self
                .clients
                .iter()
                .filter(|c| !c.is_empty() && c.role >= CR_ADMIN)
                .map(|c| c.clientnum)
                .collect();
            for acn in admins {
                self.send_ip_list(acn, Some(sender));
            }
        }

        if let Some(ref v) = self.curvote {
            let (mut yes, mut no) = (0, 0);
            for c in &self.clients {
                if !c.is_empty() {
                    if c.vote == VOTE_YES { yes += 1; }
                    else if c.vote == VOTE_NO { no += 1; }
                }
            }
            let pkt = v.build_callvote_packet(yes, no);
            self.send_packet(sender as i32, 1, &pkt, true, -1);
        }

        true
    }

    fn pick_client_to_boot_for_admin(&self, exclude: usize) -> Option<usize> {
        self.clients
            .iter()
            .filter(|c| !c.is_empty() && c.clientnum != exclude && c.role < CR_ADMIN)
            .max_by_key(|c| c.connectmillis)
            .map(|c| c.clientnum)
    }

    // ===================== Position Handlers =====================

    fn handle_pos(&mut self, sender: usize, p: &mut PacketReader<'_>, msg_start: usize) -> bool {
        let cn = p.get_int();
        if cn != sender as i32 {
            self.disconnect_client(sender, DISC_CN);
            return false;
        }
        let x = p.get_uint() as f32 / DMF;
        let y = p.get_uint() as f32 / DMF;
        let z_abs = p.get_uint() as f32 / DMF;
        let ff = p.get_uintn(4) as u32;
        let f = (ff & 0x7FF) as i32;
        let pitch_q = ((ff >> 11) & 0xFF) as i32;
        let yaw_q = ((ff >> 19) & 0x3FF) as i32;
        let z = if (f & (1 << 10)) != 0 { -z_abs } else { z_abs };
        if (f & (1 << 9)) != 0 {
            let _vx = p.get_int();
            let _vy = p.get_int();
            let _vz = p.get_int();
        }
        if p.overread() {
            self.disconnect_client(sender, DISC_EOP);
            return false;
        }

        let cl = &mut self.clients[sender];
        cl.state.o = Vec3::new(x, y, z);
        cl.f = f;
        cl.yaw = yaw_q;
        cl.pitch = pitch_q;
        if (f & (1 << 9)) != 0 || ((f & 0x1F) / 9) == 2 {
            cl.state.lastclaction = self.sg.gamemillis;
        }
        if cl.isonrightmap && (cl.state.state == CS_ALIVE || cl.state.state == CS_EDITING) {
            cl.position.clear();
            cl.position.extend_from_slice(&p.buf[msg_start..p.pos]);
        }
        true
    }

    fn handle_posc(&mut self, sender: usize, msg_type: i32, p: &mut PacketReader<'_>, msg_start: usize) -> bool {
        let usefactor = (msg_type - SV_POSC + 7) as usize;
        let mut br = BitReader::new(p);
        let cn = br.get_bits(5);
        if cn != sender as i32 {
            self.disconnect_client(sender, DISC_CN);
            return false;
        }
        let xt = br.get_bits(usefactor + 4) as f32 / DMF;
        let yt = br.get_bits(usefactor + 4) as f32 / DMF;
        let yaw_q = br.get_bits(YAWBITS);
        let pitch_q = br.get_bits(PITCHBITS);
        let f = br.get_bits(FLAGBITS);
        if (f & (1 << 9)) != 0 {
            let _ = br.get_bits(12);
        }
        let zfull = br.get_bits(1) != 0;
        let rem = br.rem_bits();
        let s = if zfull { 11 } else if rem < 3 { rem + 8 } else { rem };
        let mut zt = br.get_bits(s) as f32 / DMF;
        if (f & (1 << 10)) != 0 {
            zt = -zt;
        }
        if p.overread() {
            self.disconnect_client(sender, DISC_EOP);
            return false;
        }

        let map_sfactor = self.cur_map().map(|m| m.sfactor.max(7) as usize);
        let cl = &mut self.clients[sender];
        let valid_factor = map_sfactor.map_or(false, |sf| sf == usefactor);
        let valid_ls = ((f >> 6) & 1) == (cl.state.lifesequence & 1);

        if valid_factor && cl.isonrightmap && valid_ls {
            cl.state.o = Vec3::new(xt, yt, zt);
            cl.f = f;
            cl.yaw = yaw_q;
            cl.pitch = pitch_q;
            if (f & (1 << 9)) != 0 || ((f & 0x1F) / 9) == 2 {
                cl.state.lastclaction = self.sg.gamemillis;
            }
            if cl.state.state == CS_ALIVE || cl.state.state == CS_EDITING {
                cl.position.clear();
                cl.position.extend_from_slice(&p.buf[msg_start..p.pos]);
            }
        }
        true
    }

    // ===================== Chat & Voicecom =====================

    fn check_chat_spam(&mut self, sender: usize, text: &str) -> bool {
        if !self.forbidden.can_speech(text) {
            self.send_serv_msg("\x0C3warning: watch your language!", sender as i32);
            self.clients[sender].badspeech += 1;
            if self.clients[sender].badspeech >= 5 {
                self.disconnect_client(sender, DISC_ANNOY);
            }
            return false;
        }
        let now = self.servmillis;
        let cl = &mut self.clients[sender];
        if cl.role < CR_ADMIN {
            if now - cl.lastsay < 500 || (text == cl.lastsaytext && now - cl.lastsay < 3000) {
                cl.spamcount += 1;
                if cl.spamcount >= 5 {
                    self.disconnect_client(sender, DISC_SPAM);
                    return false;
                }
                return false;
            }
            if now - cl.lastsay > 5000 {
                cl.spamcount = 0;
            }
        }
        cl.lastsay = now;
        cl.lastsaytext = text.to_string();
        true
    }

    fn handle_text(&mut self, sender: usize, msg_type: i32, p: &mut PacketReader<'_>) {
        let raw = p.get_string(MAXTRANS);
        let text = filter_text(&raw, FTXT_CHAT, 240);
        if text.is_empty() || !self.check_chat_spam(sender, &text) {
            return;
        }
        let cl = &self.clients[sender];
        if self.sg.mastermode == MM_MATCH
            && self.sg.matchteamsize > 0
            && !team_isactive(cl.team)
            && !(cl.team == TEAM_SPECT && cl.role >= CR_ADMIN)
        {
            let team_type = if msg_type == SV_TEXTME { SV_TEAMTEXTME } else { SV_TEAMTEXT };
            self.send_team_text(&text, sender, team_type);
            return;
        }

        // Queue into cl.messages for other clients + echo SV_CLIENT back to sender
        let mut inner = PacketWriter::new();
        inner.put_int(msg_type);
        inner.put_string(&text);
        let inner_bytes = inner.into_vec();
        self.clients[sender].messages.extend_from_slice(&inner_bytes);

        let mut echo = PacketWriter::new();
        echo.put_int(SV_CLIENT);
        echo.put_int(sender as i32);
        echo.put_uint(inner_bytes.len() as i32);
        echo.put_bytes(&inner_bytes);
        self.send_packet(sender as i32, 1, &echo.into_vec(), true, -1);
    }

    fn handle_team_text(&mut self, sender: usize, msg_type: i32, p: &mut PacketReader<'_>) {
        let raw = p.get_string(MAXTRANS);
        let text = filter_text(&raw, FTXT_CHAT, 240);
        if text.is_empty() || !self.check_chat_spam(sender, &text) {
            return;
        }
        self.send_team_text(&text, sender, msg_type);
    }

    fn send_team_text(&mut self, text: &str, sender: usize, msg_type: i32) {
        let sender_team = self.clients[sender].team;
        let mut w = PacketWriter::new();
        w.put_int(msg_type);
        w.put_int(sender as i32);
        w.put_string(text);
        let pkt = w.into_vec();
        let targets: Vec<usize> = self
            .clients
            .iter()
            .filter(|c| {
                !c.is_empty()
                    && c.isauthed
                    && (c.team == sender_team
                        || (team_isspect(sender_team) && team_isspect(c.team)))
            })
            .map(|c| c.clientnum)
            .collect();
        for t in targets {
            self.send_packet(t as i32, 1, &pkt, true, -1);
        }
    }

    fn handle_private_text(&mut self, sender: usize, p: &mut PacketReader<'_>) {
        let targ = p.get_int();
        let raw = p.get_string(MAXTRANS);
        let text = filter_text(&raw, FTXT_CHAT, 240);
        if text.is_empty() || !self.valid_client(targ) || !self.check_chat_spam(sender, &text) {
            return;
        }
        let tcn = targ as usize;
        if self.sg.mastermode == MM_MATCH && self.clients[sender].team != self.clients[tcn].team {
            return;
        }
        if self.clients[sender].role < role_conf(&self.scl.voteperm, 't') {
            return;
        }
        let mut w_sender = PacketWriter::new();
        w_sender.put_int(SV_TEXTPRIVATE);
        w_sender.put_int(sender as i32);
        w_sender.put_int(targ);
        w_sender.put_string(&text);
        self.send_packet(sender as i32, 1, &w_sender.into_vec(), true, -1);

        let mut w_targ = PacketWriter::new();
        w_targ.put_int(SV_TEXTPRIVATE);
        w_targ.put_int(sender as i32);
        w_targ.put_int(-1);
        w_targ.put_string(&text);
        self.send_packet(targ, 1, &w_targ.into_vec(), true, -1);
    }

    fn handle_voicecom(&mut self, sender: usize, msg_type: i32, p: &mut PacketReader<'_>) {
        let sound = p.get_int();
        let now = self.servmillis;
        let cl = &mut self.clients[sender];
        if now <= cl.mute {
            return;
        }
        if !(S_AFFIRMATIVE..=S_AWESOME2).contains(&sound) {
            cl.mute = now + 10_000;
            return;
        }
        if now - cl.lastvc > 4000 {
            cl.spam = (cl.spam - (now - cl.lastvc) / 4000).max(0);
        } else {
            cl.spam += 1;
        }
        cl.lastvc = now;
        if cl.spam > 4 {
            cl.mute = now + 10_000;
            return;
        }
        if msg_type == SV_VOICECOM {
            let mut w = PacketWriter::new();
            w.put_int(SV_VOICECOM);
            w.put_int(sound);
            cl.messages.extend_from_slice(&w.into_vec());
        } else {
            let sender_team = cl.team;
            let mut w = PacketWriter::new();
            w.put_int(SV_VOICECOMTEAM);
            w.put_int(sender as i32);
            w.put_int(sound);
            let pkt = w.into_vec();
            let targets: Vec<usize> = self
                .clients
                .iter()
                .filter(|c| !c.is_empty() && c.isauthed && c.clientnum != sender && c.team == sender_team)
                .map(|c| c.clientnum)
                .collect();
            for t in targets {
                self.send_packet(t as i32, 1, &pkt, true, -1);
            }
        }
    }

    // ===================== Combat Event Parsing =====================

    fn set_event_millis(&mut self, sender: usize, id: i32) -> i32 {
        let cl = &mut self.clients[sender];
        if !cl.timesync {
            cl.timesync = true;
            cl.gameoffset = self.sg.gamemillis - id;
            return self.sg.gamemillis;
        }
        let mut millis = id.wrapping_add(cl.gameoffset);
        if millis < self.sg.gamemillis - 1000 {
            cl.gameoffset = self.sg.gamemillis - id;
            millis = self.sg.gamemillis;
        }
        millis
    }

    fn handle_shoot(&mut self, sender: usize, p: &mut PacketReader<'_>) {
        let id = p.get_int();
        let gun = p.get_int();
        let to_x = (p.get_int() as f32 / DMF).max(0.0);
        let to_y = (p.get_int() as f32 / DMF).max(0.0);
        let to_z = p.get_int() as f32 / DMF;
        let hits = p.get_int().clamp(0, 64);

        let millis = self.set_event_millis(sender, id);
        let eye_z = if ((self.clients[sender].f >> 7) & 1) != 0 { 2.2 } else { 4.2 };
        let o = self.clients[sender].state.o;
        let from = Vec3::new(o.x, o.y, o.z + eye_z);

        self.clients[sender].add_event(GameEvent::Shot {
            millis,
            id,
            gun,
            from,
            to: Vec3::new(to_x, to_y, to_z),
        });

        for _ in 0..hits {
            let target = p.get_int();
            let lifesequence = p.get_int();
            let info = p.get_int();
            let dx = p.get_int() as f32 / DNF;
            let dy = p.get_int() as f32 / DNF;
            let dz = p.get_int() as f32 / DNF;
            if p.overread() {
                break;
            }
            self.clients[sender].add_event(GameEvent::Hit {
                target,
                lifesequence,
                info,
                dist: 0.0,
                dir: Vec3::new(dx, dy, dz),
            });
        }
    }

    fn handle_explode(&mut self, sender: usize, p: &mut PacketReader<'_>) {
        let id_time = p.get_int();
        let gun = p.get_int();
        let proj_id = p.get_int();
        let hits = p.get_int().clamp(0, 64);
        let millis = self.set_event_millis(sender, id_time);

        self.clients[sender].add_event(GameEvent::Explode {
            millis,
            id: proj_id,
            gun,
        });

        for _ in 0..hits {
            let target = p.get_int();
            let lifesequence = p.get_int();
            let dist = p.get_int() as f32 / DMF;
            let dx = p.get_int() as f32 / DNF;
            let dy = p.get_int() as f32 / DNF;
            let dz = p.get_int() as f32 / DNF;
            if p.overread() {
                break;
            }
            self.clients[sender].add_event(GameEvent::Hit {
                target,
                lifesequence,
                info: 0,
                dist,
                dir: Vec3::new(dx, dy, dz),
            });
        }
    }

    // ===================== Spawn, Map & Profile Handlers =====================

    fn handle_tryspawn(&mut self, sender: usize) {
        let mut sp = self.can_spawn(sender);
        if team_isspect(self.clients[sender].team) && sp < SP_OK_NUM {
            self.update_client_team(sender, TEAM_ANYACTIVE, FTR_PLAYERWISH);
            sp = self.can_spawn(sender);
        }
        if !m_arena(self.sg.smode)
            && sp < SP_OK_NUM
            && self.sg.gamemillis > self.clients[sender].state.lastspawn + 1000
        {
            self.send_spawn(sender);
        }
    }

    fn handle_spawn(&mut self, sender: usize, p: &mut PacketReader<'_>) {
        let ls = p.get_int();
        let gunselect = p.get_int();
        let cl = &mut self.clients[sender];
        if !matches!(cl.state.state, CS_ALIVE | CS_DEAD | CS_SPECTATE)
            || ls != cl.state.lifesequence
            || cl.state.lastspawn < 0
            || !valid_weapon(gunselect)
        {
            return;
        }
        cl.state.lastspawn = -1;
        cl.state.spawn = self.sg.gamemillis;
        cl.autospawn = false;
        cl.state.state = CS_ALIVE;
        cl.state.ps.gunselect = gunselect;

        let mut w = PacketWriter::new();
        w.put_int(SV_SPAWN);
        w.put_int(ls);
        w.put_int(cl.state.ps.health);
        w.put_int(cl.state.ps.armour);
        w.put_int(cl.state.ps.gunselect);
        for a in cl.state.ps.ammo {
            w.put_int(a);
        }
        for m in cl.state.ps.mag {
            w.put_int(m);
        }
        cl.messages.extend_from_slice(&w.into_vec());
    }

    fn handle_mapident(&mut self, sender: usize, p: &mut PacketReader<'_>) {
        let cgzlen = p.get_int();
        let maprev = p.get_int();
        let matches = m_coop(self.sg.smode)
            || self.cur_map().map_or(true, |m| {
                m.cgz_raw.len() as i32 == cgzlen && m.maprevision == maprev
            });
        if matches {
            self.clients[sender].isonrightmap = true;
            let sp = self.can_spawn(sender);
            let mut w = PacketWriter::new();
            w.put_int(SV_SPAWNDENY);
            w.put_int(sp);
            self.send_packet(sender as i32, 1, &w.into_vec(), true, -1);
            if self.clients[sender].freshgame || self.num_clients() <= 1 {
                self.clients[sender].freshgame = false;
                if !m_arena(self.sg.smode) && sp < SP_OK_NUM && team_isactive(self.clients[sender].team) {
                    self.send_spawn(sender);
                }
            }
        } else {
            self.clients[sender].isonrightmap = false;
            self.force_death(sender);
            let mut w = PacketWriter::new();
            w.put_int(SV_SPAWNDENY);
            w.put_int(SP_WRONGMAP);
            self.send_packet(sender as i32, 1, &w.into_vec(), true, -1);
        }
    }

    fn handle_sendmap(&mut self, sender: usize, p: &mut PacketReader<'_>) {
        let raw_name = p.get_string(MAXMAPNAMELEN + 1);
        let mapname = filter_text(behind_path(&raw_name), FTXT_MAPNAME_CLASS, MAXMAPNAMELEN);
        let mapsize = p.get_int();
        let cfgsize = p.get_int();
        let cfgsizegz = p.get_int();
        let revision = p.get_int();
        if p.overread()
            || mapsize <= 0
            || cfgsize < 0
            || cfgsizegz < 0
            || (mapsize as usize) >= MAXMAPSENDSIZE
            || (cfgsize as usize) > MAXCFGFILESIZE
            || (mapsize + cfgsizegz) as usize >= MAXMAPSENDSIZE
        {
            self.send_serv_msg("invalid map upload size", sender as i32);
            return;
        }
        let Some(cgz_bytes) = p.get_bytes(mapsize as usize) else { return; };
        let Some(cfg_gz_bytes) = p.get_bytes(cfgsizegz as usize) else { return; };
        let cgz_vec = cgz_bytes.to_vec();
        let cfg_gz_vec = cfg_gz_bytes.to_vec();

        if !valid_map_name(&mapname) {
            self.send_serv_msg("invalid map name", sender as i32);
            return;
        }

        let role = self.clients[sender].role;
        let existing = self.map_store.get(&mapname);
        if let Some(ex) = existing {
            if ex.is_ro() {
                self.send_serv_msg("cannot overwrite read-only map", sender as i32);
                return;
            }
            let need_u = if self.scl.mapperm.contains('U') { CR_ADMIN } else { CR_DEFAULT };
            if role < need_u {
                self.send_serv_msg("no permission to update map", sender as i32);
                return;
            }
        } else {
            let need_c = if self.scl.mapperm.contains('C') { CR_ADMIN } else { CR_DEFAULT };
            if role < need_c {
                self.send_serv_msg("no permission to upload new map", sender as i32);
                return;
            }
        }

        if let Some(actual_rev) = peek_map_revision(&cgz_vec) {
            if revision != 0 && actual_rev != revision {
                self.logger.warn(&format!("sendmap revision mismatch: header={actual_rev} pkt={revision}"));
            }
        }

        // Decompress optional cfg
        let cfg_raw = if cfgsize > 0 && !cfg_gz_vec.is_empty() {
            let mut dec = flate2::read::ZlibDecoder::new(cfg_gz_vec.as_slice());
            let mut out = Vec::new();
            use std::io::Read;
            if dec.read_to_end(&mut out).is_ok() && out.len() == cfgsize as usize {
                out
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        };

        if m_coop(self.sg.smode) && self.sg.smapname == mapname {
            self.sg.coop_mapdata = Some((cgz_vec.clone(), cfg_gz_vec, cfg_raw.len()));
        }

        match self.map_store.write_incoming_map(&mapname, &cgz_vec, &cfg_raw) {
            Ok(()) => {
                self.maprot.apply_to_maps(&mut self.map_store.maps, self.pars.hx_modeinfo_mask());
                let msg = format!("map '{mapname}' uploaded by {}", self.clients[sender].name);
                self.send_serv_msg(&msg, -1);
                self.logger.info(&msg);
            }
            Err(e) => {
                self.send_serv_msg(&format!("map upload failed: {e}"), sender as i32);
            }
        }
    }

    fn handle_recvmap(&mut self, sender: usize) {
        let payload = if m_coop(self.sg.smode) {
            if let Some((ref cgz, ref cfg_gz, cfg_len)) = self.sg.coop_mapdata {
                Some((cgz.clone(), cfg_gz.clone(), cfg_len))
            } else {
                self.cur_map()
                    .map(|m| (m.cgz_raw.clone(), m.cfg_raw_gz.clone(), m.cfg_raw.len()))
            }
        } else if !self.clients[sender].isonrightmap {
            self.cur_map()
                .filter(|m| m.is_distributable())
                .map(|m| (m.cgz_raw.clone(), m.cfg_raw_gz.clone(), m.cfg_raw.len()))
        } else {
            None
        };

        let Some((cgz, cfg_gz, cfg_len)) = payload else {
            self.send_serv_msg("no map available for download", sender as i32);
            return;
        };

        let mut w = PacketWriter::with_capacity(cgz.len() + cfg_gz.len() + 64);
        w.put_int(SV_RECVMAP);
        w.put_string(&self.sg.smapname);
        w.put_int(cgz.len() as i32);
        w.put_int(cfg_len as i32);
        w.put_int(cfg_gz.len() as i32);
        w.put_bytes(&cgz);
        w.put_bytes(&cfg_gz);
        self.send_packet(sender as i32, 2, &w.into_vec(), true, -1);

        self.clients[sender].mapchange(self.servmillis, true);
        self.send_welcome(sender, 2);
    }

    fn handle_removemap(&mut self, sender: usize, p: &mut PacketReader<'_>) {
        let raw = p.get_string(MAXMAPNAMELEN + 1);
        let mapname = filter_text(behind_path(&raw), FTXT_MAPNAME_CLASS, MAXMAPNAMELEN);
        let need = if self.scl.mapperm.contains('d') { CR_DEFAULT } else { CR_ADMIN };
        if self.clients[sender].role < need {
            self.send_serv_msg("no permission to remove maps", sender as i32);
            return;
        }
        match self.map_store.remove_incoming_map(&mapname) {
            Ok(()) => self.send_serv_msg(&format!("removed map '{mapname}'"), -1),
            Err(e) => self.send_serv_msg(&format!("cannot remove map: {e}"), sender as i32),
        }
    }

    fn handle_switch_name(&mut self, sender: usize, p: &mut PacketReader<'_>) {
        let raw = p.get_string(MAXNAMELEN + 1);
        let mut name = filter_text(&raw, FTXT_PLAYERNAME, MAXNAMELEN);
        if name.is_empty() {
            name = "unarmed".to_string();
        }
        let cl = &self.clients[sender];
        let nwl = self.nick_blacklist.check_whitelist(&name, cl.ip, &cl.pwd, cl.salt);
        let bad = matches!(nwl, NickWhitelistResult::IpFail | NickWhitelistResult::PwdFail)
            || (nwl == NickWhitelistResult::Unlisted
                && self.nick_blacklist.check_blacklist(&name).is_some());
        if bad {
            self.disconnect_client(sender, DISC_BADNICK);
            return;
        }
        self.clients[sender].name = name.clone();
        if self.clients[sender].has_pubkey {
            let pk = self.clients[sender].pubkey;
            if let Some(v) = self.vitas.map.get_mut(&pk) {
                v.add_name(&name);
                self.vitas.dirty = true;
            }
        }
        let mut w = PacketWriter::new();
        w.put_int(SV_SWITCHNAME);
        w.put_string(&name);
        self.clients[sender].messages.extend_from_slice(&w.into_vec());
        self.check_profile_spam(sender);
    }

    fn check_profile_spam(&mut self, sender: usize) {
        let now = self.servmillis;
        let mut action = 0; // 1 = warn, 2 = disconnect
        {
            let cl = &mut self.clients[sender];
            if now - cl.lastprofileupdate < 1000 {
                cl.fastprofileupdates += 1;
                if cl.fastprofileupdates >= 5 {
                    action = 2;
                } else if cl.fastprofileupdates == 3 {
                    action = 1;
                }
            } else if now - cl.lastprofileupdate > 10_000 {
                cl.fastprofileupdates = 0;
            }
            cl.lastprofileupdate = now;
        }
        if action == 2 {
            self.disconnect_client(sender, DISC_SPAM);
        } else if action == 1 {
            self.send_serv_msg("\x0C3stop spamming profile updates!", sender as i32);
        }
    }

    // ===================== Voting Packets =====================

    fn send_vote_error(&mut self, cn: usize, err: i32) {
        let mut w = PacketWriter::new();
        w.put_int(SV_CALLVOTEERR);
        w.put_int(err);
        self.send_packet(cn as i32, 1, &w.into_vec(), true, -1);
    }

    fn handle_callvote(&mut self, sender: usize, p: &mut PacketReader<'_>, msg_start: usize) {
        let vote_type = p.get_int();
        if p.overread() || !(0..SA_NUM).contains(&vote_type) {
            self.send_vote_error(sender, VOTEE_INVALID);
            return;
        }

        let mut boot = 0;
        let mut num1 = -1;
        let mut num2 = -1;
        let mut text = String::new();
        let mut gonext = false;
        let mut target_ip_net = 0u32;
        let mut required_role = CR_DEFAULT;
        let mut desc = String::new();
        let mut valid = true;

        let action: Option<ServerAction> = match vote_type {
            SA_KICK | SA_BAN => {
                let cn = p.get_int();
                let raw_reason = p.get_string(MAXTRANS);
                let reason = filter_text(&raw_reason, FTXT_KICKBANREASON, 100);
                num1 = cn;
                text = reason.clone();
                boot = if vote_type == SA_KICK { 1 } else { 2 };
                required_role = role_conf(&self.scl.voteperm, if vote_type == SA_KICK { 'k' } else { 'b' });
                if self.valid_client(cn)
                    && self.clients[cn as usize].role < CR_ADMIN
                    && reason.len() > 3
                {
                    let tcn = cn as usize;
                    target_ip_net = self.clients[tcn].ip_net;
                    desc = format!(
                        "{} player {}, reason: {}",
                        if vote_type == SA_KICK { "kick" } else { "ban" },
                        self.clients[tcn].name,
                        reason
                    );
                    Some(if vote_type == SA_KICK {
                        ServerAction::Kick { cn: tcn, ip_net: target_ip_net, reason }
                    } else {
                        ServerAction::Ban { cn: tcn, ip_net: target_ip_net, reason }
                    })
                } else {
                    valid = false;
                    None
                }
            }
            SA_REMBANS => {
                required_role = role_conf(&self.scl.voteperm, 'b');
                desc = "remove all bans".into();
                Some(ServerAction::RemoveBans)
            }
            SA_MASTERMODE => {
                let mode = p.get_int();
                num1 = mode;
                required_role = role_conf(&self.scl.voteperm, 'M');
                if (0..MM_NUM).contains(&mode) {
                    desc = format!("change mastermode to '{}'", mm_fullname(mode));
                    Some(ServerAction::MasterMode { mode })
                } else {
                    valid = false;
                    None
                }
            }
            SA_AUTOTEAM => {
                let en = p.get_int();
                num1 = en;
                required_role = role_conf(&self.scl.voteperm, 'A');
                desc = format!("{} autoteam", if en > 0 { "enable" } else { "disable" });
                Some(ServerAction::AutoTeam { enable: en > 0 })
            }
            SA_FORCETEAM => {
                let cn = p.get_int();
                let team = p.get_int();
                num1 = cn;
                num2 = team;
                if cn != sender as i32 {
                    required_role = role_conf(&self.scl.voteperm, 'f');
                }
                if self.valid_client(cn)
                    && team_isvalid(team)
                    && team != self.clients[cn as usize].team
                    && !(self.clients[cn as usize].state.forced && self.clients[sender].role < CR_ADMIN)
                {
                    desc = format!("force player {} to team {}", self.clients[cn as usize].name, team_string(team, false));
                    Some(ServerAction::ForceTeam { cn: cn as usize, team })
                } else {
                    valid = false;
                    None
                }
            }
            SA_GIVEADMIN => {
                let cn = p.get_int();
                num1 = cn;
                required_role = CR_ADMIN;
                if self.valid_client(cn) && self.clients[cn as usize].role < CR_ADMIN {
                    desc = format!("give admin to {}", self.clients[cn as usize].name);
                    Some(ServerAction::GiveAdmin { cn: cn as usize })
                } else {
                    valid = false;
                    None
                }
            }
            SA_MAP => {
                let raw_map = p.get_string(MAXMAPNAMELEN + 1);
                let mut mode = p.get_int();
                let raw_time = p.get_int();
                let mut time = if raw_time <= 0 { -1 } else { raw_time.min(60) };
                let mut map_name = raw_map;
                let mut queue = false;
                if mode >= GMODE_NUM as i32 {
                    mode -= GMODE_NUM as i32;
                    queue = true;
                }
                if map_name.starts_with("+1") {
                    gonext = true;
                    let (nm, nmode, ntime) = self.maprot.pick_next(
                        &self.map_store.maps,
                        self.num_clients(),
                        &self.sg.smapname,
                        self.servclock,
                        &self.pars,
                        &mut self.rng,
                    );
                    map_name = nm;
                    mode = nmode;
                    time = ntime;
                }
                text = map_name.clone();
                num1 = if queue { mode + GMODE_NUM as i32 } else { mode };
                num2 = time;

                if mode == GMODE_COOPEDIT && self.scl.voteperm.contains('E') {
                    required_role = CR_ADMIN;
                }
                if !m_mp(mode) || !valid_map_name(&map_name) {
                    valid = false;
                    None
                } else if let Some(sm) = self.map_store.get(&map_name) {
                    let gmmask = 1 << mode;
                    let romap = mode == GMODE_COOPEDIT && sm.is_ro();
                    let spawns = mode == GMODE_COOPEDIT
                        || if (gmmask & GMMASK_TEAMSPAWN) != 0 {
                            sm.entstats.hasteamspawns
                        } else {
                            sm.entstats.hasffaspawns
                        };
                    let flags = if (gmmask & GMMASK_FLAGENTS) != 0 { sm.entstats.hasflags } else { true };
                    if !spawns || !flags || romap {
                        required_role = CR_ADMIN;
                    }
                    desc = format!("load map '{map_name}' in mode '{}'", mode_str(mode, false));
                    Some(ServerAction::Map { map: map_name, mode, time, queue })
                } else {
                    self.send_serv_msg("the server does not have this map", sender as i32);
                    valid = false;
                    None
                }
            }
            SA_RECORDDEMO => {
                let en = p.get_int();
                num1 = en;
                required_role = role_conf(&self.scl.voteperm, 'R');
                desc = format!("{} demorecord", if en > 0 { "enable" } else { "disable" });
                Some(ServerAction::RecordDemo { enable: en > 0 })
            }
            SA_STOPDEMO => {
                valid = false;
                None
            }
            SA_CLEARDEMOS => {
                let demo = p.get_int();
                num1 = demo;
                required_role = role_conf(&self.scl.voteperm, 'C');
                desc = format!("clear demo {demo}");
                Some(ServerAction::ClearDemos { demo })
            }
            SA_SERVERDESC => {
                let raw = p.get_string(MAXTRANS);
                let s = filter_text(&raw, FTXT_SERVDESC, 100);
                text = s.clone();
                required_role = role_conf(&self.scl.voteperm, 'D');
                if self.update_desc_allowed() {
                    desc = format!("set server description to '{s}'");
                    Some(ServerAction::ServerDesc {
                        desc: s,
                        caller_ip_net: self.clients[sender].ip_net,
                    })
                } else {
                    valid = false;
                    None
                }
            }
            SA_SHUFFLETEAMS => {
                required_role = role_conf(&self.scl.voteperm, 's');
                if m_teammode(self.sg.smode) {
                    desc = "shuffle teams".into();
                    Some(ServerAction::ShuffleTeams)
                } else {
                    valid = false;
                    None
                }
            }
            SA_PAUSE => {
                let mode = p.get_int();
                num1 = mode;
                required_role = role_conf(&self.scl.voteperm, 'p');
                if self.sg.mastermode == MM_MATCH || self.sg.mastermode == MM_PRIVATE {
                    desc = if mode != 0 { "pause the game" } else { "resume the game" }.into();
                    Some(ServerAction::Pause { mode })
                } else {
                    valid = false;
                    None
                }
            }
            _ => {
                valid = false;
                None
            }
        };

        if p.overread() || !valid || action.is_none() || (boot != 0 && num1 == sender as i32) {
            self.send_vote_error(sender, VOTEE_INVALID);
            return;
        }
        let action = action.unwrap();

        // Decay & increment caller nvotes
        {
            let cl = &mut self.clients[sender];
            if cl.role >= CR_ADMIN {
                cl.nvotes = 0;
            } else {
                let decay = (self.servmillis - cl.lastvotecall) / (4 * 60 * 1000);
                if decay > 0 {
                    cl.nvotes = (cl.nvotes - decay).max(0);
                }
                cl.nvotes += 1;
            }
        }

        if required_role > self.clients[sender].role {
            self.send_vote_error(sender, VOTEE_PERMISSION);
            return;
        }
        if self.curvote.as_ref().map_or(false, |v| v.result == VOTE_NEUTRAL) {
            self.send_vote_error(sender, VOTEE_CUR);
            return;
        }
        if vote_type == SA_MAP && num1 >= GMODE_NUM as i32 && self.map_queued {
            self.send_vote_error(sender, VOTEE_NEXT);
            return;
        }
        let cl = &self.clients[sender];
        if (cl.lastvotecall > 0
            && self.servmillis - cl.lastvotecall < 60_000
            && cl.role < CR_ADMIN
            && self.num_clients() > 1)
            || cl.nvotes > 3
        {
            self.send_vote_error(sender, VOTEE_MAX);
            return;
        }

        // Weak kick/ban protection
        if boot != 0 && self.valid_client(num1) {
            let need_role = role_conf(&self.scl.voteperm, if boot == 1 { 'w' } else { 'X' });
            let target = &self.clients[num1 as usize];
            if self.clients[sender].role < need_role
                && !target.is_lagging()
                && target.mute <= self.servmillis
                && target.spamcount < 2
            {
                let same = isteam(self.sg.smode, target.team, self.clients[sender].team);
                let weak = if !same {
                    target.state.frags < target.state.deaths.max(1) * 3
                } else {
                    target.state.teamkills < self.clients[sender].state.teamkills
                };
                if weak {
                    self.send_vote_error(sender, VOTEE_WEAK);
                    return;
                }
            }
        }

        // Vote accepted!
        if self.clients[sender].nvotes > 0 {
            self.clients[sender].nvotes -= 1;
        }
        self.clients[sender].lastvotecall = self.servmillis;
        for c in &mut self.clients {
            c.vote = VOTE_NEUTRAL;
        }
        self.clients[sender].vote = VOTE_YES;

        let raw_slice = p.buf[msg_start..p.pos].to_vec();
        let vote = VoteInfo {
            boot,
            owner: sender,
            callmillis: self.servmillis,
            result: VOTE_NEUTRAL,
            num1,
            num2,
            vote_type,
            text,
            action,
            required_role,
            desc,
            gonext,
            target_ip_net,
            raw_packet: raw_slice.clone(),
        };

        if gonext {
            let pkt = vote.build_callvote_packet(1, 0);
            self.send_packet(-1, 1, &pkt, true, -1);
        } else {
            let mut w = PacketWriter::new();
            w.put_int(SV_CLIENT);
            w.put_int(sender as i32);
            w.put_uint(raw_slice.len() as i32);
            w.put_bytes(&raw_slice);
            self.send_packet(-1, 1, &w.into_vec(), true, sender as i32);
        }

        let mut suc = PacketWriter::new();
        suc.put_int(SV_CALLVOTESUC);
        self.send_packet(sender as i32, 1, &suc.into_vec(), true, -1);

        self.curvote = Some(vote);
        self.evaluate_vote(false);
    }

    fn handle_vote(&mut self, sender: usize, p: &mut PacketReader<'_>, msg_start: usize) {
        let v = p.get_int();
        if p.overread() || (v != VOTE_YES && v != VOTE_NO) {
            return;
        }
        if self.curvote.is_none() || self.clients[sender].vote != VOTE_NEUTRAL {
            self.send_vote_error(sender, VOTEE_MUL);
            return;
        }
        self.clients[sender].vote = v;
        let raw_slice = &p.buf[msg_start..p.pos];
        let mut w = PacketWriter::new();
        w.put_int(SV_CLIENT);
        w.put_int(sender as i32);
        w.put_uint(raw_slice.len() as i32);
        w.put_bytes(raw_slice);
        self.send_packet(-1, 1, &w.into_vec(), true, sender as i32);
        self.evaluate_vote(false);
    }

    // ===================== Extensions & Vita =====================

    fn handle_extension(&mut self, sender: usize, p: &mut PacketReader<'_>) {
        let ext = p.get_string(64);
        let n = p.get_int();
        if p.overread() || !(0..=50).contains(&n) {
            return;
        }
        match ext.as_str() {
            "servpar::get" => {
                let key = p.get_string((n as usize).max(1) + 1);
                if self.clients[sender].role >= CR_ADMIN {
                    if let Some(val) = self.pars.get(&key) {
                        self.send_serv_msg(&format!("servpar {key} = {val}"), sender as i32);
                    } else {
                        self.send_serv_msg(&format!("unknown servpar '{key}'"), sender as i32);
                    }
                }
            }
            "servpar::set" => {
                let arg = p.get_string((n as usize).max(1) + 1);
                if self.clients[sender].role >= CR_ADMIN {
                    if let Some((k, v)) = arg.split_once(':') {
                        if self.pars.set(k, v) {
                            self.send_serv_msg(&format!("set servpar {k} = {v}"), sender as i32);
                        }
                    }
                }
            }
            "set::teamsize" => {
                let arg = p.get_string((n as usize).max(1) + 1);
                if self.clients[sender].role >= CR_ADMIN {
                    if let Ok(sz) = arg.trim().parse::<i32>() {
                        self.sg.matchteamsize = sz.clamp(0, MAXPLAYERS as i32 / 2);
                        self.enforce_match_team_size();
                        self.send_server_mode();
                    }
                }
            }
            "driAn::writelog" => {
                let msg = p.get_string((n as usize).max(1) + 1);
                if self.clients[sender].role >= CR_ADMIN {
                    self.logger.info(&format!("[{}] {}", self.clients[sender].name, msg));
                }
            }
            _ => {
                for _ in 0..n {
                    let _ = p.get_int();
                }
            }
        }
    }

    fn handle_getvita(&mut self, sender: usize, p: &mut PacketReader<'_>) {
        let targ = p.get_int();
        if !self.valid_client(targ) {
            return;
        }
        let allowed = self.clients[sender].role >= CR_ADMIN
            || self.check_vita_date(sender, VS_ADMIN)
            || self.check_vita_date(sender, VS_OWNER);
        if !allowed {
            return;
        }
        let tcn = targ as usize;
        if !self.clients[tcn].has_pubkey {
            return;
        }
        let pk = self.clients[tcn].pubkey;
        let Some(v) = self.vitas.map.get(&pk) else { return; };
        let mut w = PacketWriter::new();
        w.put_int(SV_VITADATA);
        w.put_int(targ);
        w.put_bytes(&pk);
        w.put_string(&v.privatecomment);
        w.put_string(&v.publiccomment);
        for stat in v.vs {
            w.put_int(stat);
        }
        self.send_packet(sender as i32, 1, &w.into_vec(), true, -1);
    }
}
