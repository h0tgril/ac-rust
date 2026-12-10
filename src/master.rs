use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream, ToSocketAddrs, UdpSocket};
use std::time::Duration;
use crate::client::Client;
use crate::config::{InfoFile, IpBlacklist, ServerConfig};
use crate::constants::*;
use crate::logging::Logger;
use crate::protocol::{filter_text, host_to_net_ip, PacketReader, PacketWriter};

pub struct ServerMs {
    pub use_master: bool,
    pub master_name: String,
    pub master_port: u16,
    pub pong_sock: UdpSocket,
    pub lan_sock: Option<UdpSocket>,
    master_stream: Option<TcpStream>,
    master_out: Vec<u8>,
    master_in: Vec<u8>,
    last_update_master: i32,
    pub mnum: i32,
    pub msend: i32,
    pub mrec: i32,
    pub cnum: i32,
    pub csend: i32,
    pub crec: i32,
}

pub enum MasterCommand {
    ClearGbans,
    AddGban { ip_net: u32, mask_net: u32 },
}

pub struct PongContext<'a> {
    pub protocol_version: i32,
    pub mode: i32,
    pub num_players: i32,
    pub min_remain: i32,
    pub map_name: &'a str,
    pub serv_desc: &'a str,
    pub serv_millis: i32,
    pub is_interm: bool,
    pub master_mode: i32,
    pub max_clients: usize,
    pub has_password: bool,
    pub clients: &'a [Client],
    pub bans: &'a [crate::client::Ban],
    pub ip_blacklist: &'a IpBlacklist,
    pub server_info: &'a InfoFile,
    pub chokelog: &'a [u8],
    pub serv_pubkey_hex: &'a str,
    pub has_ssk: bool,
    pub server_port: u16,
}

impl ServerMs {
    pub fn init(scl: &ServerConfig, logger: &mut Logger) -> Result<Self, String> {
        let master_name = scl.master.clone().unwrap_or_else(|| AC_MASTER_URI.to_string());
        let use_master = scl.master.is_some()
            && scl.ssk.is_some()
            && scl.maxclients <= MAXCLIENTSONMASTER;
        if scl.maxclients > MAXCLIENTSONMASTER {
            logger.warn("maxclient exceeded: cannot register");
        }

        let bind_ip: Ipv4Addr = if scl.ip.is_empty() {
            Ipv4Addr::UNSPECIFIED
        } else {
            scl.ip.parse().unwrap_or(Ipv4Addr::UNSPECIFIED)
        };

        let pong_port = cube_servinfo_port(scl.serverport);
        let pong_sock = UdpSocket::bind(SocketAddrV4::new(bind_ip, pong_port))
            .map_err(|e| format!("could not create server info socket on port {pong_port}: {e}"))?;
        let _ = pong_sock.set_nonblocking(true);

        let lan_sock = UdpSocket::bind(SocketAddrV4::new(bind_ip, CUBE_SERVINFO_PORT_LAN))
            .ok()
            .inspect(|s| {
                let _ = s.set_nonblocking(true);
            });
        if lan_sock.is_none() {
            logger.warn("could not create LAN server info socket (port 28762 already in use)");
        }

        if !use_master {
            logger.info("server is LAN-only - without connection to masterserver");
            if scl.ssk.is_none() {
                logger.info("ACTION REQUIRED: you must provide a PRIVATE SERVER KEY via the '-Y' command line argument");
            }
            if scl.master.is_none() {
                logger.info("LAN-only because no master is given");
            }
            if scl.maxclients > MAXCLIENTSONMASTER {
                logger.info("LAN-only because too many clients for master");
            }
        }

        Ok(Self {
            use_master,
            master_name,
            master_port: scl.masterport,
            pong_sock,
            lan_sock,
            master_stream: None,
            master_out: Vec::new(),
            master_in: Vec::new(),
            last_update_master: 0,
            mnum: 0,
            msend: 0,
            mrec: 0,
            cnum: 0,
            csend: 0,
            crec: 0,
        })
    }

    pub fn poll(
        &mut self,
        ctx: &PongContext<'_>,
        logger: &mut Logger,
    ) -> Vec<MasterCommand> {
        let mut cmds = Vec::new();

        // Master server keepalive / registration
        self.flush_master_output();
        self.update_master_server(ctx, logger);
        self.poll_master_input(&mut cmds, logger);

        // Poll UDP pong sockets
        let mut buf = [0u8; MAXTRANS];
        for is_lan in [false, true] {
            loop {
                let recv_res = if is_lan {
                    match self.lan_sock.as_ref() {
                        Some(s) => s.recv_from(&mut buf),
                        None => break,
                    }
                } else {
                    self.pong_sock.recv_from(&mut buf)
                };

                let (len, addr) = match recv_res {
                    Ok(v) => v,
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(_) => break,
                };
                self.handle_udp_ping(&buf[..len], addr, ctx);
            }
        }

        cmds
    }

    fn handle_udp_ping(&mut self, req: &[u8], addr: SocketAddr, ctx: &PongContext<'_>) {
        let host_ip = match addr {
            SocketAddr::V4(v4) => u32::from(*v4.ip()),
            SocketAddr::V6(_) => 0,
        };
        let ip_net = host_to_net_ip(host_ip);

        let mut pi = PacketReader::new(req);
        let first = pi.get_int();
        if pi.overread() {
            return;
        }

        let mut po = PacketWriter::new();
        po.put_bytes(req); // Always echo request payload prefix!

        if first != 0 {
            // Standard serverinfo pong
            self.mnum += 1;
            self.mrec += req.len() as i32;
            po.put_int(ctx.protocol_version);
            po.put_int(ctx.mode);
            po.put_int(ctx.num_players);
            po.put_int(ctx.min_remain);
            po.put_string(ctx.map_name);
            po.put_string(ctx.serv_desc);
            po.put_int(ctx.max_clients as i32);
            po.put_int(self.get_pong_flags(host_ip, ip_net, ctx));

            if pi.remaining() > 0 {
                let query = pi.get_int();
                match query {
                    EXTPING_NAMELIST => {
                        po.put_int(query);
                        for c in ctx.clients {
                            if !c.is_empty() && c.isauthed {
                                po.put_string(&c.name);
                            }
                        }
                        po.put_string("");
                    }
                    EXTPING_SERVERINFO => {
                        po.put_int(query);
                        let _l0 = pi.get_int();
                        let _l1 = pi.get_int();
                        if !ctx.server_info.lines.is_empty() {
                            po.put_string("en");
                            for line in &ctx.server_info.lines {
                                if po.len() + line.len() + 110 < MAXTRANS {
                                    po.put_string(line);
                                } else {
                                    break;
                                }
                            }
                            po.put_string("");
                        } else {
                            po.put_string("");
                        }
                    }
                    EXTPING_MAPROT => {
                        po.put_int(query);
                        po.put_int(CONFIG_MAXPAR as i32);
                        po.put_string("");
                    }
                    EXTPING_UPLINKSTATS => {
                        po.put_int(query);
                        if ctx.max_clients > 3 {
                            let end = (ctx.max_clients + 1).min(ctx.chokelog.len());
                            if end > 4 {
                                po.put_bytes(&ctx.chokelog[4..end]);
                            }
                        }
                    }
                    _ => {
                        po.put_int(EXTPING_NOP);
                    }
                }
            }
            let pkt = po.into_vec();
            let _ = self.pong_sock.send_to(&pkt, addr);
            self.msend += pkt.len() as i32;
        } else {
            // Extended info pong
            self.cnum += 1;
            self.crec += req.len() as i32;
            let extcmd = pi.get_int();
            po.put_int(EXT_ACK);
            po.put_int(EXT_VERSION);

            match extcmd {
                EXT_UPTIME => {
                    po.put_int((ctx.serv_millis as u32 / 1000) as i32);
                }
                EXT_PLAYERSTATS => {
                    let cn = pi.get_int();
                    let valid = cn == -1
                        || (cn >= 0
                            && (cn as usize) < ctx.clients.len()
                            && !ctx.clients[cn as usize].is_empty());
                    if !valid {
                        po.put_int(EXT_ERROR);
                    } else {
                        po.put_int(EXT_ERROR_NONE);
                        let bpos = po.len();
                        po.put_int(EXT_PLAYERSTATS_RESP_IDS);
                        for c in ctx.clients {
                            if !c.is_empty() && (cn == -1 || c.clientnum as i32 == cn) {
                                po.put_int(c.clientnum as i32);
                            }
                        }
                        let _ = self.pong_sock.send_to(&po.buf, addr);
                        self.csend += po.len() as i32;

                        // Send one packet per matching client
                        let is_match = ctx.master_mode == MM_MATCH;
                        for c in ctx.clients {
                            if c.is_empty() || (cn != -1 && c.clientnum as i32 != cn) {
                                continue;
                            }
                            po.buf.truncate(bpos);
                            po.put_int(EXT_PLAYERSTATS_RESP_STATS);
                            po.put_int(c.clientnum as i32);
                            po.put_int(c.ping);
                            po.put_string(&c.name);
                            po.put_string(team_string(c.team, false));
                            po.put_int(c.state.frags);
                            po.put_int(c.state.flagscore);
                            po.put_int(c.state.deaths);
                            po.put_int(c.state.teamkills);
                            let acc = if is_match {
                                0
                            } else {
                                c.state.damage * 100 / c.state.shotdamage.max(1)
                            };
                            po.put_int(acc);
                            po.put_int(if is_match { 0 } else { c.state.ps.health });
                            po.put_int(if is_match { 0 } else { c.state.ps.armour });
                            po.put_int(if is_match { 0 } else { c.state.ps.gunselect });
                            po.put_int(c.role);
                            po.put_int(c.state.state);
                            let ip_bytes = c.ip_net.to_le_bytes();
                            po.put_bytes(&ip_bytes[0..3]); // censored IP (3 octets)
                            po.put_int(if is_match { 0 } else { c.state.damage });
                            po.put_int(if is_match { 0 } else { c.state.shotdamage });
                            let _ = self.pong_sock.send_to(&po.buf, addr);
                            self.csend += po.len() as i32;
                        }
                        return;
                    }
                }
                EXT_TEAMSCORE => {
                    po.put_int(if m_teammode(ctx.mode) { 0 } else { 1 });
                    po.put_int(ctx.mode);
                    po.put_int(ctx.min_remain);
                    if m_teammode(ctx.mode) {
                        let mut sizes = [0i32; TEAM_NUM as usize];
                        let mut frags = [0i32; TEAM_NUM as usize];
                        let mut flags = [0i32; TEAM_NUM as usize];
                        for c in ctx.clients {
                            if !c.is_empty() && team_isvalid(c.team) {
                                let t = c.team as usize;
                                sizes[t] += 1;
                                frags[t] += c.state.frags;
                                flags[t] += c.state.flagscore;
                            }
                        }
                        for t in 0..TEAM_NUM as usize {
                            if sizes[t] > 0 {
                                po.put_string(team_string(t as i32, false));
                                po.put_int(frags[t]);
                                po.put_int(if m_flags(ctx.mode) { flags[t] } else { -1 });
                                po.put_int(-1);
                            }
                        }
                    }
                }
                _ => {
                    po.put_int(EXT_ERROR);
                }
            }
            let pkt = po.into_vec();
            let _ = self.pong_sock.send_to(&pkt, addr);
            self.csend += pkt.len() as i32;
        }
    }

    fn get_pong_flags(&self, host_ip: u32, ip_net: u32, ctx: &PongContext<'_>) -> i32 {
        let mut resp = 0;
        if ctx.has_password {
            resp |= 1 << PONGFLAG_PASSWORD;
        }
        if ctx.bans.iter().any(|b| b.ip_net == ip_net) {
            resp |= 1 << PONGFLAG_BANNED;
        }
        if ctx.ip_blacklist.check_host_ip(host_ip) {
            resp |= 1 << PONGFLAG_BLACKLIST;
        }
        resp |= (ctx.master_mode & MM_MASK) << PONGFLAG_MASTERMODE;
        resp
    }

    fn disconnect_master(&mut self) {
        self.master_stream = None;
        self.master_out.clear();
        self.master_in.clear();
    }

    fn connect_master(&mut self, logger: &mut Logger) -> bool {
        if !self.use_master || self.master_name.is_empty() {
            return false;
        }
        logger.info(&format!("looking up {}:{}...", self.master_name, self.master_port));
        let Ok(mut addrs) = (self.master_name.as_str(), self.master_port).to_socket_addrs() else {
            logger.warn("could not resolve master server");
            return false;
        };
        let Some(addr) = addrs.next() else {
            return false;
        };
        match TcpStream::connect_timeout(&addr, Duration::from_secs(3)) {
            Ok(stream) => {
                let _ = stream.set_nonblocking(true);
                self.master_stream = Some(stream);
                true
            }
            Err(e) => {
                logger.warn(&format!("could not connect to master server: {e}"));
                false
            }
        }
    }

    fn update_master_server(&mut self, ctx: &PongContext<'_>, logger: &mut Logger) {
        if !self.use_master {
            return;
        }
        let due = self.last_update_master == 0
            || (ctx.serv_millis - self.last_update_master > 40 * 60 * 1000
                && (ctx.is_interm || ctx.num_players == 0));
        if !due {
            return;
        }
        self.last_update_master = ctx.serv_millis + 1;
        if self.master_stream.is_none() && !self.connect_master(logger) {
            return;
        }
        let desc_src = if ctx.serv_desc.is_empty() { "noname" } else { ctx.serv_desc };
        let desc = filter_text(desc_src, FTXT_GLOBALNAME, 20);
        let key_part = if ctx.has_ssk { ctx.serv_pubkey_hex } else { "nokey" };
        let req = format!("regserv {} {}-{} {}\n", ctx.server_port, desc, key_part, AC_VERSION);
        self.master_out.extend_from_slice(req.as_bytes());
    }

    fn flush_master_output(&mut self) {
        if self.master_out.is_empty() {
            return;
        }
        let Some(ref mut s) = self.master_stream else { return; };
        match s.write(&self.master_out) {
            Ok(0) => self.disconnect_master(),
            Ok(n) => {
                self.master_out.drain(..n);
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => {}
            Err(_) => self.disconnect_master(),
        }
    }

    fn poll_master_input(&mut self, cmds: &mut Vec<MasterCommand>, logger: &mut Logger) {
        let Some(ref mut s) = self.master_stream else { return; };
        let mut tmp = [0u8; 4096];
        match s.read(&mut tmp) {
            Ok(0) => {
                self.disconnect_master();
                return;
            }
            Ok(n) => self.master_in.extend_from_slice(&tmp[..n]),
            Err(e) if e.kind() == ErrorKind::WouldBlock => return,
            Err(_) => {
                self.disconnect_master();
                return;
            }
        }
        while let Some(nl) = self.master_in.iter().position(|&b| b == b'\n') {
            let line = String::from_utf8_lossy(&self.master_in[..nl]).trim().to_string();
            self.master_in.drain(..=nl);
            if line.is_empty() {
                continue;
            }
            let (cmd, args) = line.split_once(char::is_whitespace).unwrap_or((&line, ""));
            let args = args.trim();
            match cmd {
                "failreg" => logger.warn(&format!("master server registration failed: {args}")),
                "succreg" => logger.info("master server registration succeeded"),
                "cleargbans" => cmds.push(MasterCommand::ClearGbans),
                "addgban" => {
                    if let Some((ip_net, mask_net)) = parse_gban_ip(args) {
                        cmds.push(MasterCommand::AddGban { ip_net, mask_net });
                    }
                }
                _ => {}
            }
        }
    }
}

fn parse_gban_ip(s: &str) -> Option<(u32, u32)> {
    let mut ip = [0u8; 4];
    let mut mask = [0u8; 4];
    let parts: Vec<&str> = s.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }
    for (i, p) in parts.iter().enumerate() {
        let v: u8 = p.parse().ok()?;
        ip[i] = v;
        mask[i] = 0xFF;
    }
    Some((u32::from_le_bytes(ip), u32::from_le_bytes(mask)))
}
