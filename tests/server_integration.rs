use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use ed25519_dalek::{Signer, SigningKey};
use rusty_enet::{EventNoRef, Host, HostSettings, Packet, PeerID};

use ac_server::client::PlayerState;
use ac_server::config::*;
use ac_server::constants::*;
use ac_server::crypto::*;
use ac_server::map::ServerMapStore;
use ac_server::protocol::*;
use ac_server::server::Server;

fn ac_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("AC")
}

#[test]
fn test_protocol_int_and_string_roundtrips() {
    let vals = [
        i32::MIN, -100_000, -32768, -32767, -128, -127, -126, -1, 0, 1, 126, 127, 128,
        32767, 32768, 100_000, i32::MAX,
    ];
    let mut w = PacketWriter::new();
    for &v in &vals {
        w.put_int(v);
    }
    let bytes = w.into_vec();
    let mut r = PacketReader::new(&bytes);
    for &v in &vals {
        assert_eq!(r.get_int(), v, "getint mismatch for {v}");
    }
    assert!(!r.overread());
    assert_eq!(r.remaining(), 0);

    // putuint / getuint
    let uvals = [0, 1, 127, 128, 16383, 16384, (1 << 21) - 1, 1 << 21, 123_456_789, -1, -42];
    let mut uw = PacketWriter::new();
    for &v in &uvals {
        uw.put_uint(v);
    }
    let ubytes = uw.into_vec();
    let mut ur = PacketReader::new(&ubytes);
    for &v in &uvals {
        assert_eq!(ur.get_uint(), v, "getuint mismatch for {v}");
    }
    assert!(!ur.overread());

    // sendstring / getstring
    let mut sw = PacketWriter::new();
    sw.put_string("Hello, AssaultCube!");
    sw.put_string("");
    sw.put_string("ac_complex");
    let sbytes = sw.into_vec();
    let mut sr = PacketReader::new(&sbytes);
    assert_eq!(sr.get_string(MAXTRANS), "Hello, AssaultCube!");
    assert_eq!(sr.get_string(MAXTRANS), "");
    assert_eq!(sr.get_string(MAXTRANS), "ac_complex");
}

#[test]
fn test_tiger_192_reference_vectors() {
    // Official Tiger/192 (0x01 pad) test vectors from Ross Anderson & Eli Biham
    assert_eq!(
        bin_to_hex(&tiger_hash(b"")),
        "3293ac630c13f0245f92bbb1766e16167a4e58492dde73f3"
    );
    assert_eq!(
        bin_to_hex(&tiger_hash(b"abc")),
        "2aab1484e8c158f2bfb8c5ff41b57a525129131c957b5f93"
    );
    assert_eq!(
        bin_to_hex(&tiger_hash(b"Tiger")),
        "dd00230799f5009fec6debc838bb6a27df2b9d6f110c7937"
    );
    assert_eq!(
        bin_to_hex(&tiger_hash(
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+-"
        )),
        "f71c8583902afb879edfe610f82c0d4786a3a534504486b5"
    );

    // Incremental must match one-shot
    let msg = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+-extra bytes!";
    let oneshot = tiger_hash(msg);
    let mut inc = TigerHasher::new();
    inc.update(&msg[..10]);
    inc.update(&msg[10..64]);
    inc.update(&msg[64..]);
    assert_eq!(inc.finalize(), oneshot);

    // gen_pwd_hash deterministic formatting (3 space-separated chunks)
    let h = gen_pwd_hash("player", "secret", 12345);
    let parts: Vec<&str> = h.split(' ').collect();
    assert_eq!(parts.len(), 3);
    assert!(parts.iter().all(|p| !p.is_empty() && p.len() <= 16));
}

#[test]
fn test_armour_damage_formula() {
    let mut ps = PlayerState::default();
    ps.respawn();
    ps.health = 100;
    ps.armour = 100;
    // Pistol (damage 18, piercing 0): armour=100 -> tier 3 -> ad = 4/25*100+25 = 41 -> ra = int(41*18/100) = 7, rd = 7
    let dealt = ps.do_damage(18, GUN_PISTOL);
    assert_eq!(dealt, 11);
    assert_eq!(ps.health, 89);
    assert_eq!(ps.armour, 93);

    // Knife (damage 50, piercing 100): rd = 0, full health damage
    let dealt2 = ps.do_damage(50, GUN_KNIFE);
    assert_eq!(dealt2, 50);
    assert_eq!(ps.health, 39);
}

#[test]
fn test_load_all_official_ac_maps_and_configs() {
    let dir = ac_dir();
    assert!(dir.exists(), "AC repo must exist at {}", dir.display());

    let mut store = ServerMapStore::new(dir.clone());
    let (count, errs) = store.scan_all();
    assert!(errs.is_empty(), "Unexpected map load errors: {errs:?}");
    assert!(count >= 40, "Expected >= 40 official AC maps, got {count}");

    let douze = store.get("ac_douze").expect("ac_douze must be loaded");
    assert!(douze.entstats.hasffaspawns);
    assert!(douze.entstats.hasflags);
    assert!(douze.decompress_layout().is_some());

    let ctf_maps = store.maps.iter().filter(|m| m.entstats.hasteamspawns && m.entstats.hasflags).count();
    let tdm_maps = store.maps.iter().filter(|m| m.entstats.hasteamspawns).count();
    assert!(ctf_maps >= 20, "expected >= 20 CTF-capable official maps, got {ctf_maps}");
    assert!(tdm_maps >= 30, "expected >= 30 team-capable official maps, got {tdm_maps}");

    // Load real AC configs
    let mut maprot = MapRot::default();
    assert!(maprot.load_file(&dir.join("config/maprot.cfg")));
    let pars = ServerParameters::default();
    maprot.apply_to_maps(&mut store.maps, pars.hx_modeinfo_mask());

    let mut rng = Mt19937::new(42);
    let (next_map, next_mode, next_time) = maprot.pick_next(&store.maps, 6, "", 1000, &pars, &mut rng);
    assert!(!next_map.is_empty());
    assert!(m_mp(next_mode));
    assert!(next_time > 0);

    let mut forbidden = ForbiddenList::default();
    forbidden.load_file(&dir.join("config/forbidden.cfg"));
    assert!(!forbidden.can_speech("what the f u c k"));
    assert!(forbidden.can_speech("good game everyone"));

    let mut geo = GeoIpList::default();
    geo.load_file(&dir.join("config/geoip.cfg"));
    assert_eq!(geo.lookup(u32::from(Ipv4Addr::new(192, 168, 1, 5))), *b"XH");
    assert_eq!(geo.lookup(u32::from(Ipv4Addr::new(10, 0, 0, 1))), *b"XJ");
}

struct TestClient {
    host: Host<UdpSocket>,
    peer: PeerID,
    signing_key: SigningKey,
    cn: i32,
    salt: i32,
    server_pubkey: [u8; 32],
    lifesequence: i32,
}

impl TestClient {
    fn connect(server_port: u16, key_byte: u8) -> Self {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut host = Host::new(
            sock,
            HostSettings {
                peer_limit: 1,
                channel_limit: 3,
                ..Default::default()
            },
        )
        .unwrap();
        let target = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, server_port));
        let peer_id = host.connect(target, 3, 0).unwrap().id();
        let signing_key = SigningKey::from_bytes(&[key_byte; 32]);
        Self {
            host,
            peer: peer_id,
            signing_key,
            cn: -1,
            salt: 0,
            server_pubkey: [0u8; 32],
            lifesequence: -1,
        }
    }

    fn send(&mut self, chan: u8, data: &[u8]) {
        let pkt = Packet::reliable(data);
        self.host.peer_mut(self.peer).send(chan, &pkt).unwrap();
        self.host.flush();
    }

    fn poll_packets(&mut self, wait_ms: u64) -> Vec<(u8, Vec<u8>)> {
        let mut out = Vec::new();
        let deadline = Instant::now() + Duration::from_millis(wait_ms);
        while Instant::now() < deadline {
            while let Some(ev) = self.host.check_events() {
                if let EventNoRef::Receive { channel_id, packet, .. } = ev.no_ref() {
                    out.push((channel_id, packet.data().to_vec()));
                }
            }
            if let Ok(Some(ev)) = self.host.service() {
                if let EventNoRef::Receive { channel_id, packet, .. } = ev.no_ref() {
                    out.push((channel_id, packet.data().to_vec()));
                }
            }
            if !out.is_empty() {
                break;
            }
            thread::sleep(Duration::from_millis(2));
        }
        out
    }

    fn handshake_and_login(
        &mut self,
        name: &str,
        admin_pwd: Option<&str>,
        server_port: u16,
    ) -> (String, i32, i32) {
        // 1. Wait for SV_SERVINFO
        let mut servinfo = None;
        for _ in 0..100 {
            for (ch, data) in self.poll_packets(20) {
                if ch == 1 {
                    let mut r = PacketReader::new(&data);
                    if r.get_int() == SV_SERVINFO {
                        let cn = r.get_int();
                        let proto = r.get_int();
                        let _needsauth = r.get_int();
                        let _haspwd = r.get_int();
                        let salt = r.get_int();
                        let servownip = r.get_ip4();
                        let _myip = r.get_ip4();
                        let myip_cens = r.get_ip4();
                        let connclock = r.get_int();
                        let cc0 = r.get_int() as u8;
                        let cc1 = r.get_int() as u8;
                        let spk = r.get_bytes(32).unwrap();
                        let mut pk = [0u8; 32];
                        pk.copy_from_slice(spk);
                        assert_eq!(proto, PROTOCOL_VERSION);
                        self.cn = cn;
                        self.salt = salt;
                        self.server_pubkey = pk;
                        servinfo = Some((servownip, myip_cens, connclock, [cc0, cc1]));
                        break;
                    }
                }
            }
            if servinfo.is_some() {
                break;
            }
        }
        let (servownip, myip_cens, connclock, cc) = servinfo.expect("never received SV_SERVINFO");

        // 2. Send Ed25519-signed SV_SERVINFO_RESPONSE
        let clientsalt = 7777;
        let clientclock = connclock;
        let cc_str = std::str::from_utf8(&cc).unwrap_or("--");
        let challenge = format!(
            "SERVINFOCHALLENGE<({}) cn: {} c: {} ({}) s: {}:{} {} st: {} ct: {} ({})>",
            self.salt,
            self.cn,
            ip_to_string(myip_cens),
            cc_str,
            ip_to_string(servownip),
            server_port,
            bin_to_hex(&self.server_pubkey),
            connclock,
            clientclock,
            clientsalt
        );
        let client_sig = self.signing_key.sign(challenge.as_bytes()).to_bytes();
        let client_pk = self.signing_key.verifying_key().to_bytes();

        let mut resp = PacketWriter::new();
        resp.put_int(SV_SERVINFO_RESPONSE);
        resp.put_int(clientsalt);
        resp.put_int(clientclock);
        resp.put_int(server_port as i32);
        resp.put_ip4(servownip);
        resp.put_int(1); // wantauth = 1
        resp.put_bytes(&client_pk);
        resp.put_bytes(&client_sig);
        self.send(1, &resp.into_vec());

        // 3. Verify SV_SERVINFO_CONTD + server signature!
        let mut got_contd = false;
        for _ in 0..100 {
            for (_ch, data) in self.poll_packets(20) {
                let mut r = PacketReader::new(&data);
                if r.get_int() == SV_SERVINFO_CONTD {
                    let authed = r.get_int();
                    assert_eq!(authed, 1);
                    let mut srv_sig = [0u8; 64];
                    srv_sig.copy_from_slice(r.get_bytes(64).unwrap());
                    let expected_msg = format!("SERVINFOSIGNED<{}>", bin_to_hex(&client_sig));
                    assert!(
                        ed25519_verify(&self.server_pubkey, expected_msg.as_bytes(), &srv_sig),
                        "server Ed25519 signature must verify!"
                    );
                    let _datecodes = r.get_int();
                    let _clan = r.get_string(MAXTRANS);
                    let _pubcom = r.get_string(MAXTRANS);
                    got_contd = true;
                    break;
                }
            }
            if got_contd {
                break;
            }
        }
        assert!(got_contd, "never received SV_SERVINFO_CONTD");

        // 4. Send SV_CONNECT
        let pwd_hash = admin_pwd
            .map(|p| gen_pwd_hash(name, p, self.salt))
            .unwrap_or_default();
        let mut conn = PacketWriter::new();
        conn.put_int(SV_CONNECT);
        conn.put_int(AC_VERSION);
        conn.put_int(0);
        conn.put_string(name);
        conn.put_string(&pwd_hash);
        conn.put_string("en");
        conn.put_int(if admin_pwd.is_some() { CR_ADMIN } else { CR_DEFAULT });
        conn.put_int(GUN_SNIPER);
        conn.put_int(0);
        conn.put_int(0);
        conn.put_int(0);
        conn.put_int(0);
        conn.put_int(90);
        conn.put_int(50);
        self.send(1, &conn.into_vec());

        // 5. Wait for SV_WELCOME containing SV_MAPCHANGE
        let mut map_info = None;
        for _ in 0..100 {
            for (_ch, data) in self.poll_packets(20) {
                let mut r = PacketReader::new(&data);
                if r.get_int() == SV_WELCOME {
                    let _numclients = r.get_int();
                    let next_tag = r.get_int();
                    assert_eq!(next_tag, SV_MAPCHANGE);
                    let mapname = r.get_string(MAXMAPNAMELEN + 1);
                    let smode = r.get_int();
                    let _cgzlen = r.get_int();
                    let _maprev = r.get_int();
                    let _salt = r.get_int();
                    map_info = Some((mapname, smode, self.cn));
                    break;
                }
            }
            if map_info.is_some() {
                break;
            }
        }
        map_info.expect("never received SV_WELCOME")
    }
}

#[test]
fn test_full_end_to_end_multiplayer_session_and_pings() {
    // Pick an available ephemeral port pair
    let base_port: u16 = 38763;
    let mut scl = ServerConfig::default();
    scl.data_dir = ac_dir();
    scl.serverport = base_port;
    scl.ip = "127.0.0.1".to_string();
    scl.maxclients = 8;
    scl.adminpasswd = "supersecret".to_string();
    scl.servdesc_full = "Rust AC Test Server".to_string();
    scl.logfilepath = String::new(); // don't clutter disk during tests
    scl.filethres = 5;
    scl.ssk = Some("11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff".to_string());

    let mut server = Server::new(scl).expect("failed to start Rust AC server");
    let map_info_lookup: std::collections::HashMap<String, (i32, i32)> = server
        .map_store
        .maps
        .iter()
        .map(|m| (m.name.clone(), (m.cgz_raw.len() as i32, m.maprevision)))
        .collect();

    let running = Arc::new(AtomicBool::new(true));
    let running_srv = running.clone();
    let srv_handle = thread::spawn(move || {
        server.run_forever(&running_srv);
    });

    // Connect Alice (admin) and call vote to switch to ac_douze DM so combat is FFA!
    let mut c1 = TestClient::connect(base_port, 0x42);
    let (_m1, _mode1, cn1) = c1.handshake_and_login("Alice", Some("supersecret"), base_port);

    // Admin votes for ac_douze in Deathmatch (instant pass because Alice is CR_ADMIN!)
    let mut vote_map = PacketWriter::new();
    vote_map.put_int(SV_CALLVOTE);
    vote_map.put_int(SA_MAP);
    vote_map.put_string("ac_douze");
    vote_map.put_int(GMODE_DEATHMATCH);
    vote_map.put_int(15);
    c1.send(1, &vote_map.into_vec());

    // Wait for SV_MAPCHANGE to ac_douze
    let mut switched = false;
    for _ in 0..80 {
        for (_ch, data) in c1.poll_packets(20) {
            let mut r = PacketReader::new(&data);
            if r.get_int() == SV_MAPCHANGE {
                let mname = r.get_string(MAXMAPNAMELEN + 1);
                let mode = r.get_int();
                if mname == "ac_douze" && mode == GMODE_DEATHMATCH {
                    switched = true;
                    break;
                }
            }
        }
        if switched {
            break;
        }
    }
    assert!(switched, "Admin SA_MAP vote to ac_douze DM failed");

    let mut c2 = TestClient::connect(base_port, 0x99);
    let (m2, mode2, cn2) = c2.handshake_and_login("Bob", None, base_port);
    assert_eq!(m2, "ac_douze");
    assert_eq!(mode2, GMODE_DEATHMATCH);
    assert_ne!(cn1, cn2);

    let (douze_len, douze_rev) = map_info_lookup["ac_douze"];
    // Send SV_MAPIDENT for both clients so they spawn
    for c in [&mut c1, &mut c2] {
        let mut mi = PacketWriter::new();
        mi.put_int(SV_MAPIDENT);
        mi.put_int(douze_len);
        mi.put_int(douze_rev);
        c.send(1, &mi.into_vec());
    }

    // Read SV_SPAWNSTATE and send SV_SPAWN for both clients
    for c in [&mut c1, &mut c2] {
        let mut got_spawn = false;
        for _ in 0..80 {
            for (_ch, data) in c.poll_packets(25) {
                let mut r = PacketReader::new(&data);
                if r.get_int() == SV_SPAWNSTATE {
                    c.lifesequence = r.get_int();
                    got_spawn = true;
                    break;
                }
            }
            if got_spawn {
                break;
            }
            // Retry tryspawn if needed
            let mut ts = PacketWriter::new();
            ts.put_int(SV_TRYSPAWN);
            c.send(1, &ts.into_vec());
        }
        assert!(got_spawn, "client {} never received SV_SPAWNSTATE", c.cn);

        let mut sp = PacketWriter::new();
        sp.put_int(SV_SPAWN);
        sp.put_int(c.lifesequence);
        sp.put_int(GUN_SNIPER);
        c.send(1, &sp.into_vec());
    }
    thread::sleep(Duration::from_millis(80));

    // Test SV_PING -> SV_PONG
    let mut ping_pkt = PacketWriter::new();
    ping_pkt.put_int(SV_PING);
    ping_pkt.put_int(98765);
    c1.send(1, &ping_pkt.into_vec());
    let mut got_pong = false;
    for _ in 0..50 {
        for (_ch, data) in c1.poll_packets(20) {
            let mut r = PacketReader::new(&data);
            if r.get_int() == SV_PONG && r.get_int() == 98765 {
                got_pong = true;
                break;
            }
        }
        if got_pong {
            break;
        }
    }
    assert!(got_pong, "SV_PING -> SV_PONG failed");

    // Test Combat: Alice sniper-headshots Bob (info = 1 -> 82 * 3 = 246 dmg, gib, +2 frags!)
    let mut shoot = PacketWriter::new();
    shoot.put_int(SV_SHOOT);
    shoot.put_int(1000); // client millis
    shoot.put_int(GUN_SNIPER);
    shoot.put_int((100.0 * DMF) as i32);
    shoot.put_int((100.0 * DMF) as i32);
    shoot.put_int((10.0 * DMF) as i32);
    shoot.put_int(1); // 1 hit
    shoot.put_int(cn2);
    shoot.put_int(c2.lifesequence);
    shoot.put_int(1); // headshot!
    shoot.put_int((1.0 * DNF) as i32);
    shoot.put_int(0);
    shoot.put_int(0);
    c1.send(1, &shoot.into_vec());

    let mut got_gibdied = false;
    for _ in 0..80 {
        for (_ch, data) in c1.poll_packets(25) {
            let mut r = PacketReader::new(&data);
            if r.get_int() == SV_GIBDIED {
                let victim = r.get_int();
                let actor = r.get_int();
                let frags = r.get_int();
                let gun = r.get_int();
                assert_eq!(victim, cn2);
                assert_eq!(actor, cn1);
                assert_eq!(frags, 2); // sniper headshot gib = +2 frags!
                assert_eq!(gun, GUN_SNIPER);
                got_gibdied = true;
                break;
            }
        }
        if got_gibdied {
            break;
        }
    }
    assert!(got_gibdied, "Expected SV_GIBDIED for sniper headshot");

    // Test UDP ServerInfo Ping + EXTPING_NAMELIST on port+1
    let ping_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    ping_sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let pong_addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, cube_servinfo_port(base_port));

    let mut req = PacketWriter::new();
    req.put_int(12345); // non-zero -> standard pong
    req.put_int(EXTPING_NAMELIST);
    let req_bytes = req.into_vec();
    ping_sock.send_to(&req_bytes, pong_addr).unwrap();

    let mut buf = [0u8; MAXTRANS];
    let (n, _) = ping_sock.recv_from(&mut buf).unwrap();
    assert!(n > req_bytes.len());
    assert_eq!(&buf[..req_bytes.len()], &req_bytes[..]);
    let mut pr = PacketReader::new(&buf[req_bytes.len()..n]);
    assert_eq!(pr.get_int(), PROTOCOL_VERSION);
    assert_eq!(pr.get_int(), GMODE_DEATHMATCH);
    assert_eq!(pr.get_int(), 2); // 2 players!
    let _minrem = pr.get_int();
    assert_eq!(pr.get_string(MAXTRANS), "ac_douze");
    assert_eq!(pr.get_string(MAXTRANS), "Rust AC Test Server");
    assert_eq!(pr.get_int(), 8); // maxclients
    let _flags = pr.get_int();
    assert_eq!(pr.get_int(), EXTPING_NAMELIST);
    let mut names = Vec::new();
    loop {
        let s = pr.get_string(MAXTRANS);
        if s.is_empty() {
            break;
        }
        names.push(s);
    }
    names.sort();
    assert_eq!(names, vec!["Alice", "Bob"]);

    // Test Chat relay: Alice sends SV_TEXT, Bob receives it inside SV_CLIENT
    let mut chat = PacketWriter::new();
    chat.put_int(SV_TEXT);
    chat.put_string("hello bob!");
    c1.send(1, &chat.into_vec());

    let mut bob_got_chat = false;
    for _ in 0..80 {
        for (_ch, data) in c2.poll_packets(25) {
            let mut r = PacketReader::new(&data);
            while r.remaining() > 0 && !r.overread() {
                let tag = r.get_int();
                if tag == SV_CLIENT {
                    let from_cn = r.get_int();
                    let plen = r.get_uint() as usize;
                    if let Some(sub) = r.get_bytes(plen) {
                        let mut sr = PacketReader::new(sub);
                        if sr.get_int() == SV_TEXT && from_cn == cn1 {
                            assert_eq!(sr.get_string(MAXTRANS), "hello bob!");
                            bob_got_chat = true;
                        }
                    }
                } else {
                    break;
                }
            }
            if bob_got_chat {
                break;
            }
        }
        if bob_got_chat {
            break;
        }
    }
    assert!(bob_got_chat, "Bob never received Alice's chat message");

    // Test UDP Extended Info: EXT_UPTIME & EXT_PLAYERSTATS
    let mut ext_req = PacketWriter::new();
    ext_req.put_int(0);
    ext_req.put_int(EXT_UPTIME);
    let ext_bytes = ext_req.into_vec();
    ping_sock.send_to(&ext_bytes, pong_addr).unwrap();
    let (en, _) = ping_sock.recv_from(&mut buf).unwrap();
    let mut er = PacketReader::new(&buf[ext_bytes.len()..en]);
    assert_eq!(er.get_int(), EXT_ACK);
    assert_eq!(er.get_int(), EXT_VERSION);
    assert!(er.get_int() >= 0);

    // Test EXT_PLAYERSTATS for all players (-1): 1 IDs packet + 2 stats packets
    let mut ps_req = PacketWriter::new();
    ps_req.put_int(0);
    ps_req.put_int(EXT_PLAYERSTATS);
    ps_req.put_int(-1);
    let ps_bytes = ps_req.into_vec();
    ping_sock.send_to(&ps_bytes, pong_addr).unwrap();

    let (pn0, _) = ping_sock.recv_from(&mut buf).unwrap();
    let mut pr0 = PacketReader::new(&buf[ps_bytes.len()..pn0]);
    assert_eq!(pr0.get_int(), EXT_ACK);
    assert_eq!(pr0.get_int(), EXT_VERSION);
    assert_eq!(pr0.get_int(), EXT_ERROR_NONE);
    assert_eq!(pr0.get_int(), EXT_PLAYERSTATS_RESP_IDS);
    let mut cns = Vec::new();
    while pr0.remaining() > 0 {
        cns.push(pr0.get_int());
    }
    assert_eq!(cns.len(), 2);

    let mut stat_names = Vec::new();
    for _ in 0..2 {
        let (pn, _) = ping_sock.recv_from(&mut buf).unwrap();
        let mut prs = PacketReader::new(&buf[ps_bytes.len()..pn]);
        assert_eq!(prs.get_int(), EXT_ACK);
        assert_eq!(prs.get_int(), EXT_VERSION);
        assert_eq!(prs.get_int(), EXT_ERROR_NONE);
        assert_eq!(prs.get_int(), EXT_PLAYERSTATS_RESP_STATS);
        let _cn = prs.get_int();
        let _ping = prs.get_int();
        let name = prs.get_string(MAXTRANS);
        let _team = prs.get_string(MAXTRANS);
        let frags = prs.get_int();
        if name == "Alice" {
            assert_eq!(frags, 2);
        }
        stat_names.push(name);
    }
    stat_names.sort();
    assert_eq!(stat_names, vec!["Alice", "Bob"]);

    // Clean shutdown
    running.store(false, Ordering::Relaxed);
    srv_handle.join().expect("server thread panicked");
}
