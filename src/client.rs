use rusty_enet::PeerID;
use crate::constants::*;

#[derive(Debug, Clone, Copy, Default)]
pub struct Vec3 {
    pub x: f32,
    pub y: f32,
    pub z: f32,
}

impl Vec3 {
    pub const fn new(x: f32, y: f32, z: f32) -> Self {
        Self { x, y, z }
    }

    pub fn dist(&self, other: &Self) -> f32 {
        let dx = self.x - other.x;
        let dy = self.y - other.y;
        let dz = self.z - other.z;
        (dx * dx + dy * dy + dz * dz).sqrt()
    }

    pub fn dist_xy(&self, ox: f32, oy: f32) -> f32 {
        let dx = self.x - ox;
        let dy = self.y - oy;
        (dx * dx + dy * dy).sqrt()
    }

    pub fn is_zero(&self) -> bool {
        self.x == 0.0 && self.y == 0.0 && self.z == 0.0
    }

    pub fn magnitude(&self) -> f32 {
        (self.x * self.x + self.y * self.y + self.z * self.z).sqrt()
    }

    pub fn normalize(&mut self) {
        let m = self.magnitude();
        if m > 0.0 {
            self.x /= m;
            self.y /= m;
            self.z /= m;
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct ProjectileState {
    pub projs: [i32; 8],
    pub numprojs: usize,
}

impl ProjectileState {
    pub fn reset(&mut self) {
        self.numprojs = 0;
    }

    pub fn add(&mut self, val: i32) {
        if self.numprojs >= 8 {
            self.numprojs = 0;
        }
        self.projs[self.numprojs] = val;
        self.numprojs += 1;
    }

    pub fn remove(&mut self, val: i32) -> bool {
        for i in 0..self.numprojs {
            if self.projs[i] == val {
                self.numprojs -= 1;
                self.projs[i] = self.projs[self.numprojs];
                return true;
            }
        }
        false
    }
}

#[derive(Debug, Clone)]
pub struct PlayerState {
    pub health: i32,
    pub armour: i32,
    pub primary: i32,
    pub nextprimary: i32,
    pub gunselect: i32,
    pub akimbo: bool,
    pub ammo: [i32; NUMGUNS],
    pub mag: [i32; NUMGUNS],
    pub gunwait: [i32; NUMGUNS],
}

impl Default for PlayerState {
    fn default() -> Self {
        Self {
            health: 100,
            armour: 0,
            primary: GUN_ASSAULT,
            nextprimary: GUN_ASSAULT,
            gunselect: GUN_PISTOL,
            akimbo: false,
            ammo: [0; NUMGUNS],
            mag: [0; NUMGUNS],
            gunwait: [0; NUMGUNS],
        }
    }
}

impl PlayerState {
    pub fn can_pickup(&self, item_type: u8) -> bool {
        match item_type {
            I_CLIPS => {
                let gun = if self.akimbo && self.ammo[GUN_AKIMBO as usize] < AMMOSTATS[GUN_AKIMBO as usize].max {
                    GUN_AKIMBO as usize
                } else {
                    GUN_PISTOL as usize
                };
                self.ammo[gun] < AMMOSTATS[gun].max
            }
            I_AMMO => {
                let p = self.primary as usize;
                p < NUMGUNS && self.ammo[p] < AMMOSTATS[p].max
            }
            I_GRENADE => self.mag[GUN_GRENADE as usize] < AMMOSTATS[GUN_GRENADE as usize].max,
            I_HEALTH => self.health < POWERUPSTATS[0].max,
            I_HELMET | I_ARMOUR => self.armour < POWERUPSTATS[(item_type - I_HEALTH) as usize].max,
            I_AKIMBO => !self.akimbo,
            _ => false,
        }
    }

    fn add_item(stat: &ItemStat, val: &mut i32) {
        *val += stat.add;
        if *val > stat.max {
            *val = stat.max;
        }
    }

    pub fn pickup(&mut self, item_type: u8) {
        match item_type {
            I_CLIPS => {
                Self::add_item(&AMMOSTATS[GUN_PISTOL as usize], &mut self.ammo[GUN_PISTOL as usize]);
                Self::add_item(&AMMOSTATS[GUN_AKIMBO as usize], &mut self.ammo[GUN_AKIMBO as usize]);
            }
            I_AMMO => {
                let p = self.primary as usize;
                if p < NUMGUNS {
                    Self::add_item(&AMMOSTATS[p], &mut self.ammo[p]);
                }
            }
            I_GRENADE => {
                Self::add_item(&AMMOSTATS[GUN_GRENADE as usize], &mut self.mag[GUN_GRENADE as usize]);
            }
            I_HEALTH => {
                Self::add_item(&POWERUPSTATS[0], &mut self.health);
            }
            I_HELMET | I_ARMOUR => {
                Self::add_item(&POWERUPSTATS[(item_type - I_HEALTH) as usize], &mut self.armour);
            }
            I_AKIMBO => {
                self.akimbo = true;
                self.mag[GUN_AKIMBO as usize] = GUNS[GUN_AKIMBO as usize].magsize;
                Self::add_item(&AMMOSTATS[GUN_AKIMBO as usize], &mut self.ammo[GUN_AKIMBO as usize]);
            }
            _ => {}
        }
    }

    pub fn respawn(&mut self) {
        self.health = 100;
        self.armour = 0;
        self.gunselect = GUN_PISTOL;
        self.akimbo = false;
        self.ammo = [0; NUMGUNS];
        self.mag = [0; NUMGUNS];
        self.gunwait = [0; NUMGUNS];
        self.ammo[GUN_KNIFE as usize] = 1;
        self.mag[GUN_KNIFE as usize] = 1;
    }

    pub fn spawn_state(&mut self, gm: i32) {
        self.primary = if m_pistol(gm) {
            GUN_PISTOL
        } else if m_osok(gm) {
            GUN_SNIPER
        } else if m_lss(gm) {
            GUN_KNIFE
        } else {
            self.nextprimary
        };

        if !m_nopistol(gm) {
            let p = GUN_PISTOL as usize;
            self.ammo[p] = AMMOSTATS[p].start - GUNS[p].magsize;
            self.mag[p] = GUNS[p].magsize;
        }
        if !m_noprimary(gm) && valid_weapon(self.primary) {
            let p = self.primary as usize;
            self.ammo[p] = AMMOSTATS[p].start - GUNS[p].magsize;
            self.mag[p] = GUNS[p].magsize;
        }
        self.gunselect = self.primary;
        if m_osok(gm) {
            self.health = 1;
        }
        if m_lms(gm) {
            self.health = 100;
            self.armour = 100;
            self.ammo[GUN_GRENADE as usize] = 2;
        }
    }

    /// Exact 4-tier armour absorption & piercing formula from `entity.h:367-403`.
    pub fn do_damage(&mut self, mut damage: i32, gun: i32) -> i32 {
        if damage == i32::MAX {
            let d = self.health;
            self.armour = 0;
            self.health = 0;
            return d;
        }
        let piercing = if valid_weapon(gun) { GUNS[gun as usize].piercing } else { 0 };
        let armour_section = if self.armour > 75 {
            3
        } else if self.armour > 50 {
            2
        } else if self.armour > 25 {
            1
        } else {
            0
        };
        let ad: i32 = match armour_section {
            0 => (16.0f32 / 25.0f32 * self.armour as f32) as i32,
            1 => (17.0f32 / 25.0f32 * self.armour as f32) as i32 - 1,
            2 | 3 => (4.0f32 / 25.0f32 * self.armour as f32) as i32 + 25,
            _ => damage,
        };
        let ra = (ad as f32 * damage as f32 / 100.0f32) as i32;
        let rd = (ra as f32 - (ra as f32 * (piercing as f32 / 100.0f32))) as i32;
        self.armour -= ra;
        damage -= rd;
        self.health -= damage;
        damage
    }
}

#[derive(Debug, Clone)]
pub struct ClientState {
    pub ps: PlayerState,
    pub o: Vec3,
    pub state: i32,
    pub lastdeath: i32,
    pub lastspawn: i32,
    pub spawn: i32,
    pub lifesequence: i32,
    pub lastclaction: i32,
    pub forced: bool,
    pub lastshot: i32,
    pub grenades: ProjectileState,
    pub akimbomillis: i32,
    pub scoped: bool,
    pub flagscore: i32,
    pub frags: i32,
    pub teamkills: i32,
    pub deaths: i32,
    pub shotdamage: i32,
    pub damage: i32,
    pub events: i32,
    pub lastdisc: i32,
    pub reconnections: i32,
    pub suicides: i32,
    pub friendlyfire: i32,
    pub enemyfire: i32,
    pub goodflags: i32,
    pub antiflags: i32,
}

impl Default for ClientState {
    fn default() -> Self {
        let mut s = Self {
            ps: PlayerState::default(),
            o: Vec3::new(-1e10, -1e10, -1e10),
            state: CS_DEAD,
            lastdeath: 0,
            lastspawn: -1,
            spawn: 0,
            lifesequence: -1,
            lastclaction: 0,
            forced: false,
            lastshot: 0,
            grenades: ProjectileState::default(),
            akimbomillis: 0,
            scoped: false,
            flagscore: 0,
            frags: 0,
            teamkills: 0,
            deaths: 0,
            shotdamage: 0,
            damage: 0,
            events: 0,
            lastdisc: 0,
            reconnections: 0,
            suicides: 0,
            friendlyfire: 0,
            enemyfire: 0,
            goodflags: 0,
            antiflags: 0,
        };
        s.reset();
        s
    }
}

impl ClientState {
    pub fn is_alive(&self, gamemillis: i32) -> bool {
        self.state == CS_ALIVE || (self.state == CS_DEAD && gamemillis - self.lastdeath <= DEATHMILLIS)
    }

    pub fn reset(&mut self) {
        self.state = CS_DEAD;
        self.lifesequence = -1;
        self.grenades.reset();
        self.akimbomillis = 0;
        self.scoped = false;
        self.forced = false;
        self.flagscore = 0;
        self.frags = 0;
        self.teamkills = 0;
        self.deaths = 0;
        self.shotdamage = 0;
        self.damage = 0;
        self.events = 0;
        self.lastdisc = 0;
        self.reconnections = 0;
        self.lastdeath = 0;
        self.lastclaction = 0;
        self.suicides = 0;
        self.friendlyfire = 0;
        self.enemyfire = 0;
        self.goodflags = 0;
        self.antiflags = 0;
        self.respawn();
    }

    pub fn respawn(&mut self) {
        self.ps.respawn();
        self.o = Vec3::new(-1e10, -1e10, -1e10);
        self.lastspawn = -1;
        self.spawn = 0;
        self.lastshot = 0;
        self.akimbomillis = 0;
        self.scoped = false;
    }
}

#[derive(Debug, Clone)]
pub enum GameEvent {
    Shot {
        millis: i32,
        id: i32,
        gun: i32,
        from: Vec3,
        to: Vec3,
    },
    Explode {
        millis: i32,
        id: i32,
        gun: i32,
    },
    Hit {
        target: i32,
        lifesequence: i32,
        info: i32,
        dist: f32,
        dir: Vec3,
    },
    Akimbo {
        millis: i32,
        id: i32,
    },
    Reload {
        millis: i32,
        id: i32,
        gun: i32,
    },
    Suicide,
    Pickup {
        ent: i32,
    },
}

impl GameEvent {
    pub fn timed_millis(&self) -> Option<i32> {
        match self {
            GameEvent::Shot { millis, .. }
            | GameEvent::Explode { millis, .. }
            | GameEvent::Akimbo { millis, .. }
            | GameEvent::Reload { millis, .. } => Some(*millis),
            _ => None,
        }
    }

    pub fn is_hit(&self) -> bool {
        matches!(self, GameEvent::Hit { .. })
    }
}

#[derive(Debug, Clone)]
pub struct SavedScore {
    pub name: String,
    pub ip_net: u32,
    pub frags: i32,
    pub flagscore: i32,
    pub deaths: i32,
    pub teamkills: i32,
    pub shotdamage: i32,
    pub damage: i32,
    pub team: i32,
    pub events: i32,
    pub lastdisc: i32,
    pub reconnections: i32,
    pub valid: bool,
    pub forced: bool,
}

impl SavedScore {
    pub fn new(name: String, ip_net: u32) -> Self {
        Self {
            name,
            ip_net,
            frags: 0,
            flagscore: 0,
            deaths: 0,
            teamkills: 0,
            shotdamage: 0,
            damage: 0,
            team: TEAM_SPECT,
            events: 0,
            lastdisc: 0,
            reconnections: 0,
            valid: false,
            forced: false,
        }
    }

    pub fn reset_values(&mut self) {
        self.frags = 0;
        self.flagscore = 0;
        self.deaths = 0;
        self.teamkills = 0;
        self.shotdamage = 0;
        self.damage = 0;
        self.events = 0;
        self.lastdisc = 0;
        self.reconnections = 0;
    }

    pub fn save(&mut self, cs: &ClientState, team: i32) {
        self.frags = cs.frags;
        self.flagscore = cs.flagscore;
        self.deaths = cs.deaths;
        self.teamkills = cs.teamkills;
        self.shotdamage = cs.shotdamage;
        self.damage = cs.damage;
        self.forced = cs.forced;
        self.events = cs.events;
        self.lastdisc = cs.lastdisc;
        self.reconnections = cs.reconnections;
        self.team = team;
        self.valid = true;
    }

    pub fn restore(&mut self, cs: &mut ClientState) {
        cs.frags = self.frags;
        cs.flagscore = self.flagscore;
        cs.deaths = self.deaths;
        cs.teamkills = self.teamkills;
        cs.shotdamage = self.shotdamage;
        cs.damage = self.damage;
        cs.forced = self.forced;
        cs.events = self.events;
        cs.lastdisc = self.lastdisc;
        cs.reconnections = self.reconnections;
        self.reset_values();
    }
}

#[derive(Debug, Clone)]
pub struct Ban {
    pub ip_net: u32,
    pub millis: i32,
    pub ban_type: i32,
}

#[derive(Debug, Clone)]
pub struct GlobalBan {
    pub ip_net: u32,
    pub mask_net: u32,
}

#[derive(Debug, Clone)]
pub struct ServerEntity {
    pub ent_type: u8,
    pub spawned: bool,
    pub legalpickup: bool,
    pub twice: bool,
    pub spawntime: i32,
    pub x: i16,
    pub y: i16,
}

#[derive(Debug, Clone)]
pub struct FlagInfo {
    pub state: i32,
    pub actor_cn: i32,
    pub pos: [f32; 3],
    pub lastupdate: i32,
    pub stolentime: i32,
    pub x: i16,
    pub y: i16,
}

impl Default for FlagInfo {
    fn default() -> Self {
        Self {
            state: CTFF_INBASE,
            actor_cn: -1,
            pos: [0.0; 3],
            lastupdate: -1,
            stolentime: 0,
            x: -1,
            y: -1,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientType {
    Empty,
    TcpIp,
}

#[derive(Debug, Clone)]
pub struct Client {
    pub ctype: ClientType,
    pub clientnum: usize,
    pub clientsequence: i32,
    pub peer_id: Option<PeerID>,
    pub hostname: String,
    pub ip: u32,          // host byte order
    pub ip_net: u32,      // network byte order (ENet address.host)
    pub port: u16,
    pub ip_censored: u32, // host byte order, last 12 bits zeroed
    pub connectclock: i32,
    pub country: [u8; 2],
    pub has_pubkey: bool,
    pub pubkey: [u8; 32],
    pub pubkey_hex: String,
    pub name: String,
    pub team: i32,
    pub maxroll: i32,
    pub maxrolleffect: i32,
    pub ffov: i32,
    pub scopefov: i32,
    pub lang: String,
    pub ping: i32,
    pub skin: [i32; 2],
    pub vote: i32,
    pub role: i32,
    pub connectmillis: i32,
    pub ldt: i32,
    pub spj: i32,
    pub mute: i32,
    pub spam: i32,
    pub lastvc: i32,
    pub acversion: i32,
    pub acbuildtype: i32,
    pub isauthed: bool,
    pub needsauth: bool,
    pub haswelcome: bool,
    pub isonrightmap: bool,
    pub loggedwrongmap: bool,
    pub freshgame: bool,
    pub timesync: bool,
    pub ispaused: bool,
    pub overflow: i32,
    pub gameoffset: i32,
    pub lastevent: i32,
    pub lastvotecall: i32,
    pub lastprofileupdate: i32,
    pub fastprofileupdates: i32,
    pub state: ClientState,
    pub events: Vec<GameEvent>,
    pub position: Vec<u8>,
    pub messages: Vec<u8>,
    pub lastsaytext: String,
    pub saychars: i32,
    pub lastsay: i32,
    pub spamcount: i32,
    pub badspeech: i32,
    pub badmillis: i32,
    pub at3_score: i32,
    pub at3_lastforce: i32,
    pub at3_dontmove: bool,
    pub spawnindex: i32,
    pub spawnperm: i32,
    pub spawnpermsent: i32,
    pub autospawn: bool,
    pub salt: i32,
    pub pwd: String,
    pub spectcn: i32,
    pub mapcollisions: i32,
    pub farpickups: i32,
    pub bottom_rtt: u32,
    pub lag: i32,
    pub nvotes: i32,
    pub ffire: i32,
    pub f: i32,
    pub yaw: i32,
    pub pitch: i32,
}

impl Client {
    pub fn new(cn: usize) -> Self {
        Self {
            ctype: ClientType::Empty,
            clientnum: cn,
            clientsequence: 0,
            peer_id: None,
            hostname: String::new(),
            ip: 0,
            ip_net: 0,
            port: 0,
            ip_censored: 0,
            connectclock: 0,
            country: [b'-', b'-'],
            has_pubkey: false,
            pubkey: [0u8; 32],
            pubkey_hex: String::new(),
            name: String::new(),
            team: TEAM_SPECT,
            maxroll: 0,
            maxrolleffect: 0,
            ffov: 0,
            scopefov: 0,
            lang: String::new(),
            ping: 9999,
            skin: [0, 0],
            vote: VOTE_NEUTRAL,
            role: CR_DEFAULT,
            connectmillis: 0,
            ldt: 0,
            spj: 0,
            mute: 0,
            spam: 0,
            lastvc: 0,
            acversion: 0,
            acbuildtype: 0,
            isauthed: false,
            needsauth: false,
            haswelcome: false,
            isonrightmap: false,
            loggedwrongmap: false,
            freshgame: false,
            timesync: false,
            ispaused: false,
            overflow: 0,
            gameoffset: 0,
            lastevent: 0,
            lastvotecall: 0,
            lastprofileupdate: 0,
            fastprofileupdates: 0,
            state: ClientState::default(),
            events: Vec::new(),
            position: Vec::new(),
            messages: Vec::new(),
            lastsaytext: String::new(),
            saychars: 0,
            lastsay: 0,
            spamcount: 0,
            badspeech: 0,
            badmillis: 0,
            at3_score: 0,
            at3_lastforce: 0,
            at3_dontmove: false,
            spawnindex: -1,
            spawnperm: SP_WRONGMAP,
            spawnpermsent: 0,
            autospawn: false,
            salt: 0,
            pwd: String::new(),
            spectcn: -1,
            mapcollisions: 0,
            farpickups: 0,
            bottom_rtt: 9999,
            lag: 0,
            nvotes: 0,
            ffire: 0,
            f: 0,
            yaw: 0,
            pitch: 0,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.ctype == ClientType::Empty
    }

    pub fn is_lagging(&self) -> bool {
        self.spj > 50 || self.ping > 500 || self.ldt > 80
    }

    pub fn add_event(&mut self, ev: GameEvent) {
        if self.events.len() <= 100 {
            self.events.push(ev);
        }
    }

    pub fn mapchange(&mut self, servmillis: i32, getmap: bool) {
        self.state.reset();
        self.events.clear();
        self.overflow = 0;
        self.timesync = false;
        self.isonrightmap = false;
        self.spawnperm = SP_WRONGMAP;
        self.spawnpermsent = servmillis;
        self.autospawn = false;
        if !getmap {
            self.loggedwrongmap = false;
            self.freshgame = true;
        }
        self.lastevent = 0;
        self.at3_lastforce = 0;
        self.mapcollisions = 0;
        self.farpickups = 0;
        self.lag = 0;
        self.ldt = 0;
        self.spj = 0;
        self.ffire = 0;
        self.f = 0;
        self.yaw = 0;
        self.pitch = 0;
        self.ispaused = false;
    }

    pub fn reset(&mut self, servmillis: i32) {
        self.name.clear();
        self.pwd.clear();
        self.lang.clear();
        self.country = [b'-', b'-'];
        self.ip = 0;
        self.ip_net = 0;
        self.ip_censored = 0;
        self.has_pubkey = false;
        self.pubkey = [0u8; 32];
        self.pubkey_hex.clear();
        self.bottom_rtt = 9999;
        self.ping = 9999;
        self.team = TEAM_SPECT;
        self.maxroll = 0;
        self.maxrolleffect = 0;
        self.ffov = 0;
        self.scopefov = 0;
        self.state.state = CS_SPECTATE;
        self.skin = [0, 0];
        self.position.clear();
        self.messages.clear();
        self.isauthed = false;
        self.haswelcome = false;
        self.role = CR_DEFAULT;
        self.lastvotecall = 0;
        self.lastprofileupdate = 0;
        self.fastprofileupdates = 0;
        self.vote = VOTE_NEUTRAL;
        self.lastsaytext.clear();
        self.saychars = 0;
        self.spawnindex = -1;
        self.mapchange(servmillis, false);
        self.freshgame = false;
        self.mute = 0;
        self.spam = 0;
        self.lastvc = 0;
        self.badspeech = 0;
        self.badmillis = 0;
        self.nvotes = 0;
        self.ispaused = false;
    }

    pub fn zap(&mut self) {
        self.ctype = ClientType::Empty;
        self.peer_id = None;
        self.role = CR_DEFAULT;
        self.isauthed = false;
        self.haswelcome = false;
    }
}
