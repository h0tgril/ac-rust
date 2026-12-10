#![allow(dead_code)]

pub const AC_VERSION: i32 = 1302;
pub const AC_MASTER_URI: &str = "ms.cubers.net";
pub const AC_MASTER_PORT: u16 = 28760;

pub const MAXCLIENTS: usize = 256;
pub const MAXPLAYERS: usize = 32;
pub const MAXCLIENTSONMASTER: usize = 16;
pub const DEFAULTCLIENTS: usize = 6;
pub const MAXTRANS: usize = 5000;
pub const MAXSTRLEN: usize = 260;
pub const MAXNAMELEN: usize = 15;
pub const MAXMAPNAMELEN: usize = 31;
pub const MAXMAPSENDSIZE: usize = 65536;
pub const MAXCFGFILESIZE: usize = 65536;
pub const MAXDEMOSENDSIZE: usize = 10_240_001;
pub const MAXGZMSGSIZE: usize = 65536;
pub const MAXDEMOS: usize = 24;

pub const CUBE_DEFAULT_SERVER_PORT: u16 = 28763;
pub const CUBE_SERVINFO_PORT_LAN: u16 = 28762;
pub const fn cube_servinfo_port(serverport: u16) -> u16 {
    serverport.wrapping_add(1)
}

pub const CLIENTIPCENSOR: u32 = 12;
pub const PROTOCOL_VERSION: i32 = 1300;
pub const DEMO_VERSION: i32 = 2;
pub const DEMO_MAGIC: &[u8; 16] = b"ASSAULTCUBE_DEMO";
pub const DEMO_MINTIME: i32 = 10000;
pub const DEATHMILLIS: i32 = 300;
pub const TIGERHASHSIZE: usize = 24;

pub const DMF: f32 = 16.0;
pub const DNF: f32 = 100.0;
pub const DVELF: f32 = 4.0;
pub const MAXPITCH: f32 = 90.0;
pub const PITCHBITS: usize = 8;
pub const YAWBITS: usize = 10;
pub const FLAGBITS: usize = 11;

pub const MAPVERSION: i32 = 10;
pub const SMALLEST_FACTOR: i32 = 6;
pub const DEFAULT_FACTOR: i32 = 8;
pub const SERVERMAXMAPFACTOR: i32 = 10;
pub const LARGEST_FACTOR: i32 = 11;
pub const MAXENTITIES: usize = 65535;
pub const MAXHEADEREXTRA: usize = 1 << 20;
pub const MINBORD: i32 = 2;
pub const MINSPAWNS: i32 = 5;
pub const MINFLAGDISTANCE: i32 = 24;

// Network message codes (SV_*)
pub const SV_SERVINFO: i32 = 0;
pub const SV_SERVINFO_RESPONSE: i32 = 1;
pub const SV_SERVINFO_CONTD: i32 = 2;
pub const SV_WELCOME: i32 = 3;
pub const SV_INITCLIENT: i32 = 4;
pub const SV_POS: i32 = 5;
pub const SV_POSC: i32 = 6;
pub const SV_POSC2: i32 = 7;
pub const SV_POSC3: i32 = 8;
pub const SV_POSC4: i32 = 9;
pub const SV_POSN: i32 = 10;
pub const SV_TEXT: i32 = 11;
pub const SV_TEAMTEXT: i32 = 12;
pub const SV_TEXTME: i32 = 13;
pub const SV_TEAMTEXTME: i32 = 14;
pub const SV_TEXTPRIVATE: i32 = 15;
pub const SV_SOUND: i32 = 16;
pub const SV_VOICECOM: i32 = 17;
pub const SV_VOICECOMTEAM: i32 = 18;
pub const SV_CDIS: i32 = 19;
pub const SV_SHOOT: i32 = 20;
pub const SV_EXPLODE: i32 = 21;
pub const SV_SUICIDE: i32 = 22;
pub const SV_AKIMBO: i32 = 23;
pub const SV_RELOAD: i32 = 24;
pub const SV_GIBDIED: i32 = 25;
pub const SV_DIED: i32 = 26;
pub const SV_GIBDAMAGE: i32 = 27;
pub const SV_DAMAGE: i32 = 28;
pub const SV_HITPUSH: i32 = 29;
pub const SV_SHOTFX: i32 = 30;
pub const SV_THROWNADE: i32 = 31;
pub const SV_TRYSPAWN: i32 = 32;
pub const SV_SPAWNSTATE: i32 = 33;
pub const SV_SPAWN: i32 = 34;
pub const SV_SPAWNDENY: i32 = 35;
pub const SV_FORCEDEATH: i32 = 36;
pub const SV_RESUME: i32 = 37;
pub const SV_DISCSCORES: i32 = 38;
pub const SV_TIMEUP: i32 = 39;
pub const SV_EDITENT: i32 = 40;
pub const SV_ITEMACC: i32 = 41;
pub const SV_MAPCHANGE: i32 = 42;
pub const SV_ITEMSPAWN: i32 = 43;
pub const SV_ITEMPICKUP: i32 = 44;
pub const SV_PING: i32 = 45;
pub const SV_PONG: i32 = 46;
pub const SV_CLIENTPING: i32 = 47;
pub const SV_EDITMODE: i32 = 48;
pub const SV_EDITXY: i32 = 49;
pub const SV_EDITARCH: i32 = 50;
pub const SV_EDITBLOCK: i32 = 51;
pub const SV_EDITD: i32 = 52;
pub const SV_EDITE: i32 = 53;
pub const SV_NEWMAP: i32 = 54;
pub const SV_SENDMAP: i32 = 55;
pub const SV_RECVMAP: i32 = 56;
pub const SV_REMOVEMAP: i32 = 57;
pub const SV_SERVMSG: i32 = 58;
pub const SV_SERVMSGVERB: i32 = 59;
pub const SV_ITEMLIST: i32 = 60;
pub const SV_WEAPCHANGE: i32 = 61;
pub const SV_PRIMARYWEAP: i32 = 62;
pub const SV_FLAGACTION: i32 = 63;
pub const SV_FLAGINFO: i32 = 64;
pub const SV_FLAGMSG: i32 = 65;
pub const SV_FLAGCNT: i32 = 66;
pub const SV_ARENAWIN: i32 = 67;
pub const SV_SETADMIN: i32 = 68;
pub const SV_SERVOPINFO: i32 = 69;
pub const SV_CALLVOTE: i32 = 70;
pub const SV_CALLVOTESUC: i32 = 71;
pub const SV_CALLVOTEERR: i32 = 72;
pub const SV_VOTE: i32 = 73;
pub const SV_VOTERESULT: i32 = 74;
pub const SV_SETTEAM: i32 = 75;
pub const SV_TEAMDENY: i32 = 76;
pub const SV_SERVERMODE: i32 = 77;
pub const SV_IPLIST: i32 = 78;
pub const SV_SPECTCN: i32 = 79;
pub const SV_LISTDEMOS: i32 = 80;
pub const SV_SENDDEMOLIST: i32 = 81;
pub const SV_GETDEMO: i32 = 82;
pub const SV_SENDDEMO: i32 = 83;
pub const SV_DEMOPLAYBACK: i32 = 84;
pub const SV_CONNECT: i32 = 85;
pub const SV_SWITCHNAME: i32 = 86;
pub const SV_SWITCHSKIN: i32 = 87;
pub const SV_SWITCHTEAM: i32 = 88;
pub const SV_CLIENT: i32 = 89;
pub const SV_EXTENSION: i32 = 90;
pub const SV_MAPIDENT: i32 = 91;
pub const SV_DEMOCHECKSUM: i32 = 92;
pub const SV_DEMOSIGNATURE: i32 = 93;
pub const SV_PAUSEMODE: i32 = 94;
pub const SV_GETVITA: i32 = 95;
pub const SV_VITADATA: i32 = 96;
pub const SV_NUM: i32 = 97;

// Server actions (SA_*)
pub const SA_KICK: i32 = 0;
pub const SA_BAN: i32 = 1;
pub const SA_REMBANS: i32 = 2;
pub const SA_MASTERMODE: i32 = 3;
pub const SA_AUTOTEAM: i32 = 4;
pub const SA_FORCETEAM: i32 = 5;
pub const SA_GIVEADMIN: i32 = 6;
pub const SA_MAP: i32 = 7;
pub const SA_RECORDDEMO: i32 = 8;
pub const SA_STOPDEMO: i32 = 9;
pub const SA_CLEARDEMOS: i32 = 10;
pub const SA_SERVERDESC: i32 = 11;
pub const SA_SHUFFLETEAMS: i32 = 12;
pub const SA_PAUSE: i32 = 13;
pub const SA_NUM: i32 = 14;

// Vote values
pub const VOTE_NEUTRAL: i32 = 0;
pub const VOTE_YES: i32 = 1;
pub const VOTE_NO: i32 = 2;
pub const VOTE_NUM: i32 = 3;

// Vote errors
pub const VOTEE_DISABLED: i32 = 0;
pub const VOTEE_CUR: i32 = 1;
pub const VOTEE_MUL: i32 = 2;
pub const VOTEE_MAX: i32 = 3;
pub const VOTEE_AREA: i32 = 4;
pub const VOTEE_PERMISSION: i32 = 5;
pub const VOTEE_INVALID: i32 = 6;
pub const VOTEE_WEAK: i32 = 7;
pub const VOTEE_NEXT: i32 = 8;
pub const VOTEE_NUM: i32 = 9;

// Master modes
pub const MM_OPEN: i32 = 0;
pub const MM_PRIVATE: i32 = 1;
pub const MM_MATCH: i32 = 2;
pub const MM_NUM: i32 = 3;
pub const MM_MASK: i32 = 0x03;

// Autoteam flags
pub const AT_DISABLED: i32 = 0;
pub const AT_ENABLED: i32 = 1;
pub const AT_SHUFFLE: i32 = 2;

// Flag states
pub const CTFF_INBASE: i32 = 0;
pub const CTFF_STOLEN: i32 = 1;
pub const CTFF_DROPPED: i32 = 2;
pub const CTFF_IDLE: i32 = 3;

// Flag actions
pub const FA_PICKUP: i32 = 0;
pub const FA_STEAL: i32 = 1;
pub const FA_DROP: i32 = 2;
pub const FA_LOST: i32 = 3;
pub const FA_RETURN: i32 = 4;
pub const FA_SCORE: i32 = 5;
pub const FA_NUM: i32 = 6;
pub const FA_RESET: i32 = 7;

// Flag messages
pub const FM_PICKUP: i32 = 0;
pub const FM_DROP: i32 = 1;
pub const FM_LOST: i32 = 2;
pub const FM_RETURN: i32 = 3;
pub const FM_SCORE: i32 = 4;
pub const FM_KTFSCORE: i32 = 5;
pub const FM_SCOREFAIL: i32 = 6;
pub const FM_RESET: i32 = 7;
pub const FM_NUM: i32 = 8;

// Force team reasons
pub const FTR_INFO: i32 = 0;
pub const FTR_PLAYERWISH: i32 = 1;
pub const FTR_AUTOTEAM: i32 = 2;
pub const FTR_SILENTFORCE: i32 = 3;

// Spawn permission
pub const SP_OK: i32 = 0;
pub const SP_REFILLMATCH: i32 = 1;
pub const SP_OK_NUM: i32 = 2;
pub const SP_WRONGMAP: i32 = 3;
pub const SP_SPECT: i32 = 4;

// Header extra types
pub const HX_UNUSED: u32 = 0;
pub const HX_MAPINFO: u32 = 1;
pub const HX_MODEINFO: u32 = 2;
pub const HX_ARTIST: u32 = 3;
pub const HX_EDITUNDO: u32 = 4;
pub const HX_CONFIG: u32 = 5;
pub const HX_VANTAGEPOINT: u32 = 6;
pub const HX_TYPEMASK: u32 = 0x3f;

// Disconnect reasons
pub const DISC_PROTOCOL: i32 = 0;
pub const DISC_EOP: i32 = 1;
pub const DISC_CN: i32 = 2;
pub const DISC_TAGT: i32 = 3;
pub const DISC_DUP: i32 = 4;
pub const DISC_OVERFLOW: i32 = 5;
pub const DISC_RANDOM: i32 = 6;
pub const DISC_VOODOO: i32 = 7;
pub const DISC_SYNC: i32 = 8;
pub const DISC_AUTH: i32 = 9;
pub const DISC_REFUSED: i32 = 16;
pub const DISC_BANNED: i32 = 17;
pub const DISC_BLACKLISTED: i32 = 18;
pub const DISC_WRONGPW: i32 = 19;
pub const DISC_MAXCLIENTS: i32 = 20;
pub const DISC_PRIVATE: i32 = 21;
pub const DISC_OVERLOAD: i32 = 22;
pub const DISC_REMOVED: i32 = 32;
pub const DISC_SOPLOGINFAIL: i32 = 33;
pub const DISC_BADNICK: i32 = 34;
pub const DISC_ANNOY: i32 = 35;
pub const DISC_SPAM: i32 = 36;
pub const DISC_DOS: i32 = 37;
pub const DISC_SPEEDING: i32 = 38;
pub const DISC_FISHSLAP: i32 = 39;
pub const DISC_AFK: i32 = 40;
pub const DISC_KICK: i32 = 48;
pub const DISC_BAN: i32 = 49;
pub const DISC_VOTEKICK: i32 = 50;
pub const DISC_VOTEBAN: i32 = 51;
pub const DISC_OPKICK: i32 = 52;
pub const DISC_OPBAN: i32 = 53;
pub const DISC_TKKICK: i32 = 54;
pub const DISC_TKBAN: i32 = 55;
pub const DISC_FFKICK: i32 = 56;
pub const DISC_FFBAN: i32 = 57;
pub const DISC_AUTOKICK: i32 = 58;
pub const DISC_AUTOBAN: i32 = 59;
pub const DISC_UNKNOWN: i32 = 99;

// Ban types
pub const BAN_NONE: i32 = 0;
pub const BAN_VOTE: i32 = 1;
pub const BAN_AUTO: i32 = 2;
pub const BAN_BLACKLIST: i32 = 3;
pub const BAN_VITA: i32 = 4;
pub const BAN_MASTER: i32 = 5;

// Ext info / pong constants
pub const EXT_ACK: i32 = -1;
pub const EXT_VERSION: i32 = 104;
pub const EXT_ERROR_NONE: i32 = 0;
pub const EXT_ERROR: i32 = 1;
pub const EXT_PLAYERSTATS_RESP_IDS: i32 = -10;
pub const EXT_UPTIME: i32 = 0;
pub const EXT_PLAYERSTATS: i32 = 1;
pub const EXT_TEAMSCORE: i32 = 2;
pub const EXT_PLAYERSTATS_RESP_STATS: i32 = -11;

pub const PONGFLAG_PASSWORD: i32 = 0;
pub const PONGFLAG_BANNED: i32 = 1;
pub const PONGFLAG_BLACKLIST: i32 = 2;
pub const PONGFLAG_MASTERMODE: i32 = 6;

pub const EXTPING_NOP: i32 = 0;
pub const EXTPING_NAMELIST: i32 = 1;
pub const EXTPING_SERVERINFO: i32 = 2;
pub const EXTPING_MAPROT: i32 = 3;
pub const EXTPING_UPLINKSTATS: i32 = 4;

// Game modes
pub const GMODE_DEMO: i32 = -1;
pub const GMODE_TEAMDEATHMATCH: i32 = 0;
pub const GMODE_COOPEDIT: i32 = 1;
pub const GMODE_DEATHMATCH: i32 = 2;
pub const GMODE_SURVIVOR: i32 = 3;
pub const GMODE_TEAMSURVIVOR: i32 = 4;
pub const GMODE_CTF: i32 = 5;
pub const GMODE_PISTOLFRENZY: i32 = 6;
pub const GMODE_BOTTEAMDEATHMATCH: i32 = 7;
pub const GMODE_BOTDEATHMATCH: i32 = 8;
pub const GMODE_LASTSWISSSTANDING: i32 = 9;
pub const GMODE_ONESHOTONEKILL: i32 = 10;
pub const GMODE_TEAMONESHOTONEKILL: i32 = 11;
pub const GMODE_BOTONESHOTONEKILL: i32 = 12;
pub const GMODE_HUNTTHEFLAG: i32 = 13;
pub const GMODE_TEAMKEEPTHEFLAG: i32 = 14;
pub const GMODE_KEEPTHEFLAG: i32 = 15;
pub const GMODE_TEAMPF: i32 = 16;
pub const GMODE_TEAMLSS: i32 = 17;
pub const GMODE_BOTPISTOLFRENZY: i32 = 18;
pub const GMODE_BOTLSS: i32 = 19;
pub const GMODE_BOTTEAMSURVIVOR: i32 = 20;
pub const GMODE_BOTTEAMONESHOTONKILL: i32 = 21;
pub const GMODE_NUM: usize = 22;

pub const GMMASK_TEAMDEATHMATCH: i32 = 1 << GMODE_TEAMDEATHMATCH;
pub const GMMASK_COOPEDIT: i32 = 1 << GMODE_COOPEDIT;
pub const GMMASK_DEATHMATCH: i32 = 1 << GMODE_DEATHMATCH;
pub const GMMASK_SURVIVOR: i32 = 1 << GMODE_SURVIVOR;
pub const GMMASK_TEAMSURVIVOR: i32 = 1 << GMODE_TEAMSURVIVOR;
pub const GMMASK_CTF: i32 = 1 << GMODE_CTF;
pub const GMMASK_PISTOLFRENZY: i32 = 1 << GMODE_PISTOLFRENZY;
pub const GMMASK_BOTTEAMDEATHMATCH: i32 = 1 << GMODE_BOTTEAMDEATHMATCH;
pub const GMMASK_BOTDEATHMATCH: i32 = 1 << GMODE_BOTDEATHMATCH;
pub const GMMASK_LASTSWISSSTANDING: i32 = 1 << GMODE_LASTSWISSSTANDING;
pub const GMMASK_ONESHOTONEKILL: i32 = 1 << GMODE_ONESHOTONEKILL;
pub const GMMASK_TEAMONESHOTONEKILL: i32 = 1 << GMODE_TEAMONESHOTONEKILL;
pub const GMMASK_BOTONESHOTONEKILL: i32 = 1 << GMODE_BOTONESHOTONEKILL;
pub const GMMASK_HUNTTHEFLAG: i32 = 1 << GMODE_HUNTTHEFLAG;
pub const GMMASK_TEAMKEEPTHEFLAG: i32 = 1 << GMODE_TEAMKEEPTHEFLAG;
pub const GMMASK_KEEPTHEFLAG: i32 = 1 << GMODE_KEEPTHEFLAG;
pub const GMMASK_TEAMPF: i32 = 1 << GMODE_TEAMPF;
pub const GMMASK_TEAMLSS: i32 = 1 << GMODE_TEAMLSS;
pub const GMMASK_BOTPISTOLFRENZY: i32 = 1 << GMODE_BOTPISTOLFRENZY;
pub const GMMASK_BOTLSS: i32 = 1 << GMODE_BOTLSS;
pub const GMMASK_BOTTEAMSURVIVOR: i32 = 1 << GMODE_BOTTEAMSURVIVOR;
pub const GMMASK_BOTTEAMONESHOTONKILL: i32 = 1 << GMODE_BOTTEAMONESHOTONKILL;

pub const GMMASK_ALL: i32 = (1 << GMODE_NUM) - 1;
pub const GMMASK_FLAGS: i32 =
    GMMASK_CTF | GMMASK_HUNTTHEFLAG | GMMASK_KEEPTHEFLAG | GMMASK_TEAMKEEPTHEFLAG;
pub const GMMASK_FLAGENTS: i32 = GMMASK_CTF | GMMASK_KEEPTHEFLAG | GMMASK_TEAMKEEPTHEFLAG;
pub const GMMASK_MP: i32 = GMMASK_TEAMDEATHMATCH
    | GMMASK_COOPEDIT
    | GMMASK_DEATHMATCH
    | GMMASK_SURVIVOR
    | GMMASK_TEAMSURVIVOR
    | GMMASK_CTF
    | GMMASK_PISTOLFRENZY
    | GMMASK_LASTSWISSSTANDING
    | GMMASK_ONESHOTONEKILL
    | GMMASK_TEAMONESHOTONEKILL
    | GMMASK_HUNTTHEFLAG
    | GMMASK_TEAMKEEPTHEFLAG
    | GMMASK_KEEPTHEFLAG
    | GMMASK_TEAMPF
    | GMMASK_TEAMLSS;
pub const GMMASK_MPNOCOOP: i32 = GMMASK_MP & !GMMASK_COOPEDIT;
pub const GMMASK_TEAMSPAWN: i32 = GMMASK_BOTTEAMDEATHMATCH
    | GMMASK_BOTTEAMONESHOTONKILL
    | GMMASK_BOTTEAMSURVIVOR
    | GMMASK_TEAMDEATHMATCH
    | GMMASK_TEAMSURVIVOR
    | GMMASK_CTF
    | GMMASK_TEAMONESHOTONEKILL
    | GMMASK_HUNTTHEFLAG
    | GMMASK_TEAMPF
    | GMMASK_TEAMLSS;
pub const GMMASK_FFASPAWN: i32 = GMMASK_BOTDEATHMATCH
    | GMMASK_BOTLSS
    | GMMASK_BOTONESHOTONEKILL
    | GMMASK_BOTPISTOLFRENZY
    | GMMASK_COOPEDIT
    | GMMASK_DEATHMATCH
    | GMMASK_SURVIVOR
    | GMMASK_PISTOLFRENZY
    | GMMASK_LASTSWISSSTANDING
    | GMMASK_ONESHOTONEKILL
    | GMMASK_KEEPTHEFLAG
    | GMMASK_TEAMKEEPTHEFLAG;

#[inline]
pub fn m_lms(gm: i32) -> bool {
    gm == 3 || gm == 4 || gm == 20
}
#[inline]
pub fn m_ctf(gm: i32) -> bool {
    gm == 5
}
#[inline]
pub fn m_pistol(gm: i32) -> bool {
    gm == 6 || gm == 16 || gm == 18
}
#[inline]
pub fn m_lss(gm: i32) -> bool {
    gm == 9 || gm == 17 || gm == 19
}
#[inline]
pub fn m_osok(gm: i32) -> bool {
    (10..=12).contains(&gm) || gm == 21
}
#[inline]
pub fn m_htf(gm: i32) -> bool {
    gm == 13
}
#[inline]
pub fn m_ktf(gm: i32) -> bool {
    gm == 14 || gm == 15
}
#[inline]
pub fn m_noitems(gm: i32) -> bool {
    m_lms(gm) || m_osok(gm)
}
#[inline]
pub fn m_noitemsnade(gm: i32) -> bool {
    m_lss(gm)
}
#[inline]
pub fn m_nopistol(gm: i32) -> bool {
    m_osok(gm) || m_lss(gm)
}
#[inline]
pub fn m_noprimary(gm: i32) -> bool {
    m_pistol(gm) || m_lss(gm)
}
#[inline]
pub fn m_arena(gm: i32) -> bool {
    m_lms(gm) || m_lss(gm) || m_osok(gm)
}
#[inline]
pub fn m_autospawn(gm: i32) -> bool {
    gm == 0 || gm == 2 || gm == 6 || gm == 13 || gm == 16
}
#[inline]
pub fn m_teammode(gm: i32) -> bool {
    matches!(gm, 0 | 4 | 5 | 7 | 11 | 13 | 14 | 16 | 17 | 20 | 21)
}
#[inline]
pub fn m_valid(gm: i32) -> bool {
    (0..GMODE_NUM as i32).contains(&gm) || gm == -1
}
#[inline]
pub fn m_mp(gm: i32) -> bool {
    m_valid(gm) && gm >= 0 && gm != 7 && gm != 8 && gm != 12 && !(18..=21).contains(&gm)
}
#[inline]
pub fn m_demo(gm: i32) -> bool {
    gm == -1
}
#[inline]
pub fn m_coop(gm: i32) -> bool {
    gm == 1
}
#[inline]
pub fn m_flags(gm: i32) -> bool {
    m_ctf(gm) || m_htf(gm) || m_ktf(gm)
}
#[inline]
pub fn default_game_limit(gm: i32) -> i32 {
    if m_teammode(gm) { 15 } else { 10 }
}
#[inline]
pub fn gmode_possible(has_ffa_spawns: bool, has_team_spawns: bool, has_flags: bool) -> i32 {
    let sp = (if has_ffa_spawns { GMMASK_FFASPAWN } else { 0 })
        | (if has_team_spawns { GMMASK_TEAMSPAWN } else { 0 });
    GMMASK_COOPEDIT | (sp & !(if has_flags { 0 } else { GMMASK_FLAGENTS }))
}

// Teams
pub const TEAM_CLA: i32 = 0;
pub const TEAM_RVSF: i32 = 1;
pub const TEAM_CLA_SPECT: i32 = 2;
pub const TEAM_RVSF_SPECT: i32 = 3;
pub const TEAM_SPECT: i32 = 4;
pub const TEAM_NUM: i32 = 5;
pub const TEAM_ANYACTIVE: i32 = 6;

pub const TEAMNAMES: [&str; 7] = ["CLA", "RVSF", "CLA-SPECT", "RVSF-SPECT", "SPECTATOR", "", "void"];
pub const TEAMNAMES_S: [&str; 7] = ["CLA", "RVSF", "CSPC", "RSPC", "SPEC", "", "void"];

#[inline]
pub fn team_isvalid(t: i32) -> bool {
    (0..TEAM_NUM).contains(&t)
}
#[inline]
pub fn team_isactive(t: i32) -> bool {
    t == TEAM_CLA || t == TEAM_RVSF
}
#[inline]
pub fn team_isspect(t: i32) -> bool {
    t > TEAM_RVSF && t < TEAM_NUM
}
#[inline]
pub fn team_base(t: i32) -> i32 {
    t & 1
}
#[inline]
pub fn team_opposite(t: i32) -> i32 {
    if team_isvalid(t) && t < TEAM_SPECT {
        t ^ 1
    } else {
        TEAM_SPECT
    }
}
#[inline]
pub fn team_tospec(t: i32) -> i32 {
    if t == TEAM_SPECT {
        TEAM_SPECT
    } else {
        team_base(t) + TEAM_CLA_SPECT - TEAM_CLA
    }
}
#[inline]
pub fn team_string(t: i32, abbr: bool) -> &'static str {
    let names = if abbr { &TEAMNAMES_S } else { &TEAMNAMES };
    if team_isvalid(t) {
        names[t as usize]
    } else {
        names[TEAM_NUM as usize + 1]
    }
}
#[inline]
pub fn isteam(gm: i32, a: i32, b: i32) -> bool {
    m_teammode(gm) && a == b
}

// Client states
pub const CS_ALIVE: i32 = 0;
pub const CS_DEAD: i32 = 1;
pub const CS_SPAWNING: i32 = 2;
pub const CS_LAGGED: i32 = 3;
pub const CS_EDITING: i32 = 4;
pub const CS_SPECTATE: i32 = 5;

// Client roles
pub const CR_DEFAULT: i32 = 0;
pub const CR_MASTER: i32 = 1;
pub const CR_ADMIN: i32 = 2;
pub const CR_OWNER: i32 = 3;
pub const CR_NUM: usize = 4;

pub const ROLENAMES: [&str; 5] = ["unarmed", "master", "admin", "owner", ""];

// Entity types
pub const ENT_NOTUSED: u8 = 0;
pub const ENT_LIGHT: u8 = 1;
pub const ENT_PLAYERSTART: u8 = 2;
pub const I_CLIPS: u8 = 3;
pub const I_AMMO: u8 = 4;
pub const I_GRENADE: u8 = 5;
pub const I_HEALTH: u8 = 6;
pub const I_HELMET: u8 = 7;
pub const I_ARMOUR: u8 = 8;
pub const I_AKIMBO: u8 = 9;
pub const ENT_MAPMODEL: u8 = 10;
pub const ENT_CARROT: u8 = 11;
pub const ENT_LADDER: u8 = 12;
pub const ENT_CTF_FLAG: u8 = 13;
pub const ENT_SOUND: u8 = 14;
pub const ENT_CLIP: u8 = 15;
pub const ENT_PLCLIP: u8 = 16;
pub const ENT_DUMMYENT: u8 = 17;
pub const MAXENTTYPES: usize = 18;

#[inline]
pub fn isitem(t: u8) -> bool {
    (I_CLIPS..=I_AKIMBO).contains(&t)
}

pub const ENTWRAPAROUND: [[i16; 7]; MAXENTTYPES] = [
    [0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0],
    [3600, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0],
    [-3600, 0, 0, 0, -3600, 0, 0],
    [0, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 0],
    [-3600, 0, 0, 0, 0, 0, 0],
    [256, 0, 0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0, 0, 4],
    [0, 0, 0, 0, 0, 0, 4],
    [0, 0, 0, 0, 0, 0, 0],
];

pub const ENTSCALE: [[u8; 7]; MAXENTTYPES] = [
    [1, 1, 1, 1, 1, 1, 1],
    [1, 1, 1, 1, 1, 1, 1],
    [10, 1, 1, 1, 1, 1, 1],
    [10, 1, 1, 1, 1, 1, 1],
    [10, 1, 1, 1, 1, 1, 1],
    [10, 1, 1, 1, 1, 1, 1],
    [10, 1, 1, 1, 1, 1, 1],
    [10, 1, 1, 1, 1, 1, 1],
    [10, 1, 1, 1, 1, 1, 1],
    [10, 1, 1, 1, 1, 1, 1],
    [10, 1, 5, 1, 10, 1, 1],
    [1, 1, 1, 1, 1, 1, 1],
    [1, 1, 1, 1, 1, 1, 1],
    [10, 1, 1, 1, 1, 1, 1],
    [1, 1, 1, 1, 1, 1, 1],
    [10, 5, 5, 5, 1, 10, 1],
    [10, 5, 5, 5, 1, 10, 1],
    [1, 1, 1, 1, 1, 1, 1],
];

// Block types
pub const SOLID: u8 = 0;
pub const CORNER: u8 = 1;
pub const FHF: u8 = 2;
pub const CHF: u8 = 3;
pub const SPACE: u8 = 4;
pub const SEMISOLID: u8 = 5;
pub const MAXTYPE: u8 = 6;
pub const TAGCLIP: u8 = 0x40;
pub const TAGPLCLIP: u8 = 0x80;
pub const TAGANYCLIP: u8 = TAGCLIP | TAGPLCLIP;

// Weapons
pub const GUN_KNIFE: i32 = 0;
pub const GUN_PISTOL: i32 = 1;
pub const GUN_CARBINE: i32 = 2;
pub const GUN_SHOTGUN: i32 = 3;
pub const GUN_SUBGUN: i32 = 4;
pub const GUN_SNIPER: i32 = 5;
pub const GUN_ASSAULT: i32 = 6;
pub const GUN_GRENADE: i32 = 7;
pub const GUN_AKIMBO: i32 = 8;
pub const NUMGUNS: usize = 9;

#[inline]
pub fn valid_weapon(g: i32) -> bool {
    (GUN_KNIFE..NUMGUNS as i32).contains(&g)
}
#[inline]
pub fn reloadable_gun(g: i32) -> bool {
    g != GUN_KNIFE && g != GUN_GRENADE
}

pub const SGRAYS: i32 = 21;
pub const SGDMGTOTAL: f32 = 90.0;
pub const SGDMGBONUS: i32 = 65;
pub const SGCCDMG: f32 = 500.0;
pub const SGCMDMG: f32 = 375.0;
pub const SGCODMG: f32 = 125.0;
pub const SGMAXDMGLOC: i32 = 84;
pub const EXPDAMRAD: f32 = 10.0;

#[derive(Debug, Clone, Copy)]
pub struct ItemStat {
    pub add: i32,
    pub start: i32,
    pub max: i32,
}

pub const AMMOSTATS: [ItemStat; NUMGUNS] = [
    ItemStat { add: 1, start: 1, max: 1 },       // knife
    ItemStat { add: 20, start: 60, max: 100 },   // pistol
    ItemStat { add: 15, start: 30, max: 30 },    // carbine
    ItemStat { add: 14, start: 28, max: 21 },    // shotgun
    ItemStat { add: 60, start: 90, max: 90 },    // subgun
    ItemStat { add: 10, start: 20, max: 15 },    // sniper
    ItemStat { add: 40, start: 60, max: 60 },    // assault
    ItemStat { add: 1, start: 0, max: 3 },       // grenade
    ItemStat { add: 100, start: 0, max: 100 },   // akimbo
];

pub const POWERUPSTATS: [ItemStat; 3] = [
    ItemStat { add: 33, start: 0, max: 100 }, // health
    ItemStat { add: 25, start: 0, max: 100 }, // helmet
    ItemStat { add: 50, start: 0, max: 100 }, // armour
];

#[derive(Debug, Clone, Copy)]
pub struct GunInfo {
    pub modelname: &'static str,
    pub title: &'static str,
    pub reloadtime: i32,
    pub attackdelay: i32,
    pub damage: i32,
    pub piercing: i32,
    pub magsize: i32,
    pub isauto: bool,
}

pub const GUNS: [GunInfo; NUMGUNS] = [
    GunInfo { modelname: "knife", title: "Knife", reloadtime: 0, attackdelay: 500, damage: 50, piercing: 100, magsize: 1, isauto: false },
    GunInfo { modelname: "pistol", title: "Pistol", reloadtime: 1400, attackdelay: 160, damage: 18, piercing: 0, magsize: 10, isauto: false },
    GunInfo { modelname: "carbine", title: "TMP-M&A CB", reloadtime: 1800, attackdelay: 720, damage: 60, piercing: 40, magsize: 10, isauto: false },
    GunInfo { modelname: "shotgun", title: "V-19 CS", reloadtime: 2400, attackdelay: 880, damage: 1, piercing: 0, magsize: 7, isauto: false },
    GunInfo { modelname: "subgun", title: "A-ARD/10 SMG", reloadtime: 1650, attackdelay: 80, damage: 16, piercing: 0, magsize: 30, isauto: true },
    GunInfo { modelname: "sniper", title: "AD-81 SR", reloadtime: 1950, attackdelay: 1500, damage: 82, piercing: 25, magsize: 5, isauto: false },
    GunInfo { modelname: "assault", title: "MTP-57 AR", reloadtime: 2000, attackdelay: 120, damage: 22, piercing: 0, magsize: 20, isauto: true },
    GunInfo { modelname: "grenade", title: "Grenades", reloadtime: 1000, attackdelay: 650, damage: 200, piercing: 0, magsize: 1, isauto: false },
    GunInfo { modelname: "pistol", title: "Akimbo", reloadtime: 1400, attackdelay: 80, damage: 18, piercing: 0, magsize: 20, isauto: true },
];

// Sounds (voicecom range check)
pub const S_AFFIRMATIVE: i32 = 63;
pub const S_AWESOME2: i32 = 98;
pub const S_NULL: i32 = 103;

// Vita stats indices
pub const VS_FIRSTLOGIN: usize = 0;
pub const VS_LASTLOGIN: usize = 1;
pub const VS_BAN: usize = 2;
pub const VS_WHITELISTED: usize = 3;
pub const VS_ADMIN: usize = 4;
pub const VS_OWNER: usize = 5;
pub const VS_NUMCOUNTERS: usize = 6;
pub const VS_MINUTESCONNECTED: usize = 6;
pub const VS_MINUTESACTIVE: usize = 7;
pub const VS_FLAGS: usize = 8;
pub const VS_ANTIFLAGS: usize = 9;
pub const VS_FRAGS: usize = 10;
pub const VS_DEATHS: usize = 11;
pub const VS_TKS: usize = 12;
pub const VS_SUICIDES: usize = 13;
pub const VS_DAMAGE: usize = 14;
pub const VS_FRIENDLYDAMAGE: usize = 15;
pub const VS_NUM: usize = 16;

pub const VS_KEYWORDS: [&str; VS_NUM] = [
    "first", "last", "ban", "whitelist", "admin", "owner",
    "minconn", "minact", "flags", "antiflags", "frags", "deaths", "tks", "suicides", "damage", "ff",
];

// Filter text flags (FTXT_*)
pub const FTXT_NOWHITE: u32 = 1 << 8;
pub const FTXT_ALLOWBLANKS: u32 = 1 << 9;
pub const FTXT_ALLOWNL: u32 = 1 << 10;
pub const FTXT_ALLOWTAB: u32 = 1 << 11;
pub const FTXT_NOCOLOR: u32 = 1 << 12;
pub const FTXT_TABTOBLANK: u32 = 1 << 13;
pub const FTXT_FILLBLANKS: u32 = 1 << 14;
pub const FTXT_SAFECS: u32 = 1 << 15;
pub const FTXT_LEET: u32 = 1 << 16;
pub const FTXT_TOUPPER: u32 = 1 << 17;
pub const FTXT_TOLOWER: u32 = 1 << 18;
pub const FTXT_FILENAME: u32 = 1 << 19;
pub const FTXT_ALLOWSLASH: u32 = 1 << 20;
pub const FTXT_MAPNAME: u32 = 1 << 21;
pub const FTXT_CROPWHITE_LEAD: u32 = 1 << 22;
pub const FTXT_CROPWHITE_TRAIL: u32 = 1 << 23;

pub const FTXT_SERVDESC: u32 = FTXT_NOWHITE | FTXT_ALLOWBLANKS | FTXT_TABTOBLANK;
pub const FTXT_MAPNAME_CLASS: u32 = FTXT_NOCOLOR | FTXT_MAPNAME | FTXT_ALLOWSLASH | FTXT_TOLOWER;
pub const FTXT_DEMONAME: u32 = FTXT_NOCOLOR | FTXT_MAPNAME | FTXT_ALLOWSLASH;
pub const FTXT_PLAYERNAME: u32 = FTXT_NOWHITE | FTXT_NOCOLOR;
pub const FTXT_SERVERINFOLINE: u32 = FTXT_ALLOWTAB | FTXT_CROPWHITE_LEAD | FTXT_CROPWHITE_TRAIL;
pub const FTXT_MOTD: u32 = FTXT_TABTOBLANK;
pub const FTXT_CHAT: u32 = FTXT_NOWHITE | FTXT_ALLOWBLANKS | FTXT_NOCOLOR | FTXT_TABTOBLANK | FTXT_CROPWHITE_TRAIL;
pub const FTXT_LOG: u32 = FTXT_NOCOLOR | FTXT_TABTOBLANK;
pub const FTXT_LOGIDENT: u32 = FTXT_NOCOLOR | FTXT_NOWHITE | FTXT_FILENAME;
pub const FTXT_KICKBANREASON: u32 = FTXT_NOWHITE | FTXT_ALLOWBLANKS | FTXT_NOCOLOR | FTXT_TABTOBLANK | FTXT_CROPWHITE_LEAD | FTXT_CROPWHITE_TRAIL;
pub const FTXT_GLOBALNAME: u32 = FTXT_NOWHITE | FTXT_NOCOLOR | FTXT_FILLBLANKS;
pub const FTXT_VITACOMMENT: u32 = FTXT_NOWHITE | FTXT_ALLOWBLANKS | FTXT_NOCOLOR | FTXT_TABTOBLANK;
pub const FTXT_VITACLAN: u32 = FTXT_NOWHITE | FTXT_NOCOLOR;
pub const FTXT_MAPROT: u32 = FTXT_NOWHITE | FTXT_NOCOLOR | FTXT_TOLOWER;
pub const FTXT_FORMATSTRING: u32 = FTXT_NOWHITE | FTXT_NOCOLOR;

pub const CONFIG_MAXPAR: usize = 11;
