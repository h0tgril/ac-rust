use crate::constants::*;
use crate::protocol::PacketWriter;

/// Matches `roleconf(key)` in `serveractions.h:5-10`.
pub fn role_conf(voteperm: &str, key: char) -> i32 {
    let low = key.to_ascii_lowercase();
    let upp = key.to_ascii_uppercase();
    if voteperm.contains(low) {
        return CR_DEFAULT;
    }
    if voteperm.contains(upp) {
        return CR_ADMIN;
    }
    if key == low { CR_DEFAULT } else { CR_ADMIN }
}

#[derive(Debug, Clone)]
pub enum ServerAction {
    Kick { cn: usize, ip_net: u32, reason: String },
    Ban { cn: usize, ip_net: u32, reason: String },
    RemoveBans,
    MasterMode { mode: i32 },
    AutoTeam { enable: bool },
    ForceTeam { cn: usize, team: i32 },
    GiveAdmin { cn: usize },
    Map { map: String, mode: i32, time: i32, queue: bool },
    RecordDemo { enable: bool },
    ClearDemos { demo: i32 },
    ServerDesc { desc: String, caller_ip_net: u32 },
    ShuffleTeams,
    Pause { mode: i32 },
}

#[derive(Debug, Clone)]
pub struct VoteInfo {
    pub boot: i32, // 0 = none, 1 = kick, 2 = ban
    pub owner: usize,
    pub callmillis: i32,
    pub result: i32,
    pub num1: i32,
    pub num2: i32,
    pub vote_type: i32,
    pub text: String,
    pub action: ServerAction,
    pub required_role: i32,
    pub desc: String,
    pub gonext: bool,
    pub target_ip_net: u32,
    pub raw_packet: Vec<u8>,
}

impl VoteInfo {
    pub fn is_alive(&self, servmillis: i32) -> bool {
        servmillis - self.callmillis < 30_000
    }

    /// Server-generated `SV_CALLVOTE` packet (matches `callvotepacket`, `server.cpp:2698-2747`).
    pub fn build_callvote_packet(&self, n_yes: i32, n_no: i32) -> Vec<u8> {
        let mut w = PacketWriter::new();
        w.put_int(SV_CALLVOTE);
        w.put_int(-1);
        w.put_int(self.owner as i32);
        w.put_int(n_yes);
        w.put_int(n_no);
        w.put_int(self.vote_type);
        match self.vote_type {
            SA_KICK | SA_BAN => {
                w.put_int(self.num1);
                w.put_string(&self.text);
            }
            SA_MAP => {
                w.put_string(&self.text);
                w.put_int(self.num1);
                w.put_int(self.num2);
            }
            SA_SERVERDESC => {
                w.put_string(&self.text);
            }
            SA_STOPDEMO | SA_REMBANS | SA_SHUFFLETEAMS => {}
            SA_FORCETEAM => {
                w.put_int(self.num1);
                w.put_int(self.num2);
            }
            _ => {
                w.put_int(self.num1);
            }
        }
        w.into_vec()
    }
}
