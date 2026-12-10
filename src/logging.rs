use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::net::UdpSocket;
use chrono::Local;
use crate::constants::FTXT_LOG;
use crate::protocol::filter_text;

pub const ACLOG_DEBUG: i32 = 0;
pub const ACLOG_VERBOSE: i32 = 1;
pub const ACLOG_INFO: i32 = 2;
pub const ACLOG_WARNING: i32 = 3;
pub const ACLOG_ERROR: i32 = 4;
pub const ACLOG_NUM: i32 = 5;

pub struct Logger {
    pub console_threshold: i32,
    pub file_threshold: i32,
    pub syslog_threshold: i32,
    pub timestamp: bool,
    pub facility: i32,
    pub ident: String,
    pub file_path_prefix: String,
    file: Option<File>,
    syslog_sock: Option<UdpSocket>,
}

impl Logger {
    pub fn new() -> Self {
        Self {
            console_threshold: ACLOG_INFO,
            file_threshold: ACLOG_INFO,
            syslog_threshold: ACLOG_NUM,
            timestamp: false,
            facility: 6,
            ident: "local#28763".to_string(),
            file_path_prefix: "logs/".to_string(),
            file: None,
            syslog_sock: None,
        }
    }

    pub fn init(
        &mut self,
        ident: &str,
        file_prefix: &str,
        facility: i32,
        console_thres: i32,
        file_thres: i32,
        syslog_thres: i32,
        timestamp: bool,
    ) {
        self.ident = ident.to_string();
        self.file_path_prefix = file_prefix.to_string();
        self.facility = facility.clamp(0, 7);
        self.console_threshold = console_thres.clamp(0, ACLOG_NUM);
        self.file_threshold = file_thres.clamp(0, ACLOG_NUM);
        self.syslog_threshold = syslog_thres.clamp(0, ACLOG_NUM);
        self.timestamp = timestamp;
        self.reopen_outputs();
    }

    pub fn reopen_outputs(&mut self) {
        self.file = None;
        if self.file_threshold < ACLOG_NUM && !self.file_path_prefix.is_empty() {
            let now = Local::now();
            let filename = format!(
                "{}serverlog_{}_{}.txt",
                self.file_path_prefix,
                now.format("%Y%m%d_%H.%M.%S_local"),
                self.ident
            );
            if let Some(parent) = std::path::Path::new(&filename).parent() {
                let _ = fs::create_dir_all(parent);
            }
            self.file = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&filename)
                .ok();
        }
        self.syslog_sock = None;
        if self.syslog_threshold < ACLOG_NUM {
            self.syslog_sock = UdpSocket::bind("127.0.0.1:0").ok();
        }
    }

    pub fn log(&mut self, level: i32, msg: &str) {
        if level < 0 || level >= ACLOG_NUM {
            return;
        }
        let need_console = level >= self.console_threshold;
        let need_file = level >= self.file_threshold && self.file.is_some();
        let need_syslog = level >= self.syslog_threshold && self.syslog_sock.is_some();
        if !need_console && !need_file && !need_syslog {
            return;
        }

        let filtered = filter_text(msg, FTXT_LOG, 2048);
        let prefix = match level {
            ACLOG_WARNING => "WARNING: ",
            ACLOG_ERROR => "ERROR: ",
            _ => "",
        };
        let ts = if self.timestamp {
            format!("{} ", Local::now().format("%b %d %H:%M:%S"))
        } else {
            String::new()
        };

        for line in filtered.split('\n') {
            if need_console {
                if level >= ACLOG_WARNING {
                    eprintln!("{ts}{prefix}{line}");
                } else {
                    println!("{ts}{prefix}{line}");
                }
            }
            if need_file {
                if let Some(ref mut f) = self.file {
                    let _ = writeln!(f, "{ts}{prefix}{line}");
                }
            }
            if need_syslog {
                if let Some(ref sock) = self.syslog_sock {
                    let pri = match level {
                        ACLOG_DEBUG | ACLOG_VERBOSE => 7,
                        ACLOG_INFO => 6,
                        ACLOG_WARNING => 4,
                        _ => 3,
                    };
                    let code = (16 + self.facility) * 8 + pri;
                    let pkt = format!("<{code}>AssaultCube[{}]: {line}", self.ident);
                    let _ = sock.send_to(pkt.as_bytes(), "127.0.0.1:514");
                }
            }
        }
    }

    pub fn debug(&mut self, msg: &str) { self.log(ACLOG_DEBUG, msg); }
    pub fn verbose(&mut self, msg: &str) { self.log(ACLOG_VERBOSE, msg); }
    pub fn info(&mut self, msg: &str) { self.log(ACLOG_INFO, msg); }
    pub fn warn(&mut self, msg: &str) { self.log(ACLOG_WARNING, msg); }
    pub fn error(&mut self, msg: &str) { self.log(ACLOG_ERROR, msg); }
}

impl Default for Logger {
    fn default() -> Self {
        Self::new()
    }
}
