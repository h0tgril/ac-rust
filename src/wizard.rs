use std::fs;
use std::io::{self, Write};
use std::process::Command;

fn prompt(question: &str) -> String {
    print!("{question}: ");
    let _ = io::stdout().flush();
    let mut line = String::new();
    let _ = io::stdin().read_line(&mut line);
    line.trim().to_string()
}

fn format_switch(flag: &str, val: &str) -> String {
    if val.is_empty() {
        return String::new();
    }
    if val.contains(' ') {
        format!(" \"{flag}{val}\"")
    } else {
        format!(" {flag}{val}")
    }
}

pub fn run_wizard(raw_args: &[String]) -> i32 {
    let pos: Vec<&String> = raw_args.iter().filter(|a| !a.starts_with('-')).collect();
    if pos.len() < 2 {
        eprintln!("Usage: ac-server --wizard <outfile> <relbinarypath>");
        return 1;
    }
    let outfile = pos[0];
    let relbin = pos[1];

    println!("AssaultCube Server Wizard");
    let mut switches = String::new();

    let desc = prompt("Server description (leave empty for default)");
    switches.push_str(&format_switch("-n", &desc));

    let motd = prompt("Message of the day (leave empty for default)");
    switches.push_str(&format_switch("-o", &motd));

    let maxc = prompt("Maximum clients (1-16, leave empty for default)");
    switches.push_str(&format_switch("-c", &maxc));

    let adminpw = prompt("Administrator password");
    switches.push_str(&format_switch("-x", &adminpw));

    let port = prompt("Server port (default 28763)");
    switches.push_str(&format_switch("-f", &port));

    let public = prompt("Register on public master server? (y/n)");
    if public.starts_with('n') || public.starts_with('N') {
        switches.push_str(" -mlocalhost");
    }

    let playerpw = prompt("Player password (leave empty for public)");
    switches.push_str(&format_switch("-p", &playerpw));

    let extra = prompt("Additional server switches");
    if !extra.is_empty() {
        switches.push(' ');
        switches.push_str(&extra);
    }

    let script = format!("#!/bin/sh\n{relbin}{switches}\n");
    if let Err(e) = fs::write(outfile, &script) {
        eprintln!("Failed to write {outfile}: {e}");
        return 1;
    }
    println!("Wrote launch script to {outfile}. Press ENTER to start server...");
    let mut dummy = String::new();
    let _ = io::stdin().read_line(&mut dummy);

    let status = Command::new("sh").arg("-c").arg(format!("{relbin}{switches}")).status();
    status.map(|s| s.code().unwrap_or(0)).unwrap_or(1)
}
