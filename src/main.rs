use std::env;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use ac_server::config::ServerConfig;
use ac_server::server::Server;
use ac_server::wizard::run_wizard;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut scl = ServerConfig::default();
    let warnings = scl.parse_args(&args);

    if scl.run_wizard {
        let code = run_wizard(&args);
        return ExitCode::from(code as u8);
    }

    for w in warnings {
        eprintln!("WARNING: {w}");
    }

    let running = Arc::new(AtomicBool::new(true));
    {
        let r = running.clone();
        let _ = ctrlc::set_handler(move || {
            r.store(false, Ordering::Relaxed);
        });
    }

    match Server::new(scl) {
        Ok(mut server) => {
            server.run_forever(&running);
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("FATAL: {e}");
            ExitCode::FAILURE
        }
    }
}
