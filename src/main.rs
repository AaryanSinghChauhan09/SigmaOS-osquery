//! SigmaOS-osquery CLI — front-end over the `SigmaOS_osquery` integration library.
//!
//! Commands: status, version, query <sql>, logs, config.
//! `query` runs `osqueryi --json <sql>` against the live system.

use SigmaOS_osquery::{Osquery, OsqueryConfig};
use std::process::exit;

fn usage() -> ! {
    eprintln!("Usage: sigmaos-osquery <command> [args]");
    eprintln!("Commands:");
    eprintln!("  status          Detection + config/log paths");
    eprintln!("  version         osqueryi version");
    eprintln!("  query <sql>     Run a SQL query (JSON output)");
    eprintln!("  logs            List log files");
    eprintln!("  config          Show whether a config file exists");
    exit(2);
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        usage();
    }

    let cfg = OsqueryConfig::new();
    let oq = Osquery::detect().ok();

    match args[0].as_str() {
        "status" => {
            match &oq {
                Some(o) => println!("installed: yes ({})", o.binary_path().display()),
                None => println!("installed: no"),
            }
            println!("config: {}", cfg.config_path.display());
            println!("logs:   {}", cfg.log_path.display());
        }
        "version" => match &oq {
            Some(o) => println!("{}", o.version().unwrap_or_else(|e| format!("error: {e}"))),
            None => {
                eprintln!("sigmaos-osquery: not installed");
                exit(1);
            }
        },
        "query" => {
            let sql = args.iter().skip(1).cloned().collect::<Vec<_>>().join(" ");
            if sql.is_empty() {
                usage();
            }
            let oq = oq.unwrap_or_else(|| {
                eprintln!("sigmaos-osquery: not installed");
                exit(1);
            });
            match oq.query(&sql) {
                Ok(out) => print!("{out}"),
                Err(e) => {
                    eprintln!("sigmaos-osquery: {e}");
                    exit(1);
                }
            }
        }
        "logs" => match cfg.list_logs() {
            Ok(list) => {
                if list.is_empty() {
                    println!("(no logs in {})", cfg.log_path.display());
                }
                for p in list {
                    println!("{}", p.display());
                }
            }
            Err(e) => {
                eprintln!("sigmaos-osquery: {e}");
                exit(1);
            }
        },
        "config" => println!(
            "{}: {}",
            cfg.config_path.display(),
            if cfg.config_present() {
                "present"
            } else {
                "absent"
            }
        ),
        _ => usage(),
    }
}
