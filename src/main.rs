mod dns;
mod lists;
mod server;

use clap::{Parser, Subcommand};
use lists::Lists;
use server::Server;
use std::{env, error::Error, fs, net::SocketAddr, path::PathBuf, process::Command};

const BLOCKLIST_URL: &str = "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts";

/// A DNS blocker for a single device
#[derive(Parser)]
#[command(version)]
struct Args {
    /// Address to listen on
    #[arg(long, default_value = "127.0.0.1:5335")]
    listen: SocketAddr,

    /// DNS server that answers everything we don't block
    #[arg(long, default_value = "9.9.9.9:53")]
    upstream: SocketAddr,

    /// Blocklist to use instead of the downloaded one (can be repeated)
    #[arg(long, value_name = "FILE", global = true)]
    blocklist: Vec<PathBuf>,

    /// List of domains to never block (can be repeated)
    #[arg(long, value_name = "FILE", global = true)]
    allowlist: Vec<PathBuf>,

    #[command(subcommand)]
    action: Option<Action>,
}

#[derive(Subcommand)]
enum Action {
    /// Download the latest blocklist
    Update,
    /// Say whether a domain is blocked, and why
    Check { domain: String },
}

#[tokio::main]
async fn main() {
    if let Err(err) = run(Args::parse()).await {
        eprintln!("murkhole: {err}");
        std::process::exit(1);
    }
}

async fn run(args: Args) -> Result<(), Box<dyn Error>> {
    match &args.action {
        Some(Action::Update) => update(),
        Some(Action::Check { domain }) => {
            let domain = domain.trim_end_matches('.').to_ascii_lowercase();
            match load_lists(&args)?.blocked_by(&domain) {
                Some(entry) if entry == domain => println!("{domain} is blocked"),
                Some(entry) => println!("{domain} is blocked, because {entry} is"),
                None => println!("{domain} is not blocked"),
            }
            Ok(())
        }
        None => {
            if !args.listen.ip().is_loopback() {
                return Err("--listen must be a loopback address, such as 127.0.0.1:5335".into());
            }
            if args.upstream == args.listen {
                return Err("--upstream can't be Murkhole itself".into());
            }
            let lists = load_lists(&args)?;
            println!("Blocking {} domains", lists.blocked_count());
            println!("Listening on {}, asking {}", args.listen, args.upstream);
            Server { lists, upstream: args.upstream }
                .run(args.listen)
                .await
                .map_err(|err| format!("{}: {err}", args.listen).into())
        }
    }
}

fn load_lists(args: &Args) -> Result<Lists, Box<dyn Error>> {
    let mut block = args.blocklist.clone();
    if block.is_empty() {
        let default = default_blocklist()?;
        if !default.exists() {
            return Err("no blocklist yet, run `murkhole update` to download one".into());
        }
        block.push(default);
    }
    Ok(Lists::load(&block, &args.allowlist)?)
}

fn default_blocklist() -> Result<PathBuf, Box<dyn Error>> {
    let data = env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .or_else(|| env::home_dir().map(|home| home.join(".local/share")))
        .ok_or("can't find your home folder")?;
    Ok(data.join("murkhole/blocklist.txt"))
}

fn update() -> Result<(), Box<dyn Error>> {
    let path = default_blocklist()?;
    let partial = path.with_extension("partial");
    fs::create_dir_all(path.parent().expect("the blocklist is inside a folder"))?;

    let status = Command::new("curl")
        .args(["-fsSL", "--proto", "=https", "--max-time", "60", "-o"])
        .arg(&partial)
        .arg(BLOCKLIST_URL)
        .status()
        .map_err(|err| format!("can't run curl: {err}"))?;
    if !status.success() {
        return Err("download failed, so the old blocklist is still in place".into());
    }

    let count = Lists::load(std::slice::from_ref(&partial), &[])?.blocked_count();
    if count < 1000 {
        return Err(format!(
            "the new list only has {count} domains, so the old one is still in place"
        )
        .into());
    }
    fs::rename(&partial, &path)?;
    println!("Saved {count} domains to {}", path.display());
    Ok(())
}
