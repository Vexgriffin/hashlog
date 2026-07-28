//! `hashlog` — command-line interface.
//!
//! The verify subcommands take every input explicitly and never touch the log
//! directory. That is the point: a verifier must be runnable by someone who
//! does not trust, or does not have, the log itself. They exit 0 on success and
//! 1 on failure so they compose in scripts and CI.

use std::io::Read;
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};
use hashlog::{
    from_hex, leaf_hash, to_hex, verify_consistency, verify_inclusion, Error, Hash, Log,
};

#[derive(Parser)]
#[command(
    name = "hashlog",
    version,
    about = "Tamper-evident append-only log (RFC 6962)",
    long_about = None
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Append an entry. Reads stdin when TEXT is omitted.
    Append {
        #[command(flatten)]
        dir: DirArg,
        /// Entry contents. If absent, stdin is read to EOF.
        text: Option<String>,
    },
    /// Print the current size and root.
    Root {
        #[command(flatten)]
        dir: DirArg,
    },
    /// List entries with their index and leaf hash.
    List {
        #[command(flatten)]
        dir: DirArg,
    },
    /// Produce an inclusion proof for an entry.
    Prove {
        #[command(flatten)]
        dir: DirArg,
        /// Zero-based entry index.
        #[arg(long)]
        index: usize,
    },
    /// Verify an inclusion proof. Exits 0 if valid, 1 if not.
    Verify {
        /// Entry contents, hashed as a leaf. Mutually exclusive with --leaf.
        #[arg(long, conflicts_with = "leaf")]
        entry: Option<String>,
        /// Precomputed leaf hash in hex.
        #[arg(long)]
        leaf: Option<String>,
        /// Zero-based entry index.
        #[arg(long)]
        index: usize,
        /// Tree size the proof was produced against.
        #[arg(long)]
        size: usize,
        /// Expected root hash in hex.
        #[arg(long)]
        root: String,
        /// Proof hashes in hex, in order, innermost first.
        #[arg(long, num_args = 0..)]
        proof: Vec<String>,
    },
    /// Produce a consistency proof from an earlier size to the current one.
    Consistency {
        #[command(flatten)]
        dir: DirArg,
        /// Earlier tree size.
        #[arg(long)]
        from: usize,
    },
    /// Verify a consistency proof. Exits 0 if valid, 1 if not.
    VerifyConsistency {
        /// Earlier tree size.
        #[arg(long)]
        from: usize,
        /// Later tree size.
        #[arg(long)]
        to: usize,
        /// Root at the earlier size, in hex.
        #[arg(long)]
        old_root: String,
        /// Root at the later size, in hex.
        #[arg(long)]
        new_root: String,
        /// Proof hashes in hex, in order.
        #[arg(long, num_args = 0..)]
        proof: Vec<String>,
    },
}

#[derive(Args)]
struct DirArg {
    /// Log directory.
    #[arg(long, short, default_value = "./hashlog-data")]
    dir: String,
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(2)
        }
    }
}

fn run() -> Result<ExitCode, Error> {
    let cli = Cli::parse();

    match cli.command {
        Command::Append { dir, text } => {
            let data = match text {
                Some(t) => t.into_bytes(),
                None => {
                    let mut buf = Vec::new();
                    std::io::stdin().read_to_end(&mut buf)?;
                    buf
                }
            };
            let mut log = Log::open(&dir.dir)?;
            let idx = log.append(&data)?;
            println!("index {idx}");
            println!("size  {}", log.len());
            println!("root  {}", to_hex(&log.root()));
            Ok(ExitCode::SUCCESS)
        }

        Command::Root { dir } => {
            let log = Log::open(&dir.dir)?;
            println!("size  {}", log.len());
            println!("root  {}", to_hex(&log.root()));
            Ok(ExitCode::SUCCESS)
        }

        Command::List { dir } => {
            let log = Log::open(&dir.dir)?;
            for i in 0..log.len() {
                let entry = log.entry(i)?;
                println!(
                    "{i:>6}  {}  {}",
                    to_hex(&leaf_hash(entry)),
                    String::from_utf8_lossy(entry)
                );
            }
            Ok(ExitCode::SUCCESS)
        }

        Command::Prove { dir, index } => {
            let log = Log::open(&dir.dir)?;
            let proof = log.inclusion_proof(index)?;
            let entry = log.entry(index)?;
            println!("leaf  {}", to_hex(&leaf_hash(entry)));
            println!("index {index}");
            println!("size  {}", log.len());
            println!("root  {}", to_hex(&log.root()));
            for h in &proof {
                println!("proof {}", to_hex(h));
            }
            Ok(ExitCode::SUCCESS)
        }

        Command::Verify {
            entry,
            leaf,
            index,
            size,
            root,
            proof,
        } => {
            let leaf_h: Hash = match (entry, leaf) {
                (Some(e), None) => leaf_hash(e.as_bytes()),
                (None, Some(l)) => from_hex(&l)?,
                _ => {
                    eprintln!("error: pass exactly one of --entry or --leaf");
                    return Ok(ExitCode::from(2));
                }
            };
            let root_h = from_hex(&root)?;
            let proof_h = parse_hashes(&proof)?;

            Ok(report(verify_inclusion(
                &leaf_h, index, size, &proof_h, &root_h,
            )))
        }

        Command::Consistency { dir, from } => {
            let log = Log::open(&dir.dir)?;
            let proof = log.consistency_proof(from)?;
            println!("from     {from}");
            println!("to       {}", log.len());
            println!("old-root {}", to_hex(&log.root_at(from)?));
            println!("new-root {}", to_hex(&log.root()));
            for h in &proof {
                println!("proof    {}", to_hex(h));
            }
            Ok(ExitCode::SUCCESS)
        }

        Command::VerifyConsistency {
            from,
            to,
            old_root,
            new_root,
            proof,
        } => {
            let old_h = from_hex(&old_root)?;
            let new_h = from_hex(&new_root)?;
            let proof_h = parse_hashes(&proof)?;

            Ok(report(verify_consistency(
                from, to, &proof_h, &old_h, &new_h,
            )))
        }
    }
}

fn parse_hashes(items: &[String]) -> Result<Vec<Hash>, Error> {
    items.iter().map(|s| from_hex(s)).collect()
}

fn report(ok: bool) -> ExitCode {
    if ok {
        println!("VERIFIED");
        ExitCode::SUCCESS
    } else {
        println!("FAILED");
        ExitCode::FAILURE
    }
}
