//! Conversion de bases de signatures ClamAV vers le flux Aegis.
//!
//! ```text
//! aegis-import convert daily.hsb data/import/signatures.txt
//! aegis-import convert daily.hsb out.txt --severite high --categorie trojan
//! aegis-import merge data/signatures.txt daily.hsb data/signatures.txt
//! aegis-import show daily.hsb
//! ```

#![forbid(unsafe_code)]

use std::path::Path;

use aegis_import::{
    convert_file, convert_hosts_blocklist, convert_threat_feed, merge_blocklist, merge_feeds,
    merge_ioc,
};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        usage();
        std::process::exit(1);
    }
    if let Err(error) = run(&args) {
        eprintln!("erreur : {error}");
        std::process::exit(1);
    }
}

fn usage() {
    println!("aegis-import — conversion de flux de menaces open source vers Aegis");
    println!();
    println!("aegis-import convert <base.clam> <flux-sortie.txt> [--severite G] [--categorie C]");
    println!("aegis-import merge <flux-base.txt> <base.clam> <flux-sortie.txt>");
    println!("aegis-import show <base.clam>");
    println!("aegis-import ioc <flux.csv|txt> <ioc-sortie.txt>          (MalwareBazaar, URLhaus, IOC nus)");
    println!("aegis-import ioc-merge <ioc.txt> <flux> <sortie.txt>");
    println!("aegis-import hosts <hosts.txt> <blocklist-sortie.txt>       (StevenBlack, hosts)");
    println!("aegis-import hosts-merge <blocklist.txt> <hosts> <sortie.txt>");
}

fn run(args: &[String]) -> Result<(), String> {
    match args[0].as_str() {
        "convert" => convert(args),
        "merge" => merge(args),
        "show" => show(args),
        "ioc" => ioc(args),
        "ioc-merge" => ioc_merge(args),
        "hosts" => hosts(args),
        "hosts-merge" => hosts_merge(args),
        other => {
            usage();
            Err(format!("commande inconnue : {other}"))
        }
    }
}

fn convert(args: &[String]) -> Result<(), String> {
    if args.len() < 3 {
        usage();
        return Err("arguments manquants pour convert".to_string());
    }
    let mut severity = None;
    let mut category = None;
    let mut index = 3;
    while index + 1 < args.len() {
        match args[index].as_str() {
            "--severite" => severity = Some(args[index + 1].as_str()),
            "--categorie" => category = Some(args[index + 1].as_str()),
            other => return Err(format!("option inconnue : {other}")),
        }
        index += 2;
    }
    let conversion =
        convert_file(&args[1], severity, category).map_err(|error| error.to_string())?;
    std::fs::write(Path::new(&args[2]), &conversion.feed).map_err(|error| error.to_string())?;
    println!("{} → {}", args[1], args[2]);
    println!("{}", conversion.report);
    Ok(())
}

fn merge(args: &[String]) -> Result<(), String> {
    if args.len() != 4 {
        usage();
        return Err("usage : aegis-import merge <base.txt> <base.clam> <sortie.txt>".to_string());
    }
    let base = std::fs::read(&args[1]).map_err(|error| error.to_string())?;
    let conversion = convert_file(&args[2], None, None).map_err(|error| error.to_string())?;
    let merged = merge_feeds(&base, &conversion).map_err(|error| error.to_string())?;
    std::fs::write(Path::new(&args[3]), &merged).map_err(|error| error.to_string())?;
    println!("fusion : {} + {} → {}", args[1], args[2], args[3]);
    println!("{}", conversion.report);
    Ok(())
}

fn ioc(args: &[String]) -> Result<(), String> {
    if args.len() != 3 {
        usage();
        return Err("usage : aegis-import ioc <flux.csv|txt> <ioc-sortie.txt>".to_string());
    }
    let bytes = std::fs::read(&args[1]).map_err(|error| error.to_string())?;
    let conversion = convert_threat_feed(&bytes).map_err(|error| error.to_string())?;
    std::fs::write(Path::new(&args[2]), &conversion.ioc).map_err(|error| error.to_string())?;
    println!("{} → {}", args[1], args[2]);
    println!("{}", conversion.report);
    Ok(())
}

fn ioc_merge(args: &[String]) -> Result<(), String> {
    if args.len() != 4 {
        usage();
        return Err("usage : aegis-import ioc-merge <ioc.txt> <flux> <sortie.txt>".to_string());
    }
    let base = std::fs::read(&args[1]).map_err(|error| error.to_string())?;
    let bytes = std::fs::read(&args[2]).map_err(|error| error.to_string())?;
    let conversion = convert_threat_feed(&bytes).map_err(|error| error.to_string())?;
    let merged = merge_ioc(&base, &conversion).map_err(|error| error.to_string())?;
    std::fs::write(Path::new(&args[3]), &merged).map_err(|error| error.to_string())?;
    println!("fusion : {} + {} → {}", args[1], args[2], args[3]);
    println!("{}", conversion.report);
    Ok(())
}

fn hosts(args: &[String]) -> Result<(), String> {
    if args.len() != 3 {
        usage();
        return Err("usage : aegis-import hosts <hosts.txt> <blocklist-sortie.txt>".to_string());
    }
    let bytes = std::fs::read(&args[1]).map_err(|error| error.to_string())?;
    let conversion = convert_hosts_blocklist(&bytes).map_err(|error| error.to_string())?;
    std::fs::write(Path::new(&args[2]), &conversion.blocklist)
        .map_err(|error| error.to_string())?;
    println!("{} → {}", args[1], args[2]);
    println!("{}", conversion.report);
    Ok(())
}

fn hosts_merge(args: &[String]) -> Result<(), String> {
    if args.len() != 4 {
        usage();
        return Err(
            "usage : aegis-import hosts-merge <blocklist.txt> <hosts> <sortie.txt>".to_string(),
        );
    }
    let base = std::fs::read(&args[1]).map_err(|error| error.to_string())?;
    let bytes = std::fs::read(&args[2]).map_err(|error| error.to_string())?;
    let conversion = convert_hosts_blocklist(&bytes).map_err(|error| error.to_string())?;
    let merged = merge_blocklist(&base, &conversion).map_err(|error| error.to_string())?;
    std::fs::write(Path::new(&args[3]), &merged).map_err(|error| error.to_string())?;
    println!("fusion : {} + {} → {}", args[1], args[2], args[3]);
    println!("{}", conversion.report);
    Ok(())
}

fn show(args: &[String]) -> Result<(), String> {
    if args.len() != 2 {
        usage();
        return Err("usage : aegis-import show <base.clam>".to_string());
    }
    let conversion = convert_file(&args[1], None, None).map_err(|error| error.to_string())?;
    println!("{}", conversion.report);
    Ok(())
}
