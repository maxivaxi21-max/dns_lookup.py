// dns_lookup.rs
use std::env;
use std::fs;
use std::time::Duration;
use trust_dns_resolver::config::{ResolverConfig, ResolverOpts};
use trust_dns_resolver::Resolver;
use serde::{Serialize, Deserialize};
use serde_json;
use chrono::Utc;

#[derive(Serialize, Deserialize)]
struct Result {
    domain: String,
    records: Vec<String>,
    spf: Option<String>,
    dmarc: Option<String>,
    dkim: Option<String>,
    timestamp: String,
}

fn analyze_txt(txt: &str) -> (Option<String>, Option<String>, Option<String>) {
    let lower = txt.to_lowercase();
    let mut spf = None;
    let mut dmarc = None;
    let mut dkim = None;
    if lower.starts_with("v=spf1") {
        spf = Some(txt.to_string());
    }
    if lower.starts_with("v=dmarc") {
        dmarc = Some(txt.to_string());
    }
    if lower.contains("dkim") || lower.contains("p=") {
        dkim = Some(txt.to_string());
    }
    (spf, dmarc, dkim)
}

fn lookup_domain(domain: &str, server: Option<&str>, timeout: u64) -> Result {
    let mut config = ResolverConfig::default();
    if let Some(ip) = server {
        // Use custom nameserver; simplified - just use ip as nameserver
        config = ResolverConfig::from_parts(
            None,
            vec![],
            vec![trust_dns_resolver::config::NameServerConfig {
                socket_addr: format!("{}:53", ip).parse().unwrap(),
                protocol: trust_dns_resolver::config::Protocol::Udp,
                tls_dns_name: None,
                trust_negative_responses: true,
            }],
        );
    }
    let opts = ResolverOpts {
        timeout: Duration::from_secs(timeout),
        ..Default::default()
    };
    let resolver = Resolver::new(config, opts).unwrap();
    let response = resolver.txt_lookup(domain);
    let mut records = Vec::new();
    let mut spf = None;
    let mut dmarc = None;
    let mut dkim = None;

    if let Ok(lookup) = response {
        for record in lookup.iter() {
            let txt_bytes = record.to_bytes();
            if let Ok(txt_str) = String::from_utf8(txt_bytes) {
                records.push(txt_str.clone());
                let (s, d, k) = analyze_txt(&txt_str);
                if s.is_some() { spf = s; }
                if d.is_some() { dmarc = d; }
                if k.is_some() { dkim = k; }
            }
        }
    } else {
        eprintln!("Error querying {}: {:?}", domain, response.err());
    }

    Result {
        domain: domain.to_string(),
        records,
        spf,
        dmarc,
        dkim,
        timestamp: Utc::now().to_rfc3339(),
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!("Usage: dns_lookup <domain1> [domain2...] [--server IP] [--timeout SEC] [--json file] [--csv file] [--check]");
        std::process::exit(1);
    }

    let mut domains = Vec::new();
    let mut server = None;
    let mut timeout = 5;
    let mut json_file = None;
    let mut csv_file = None;
    let mut check = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--server" => { server = Some(args[i+1].as_str()); i += 2; }
            "--timeout" => { timeout = args[i+1].parse().unwrap(); i += 2; }
            "--json" => { json_file = Some(args[i+1].to_string()); i += 2; }
            "--csv" => { csv_file = Some(args[i+1].to_string()); i += 2; }
            "--check" => { check = true; i += 1; }
            _ => { domains.push(args[i].clone()); i += 1; }
        }
    }

    let mut results = Vec::new();
    for domain in domains {
        let res = lookup_domain(&domain, server, timeout);
        println!("Domain: {}", res.domain);
        if !res.records.is_empty() {
            println!("TXT records:");
            for r in &res.records {
                println!("  {}", r);
            }
        }
        if check {
            println!("SPF: {}", if res.spf.is_some() { "found" } else { "not found" });
            println!("DMARC: {}", if res.dmarc.is_some() { "found" } else { "not found" });
            println!("DKIM: {}", if res.dkim.is_some() { "found" } else { "not found" });
        }
        println!();
        results.push(res);
    }

    if let Some(file) = json_file {
        let json = serde_json::to_string_pretty(&results).unwrap();
        fs::write(&file, json).unwrap();
        println!("Results saved to {}", file);
    }

    if let Some(file) = csv_file {
        let mut csv = String::from("domain,records,spf,dmarc,dkim,timestamp\n");
        for r in &results {
            let recs = r.records.join("; ");
            csv.push_str(&format!("{},\"{}\",{},{},{},{}\n",
                r.domain, recs,
                r.spf.as_deref().unwrap_or(""),
                r.dmarc.as_deref().unwrap_or(""),
                r.dkim.as_deref().unwrap_or(""),
                r.timestamp
            ));
        }
        fs::write(&file, csv).unwrap();
        println!("Results saved to {}", file);
    }
}
