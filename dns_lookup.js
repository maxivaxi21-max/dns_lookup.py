// dns_lookup.js
const dns = require('dns').promises;
const { program } = require('commander');
const fs = require('fs');
const chalk = require('chalk');

class DNSLookup {
    constructor(domain, server, timeout, check) {
        this.domain = domain;
        this.server = server;
        this.timeout = timeout || 5000;
        this.check = check || false;
        this.records = [];
        this.spf = null;
        this.dmarc = null;
        this.dkim = null;
    }

    async resolve() {
        try {
            const resolver = new dns.Resolver();
            if (this.server) resolver.setServers([this.server]);
            resolver.setTimeout(this.timeout);
            const addresses = await resolver.resolveTxt(this.domain);
            for (let arr of addresses) {
                const txt = arr.join('');
                this.records.push(txt);
                if (this.check) this.analyze(txt);
            }
        } catch (err) {
            if (err.code === 'ENOTFOUND') console.error(chalk.red(`Domain ${this.domain} not found`));
            else if (err.code === 'ENODATA') console.error(chalk.yellow(`No TXT records for ${this.domain}`));
            else console.error(chalk.red(`Error: ${err.message}`));
        }
    }

    analyze(txt) {
        txt = txt.toLowerCase();
        if (txt.startsWith('v=spf1')) this.spf = txt;
        if (txt.startsWith('v=dmarc')) this.dmarc = txt;
        if (txt.includes('dkim') || txt.includes('p=')) this.dkim = txt;
    }

    summary() {
        return {
            domain: this.domain,
            records: this.records,
            spf: this.spf,
            dmarc: this.dmarc,
            dkim: this.dkim,
            timestamp: new Date().toISOString()
        };
    }

    print(color=true) {
        if (color) {
            console.log(chalk.green(`Domain: ${this.domain}`));
            if (this.records.length) {
                console.log(chalk.cyan('TXT records:'));
                this.records.forEach(r => console.log(`  ${r}`));
            }
            if (this.check) {
                console.log(chalk.yellow(`SPF: ${this.spf ? 'found' : 'not found'}`));
                console.log(chalk.yellow(`DMARC: ${this.dmarc ? 'found' : 'not found'}`));
                console.log(chalk.yellow(`DKIM: ${this.dkim ? 'found' : 'not found'}`));
            }
        } else {
            console.log(`Domain: ${this.domain}`);
            if (this.records.length) {
                console.log('TXT records:');
                this.records.forEach(r => console.log(`  ${r}`));
            }
            if (this.check) {
                console.log(`SPF: ${this.spf ? 'found' : 'not found'}`);
                console.log(`DMARC: ${this.dmarc ? 'found' : 'not found'}`);
                console.log(`DKIM: ${this.dkim ? 'found' : 'not found'}`);
            }
        }
    }
}

program
    .argument('<domains...>', 'Domain(s) to query')
    .option('-s, --server <ip>', 'DNS server IP')
    .option('-t, --timeout <ms>', 'Timeout in ms', parseInt, 5000)
    .option('--json <file>', 'Export to JSON')
    .option('--csv <file>', 'Export to CSV')
    .option('--check', 'Check SPF/DMARC/DKIM')
    .option('--color', 'Force color output')
    .parse();

const opts = program.opts();
const domains = program.args;

async function main() {
    const results = [];
    for (const domain of domains) {
        const lookup = new DNSLookup(domain, opts.server, opts.timeout, opts.check);
        await lookup.resolve();
        const summary = lookup.summary();
        results.push(summary);
        lookup.print(opts.color || process.stdout.isTTY);
        console.log();
    }

    if (opts.json) {
        fs.writeFileSync(opts.json, JSON.stringify(results, null, 2));
        console.log(`Results saved to ${opts.json}`);
    }

    if (opts.csv) {
        const rows = ['domain,records,spf,dmarc,dkim,timestamp'];
        results.forEach(r => {
            rows.push(`${r.domain},"${r.records.join('; ')}",${r.spf||''},${r.dmarc||''},${r.dkim||''},${r.timestamp}`);
        });
        fs.writeFileSync(opts.csv, rows.join('\n'));
        console.log(`Results saved to ${opts.csv}`);
    }
}

main();
