

## 1. Python (`dns_lookup.py`)

```python
# dns_lookup.py
import dns.resolver
import dns.exception
import argparse
import json
import csv
import sys
from datetime import datetime
from colorama import init, Fore, Style
import re

init(autoreset=True)

class DNSLookup:
    def __init__(self, domain, server=None, timeout=5, check=False):
        self.domain = domain
        self.server = server
        self.timeout = timeout
        self.check = check
        self.records = []
        self.spf = None
        self.dmarc = None
        self.dkim = None

    def resolve_txt(self):
        resolver = dns.resolver.Resolver()
        if self.server:
            resolver.nameservers = [self.server]
        resolver.timeout = self.timeout
        resolver.lifetime = self.timeout
        try:
            answers = resolver.resolve(self.domain, 'TXT')
            for rdata in answers:
                txt_value = ''.join([s.decode() for s in rdata.strings])
                self.records.append(txt_value)
                if self.check:
                    self.analyze_record(txt_value)
        except dns.resolver.NXDOMAIN:
            print(Fore.RED + f"Домен {self.domain} не существует")
        except dns.resolver.NoAnswer:
            print(Fore.YELLOW + f"Нет TXT-записей для {self.domain}")
        except dns.exception.Timeout:
            print(Fore.RED + f"Таймаут при запросе {self.domain}")
        except Exception as e:
            print(Fore.RED + f"Ошибка: {e}")

    def analyze_record(self, txt):
        txt = txt.lower()
        if txt.startswith('v=spf1'):
            self.spf = txt
        if txt.startswith('v=dmarc'):
            self.dmarc = txt
        if 'dkim' in txt or 'p=' in txt:  # упрощённо
            if not self.dkim:
                self.dkim = txt

    def get_summary(self):
        return {
            'domain': self.domain,
            'records': self.records,
            'spf': self.spf,
            'dmarc': self.dmarc,
            'dkim': self.dkim,
            'timestamp': datetime.utcnow().isoformat()
        }

    def print_results(self, color=True):
        if color:
            print(Fore.GREEN + f"Domain: {self.domain}")
            if self.records:
                print(Fore.CYAN + "TXT records:")
                for r in self.records:
                    print(f"  {r}")
            if self.check:
                print(Fore.YELLOW + "SPF: " + ("found" if self.spf else "not found"))
                print(Fore.YELLOW + "DMARC: " + ("found" if self.dmarc else "not found"))
                print(Fore.YELLOW + "DKIM: " + ("found" if self.dkim else "not found"))
        else:
            print(f"Domain: {self.domain}")
            if self.records:
                print("TXT records:")
                for r in self.records:
                    print(f"  {r}")
            if self.check:
                print("SPF:", "found" if self.spf else "not found")
                print("DMARC:", "found" if self.dmarc else "not found")
                print("DKIM:", "found" if self.dkim else "not found")

def main():
    parser = argparse.ArgumentParser(description='DNS TXT lookup')
    parser.add_argument('domains', nargs='+', help='Domain(s) to query')
    parser.add_argument('--server', help='DNS server IP')
    parser.add_argument('--timeout', type=int, default=5, help='Timeout in seconds')
    parser.add_argument('--json', help='Export to JSON file')
    parser.add_argument('--csv', help='Export to CSV file')
    parser.add_argument('--check', action='store_true', help='Check SPF/DMARC/DKIM')
    parser.add_argument('--color', action='store_true', help='Force color output')
    args = parser.parse_args()

    all_results = []
    for domain in args.domains:
        lookup = DNSLookup(domain, args.server, args.timeout, args.check)
        lookup.resolve_txt()
        summary = lookup.get_summary()
        all_results.append(summary)
        lookup.print_results(color=args.color or sys.stdout.isatty())
        print()

    if args.json:
        with open(args.json, 'w') as f:
            json.dump(all_results, f, indent=2)
        print(f"Results saved to {args.json}")

    if args.csv:
        import csv
        with open(args.csv, 'w', newline='') as f:
            writer = csv.writer(f)
            writer.writerow(['domain', 'records', 'spf', 'dmarc', 'dkim', 'timestamp'])
            for r in all_results:
                writer.writerow([
                    r['domain'],
                    '; '.join(r['records']),
                    r['spf'] or '',
                    r['dmarc'] or '',
                    r['dkim'] or '',
                    r['timestamp']
                ])
        print(f"Results saved to {args.csv}")

if __name__ == '__main__':
    main()
