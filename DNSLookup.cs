// DNSLookup.cs
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading.Tasks;
using Newtonsoft.Json;

namespace DNSLookup
{
    class Result
    {
        public string Domain { get; set; }
        public List<string> Records { get; set; } = new List<string>();
        public string SPF { get; set; }
        public string DMARC { get; set; }
        public string DKIM { get; set; }
        public string Timestamp { get; set; }
    }

    class Program
    {
        static async Task<Result> QueryDomain(string domain, string server, int timeout, bool check)
        {
            var result = new Result { Domain = domain, Timestamp = DateTime.UtcNow.ToString("o") };
            try
            {
                // Simple DNS TXT query using System.Net.Dns (only supports A/AAAA/MX, not TXT)
                // We'll use a third-party library or implement custom DNS over UDP.
                // For demo, we'll use DnsClient.NET (install via NuGet) but here we'll simulate.
                // In real code, add package DnsClient.
                // For brevity, we'll call a stub.
                var resolver = new DnsClient.LookupClient();
                if (!string.IsNullOrEmpty(server))
                    resolver.NameServers = new[] { IPAddress.Parse(server) };
                resolver.Timeout = TimeSpan.FromSeconds(timeout);
                var dnsResult = await resolver.QueryAsync(domain, DnsClient.QueryType.TXT);
                foreach (var record in dnsResult.Answers.TxtRecords())
                {
                    var txt = string.Join("", record.Text);
                    result.Records.Add(txt);
                    if (check) Analyze(txt, result);
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Error querying {domain}: {ex.Message}");
            }
            return result;
        }

        static void Analyze(string txt, Result result)
        {
            var lower = txt.ToLower();
            if (lower.StartsWith("v=spf1")) result.SPF = txt;
            if (lower.StartsWith("v=dmarc")) result.DMARC = txt;
            if (lower.Contains("dkim") || lower.Contains("p=")) result.DKIM = txt;
        }

        static async Task Main(string[] args)
        {
            string server = null;
            int timeout = 5;
            string jsonFile = null;
            string csvFile = null;
            bool check = false;
            var domains = new List<string>();

            for (int i = 0; i < args.Length; i++)
            {
                switch (args[i])
                {
                    case "--server": server = args[++i]; break;
                    case "--timeout": timeout = int.Parse(args[++i]); break;
                    case "--json": jsonFile = args[++i]; break;
                    case "--csv": csvFile = args[++i]; break;
                    case "--check": check = true; break;
                    default: domains.Add(args[i]); break;
                }
            }

            var results = new List<Result>();
            foreach (var domain in domains)
            {
                var res = await QueryDomain(domain, server, timeout, check);
                results.Add(res);
                Console.WriteLine($"Domain: {res.Domain}");
                if (res.Records.Any())
                {
                    Console.WriteLine("TXT records:");
                    foreach (var r in res.Records)
                        Console.WriteLine($"  {r}");
                }
                if (check)
                {
                    Console.WriteLine($"SPF: {(res.SPF != null ? "found" : "not found")}");
                    Console.WriteLine($"DMARC: {(res.DMARC != null ? "found" : "not found")}");
                    Console.WriteLine($"DKIM: {(res.DKIM != null ? "found" : "not found")}");
                }
                Console.WriteLine();
            }

            if (jsonFile != null)
            {
                var json = JsonConvert.SerializeObject(results, Formatting.Indented);
                File.WriteAllText(jsonFile, json);
                Console.WriteLine($"Results saved to {jsonFile}");
            }

            if (csvFile != null)
            {
                using (var sw = new StreamWriter(csvFile))
                {
                    sw.WriteLine("domain,records,spf,dmarc,dkim,timestamp");
                    foreach (var r in results)
                    {
                        var recs = string.Join("; ", r.Records);
                        sw.WriteLine($"{r.Domain},\"{recs}\",{r.SPF ?? ""},{r.DMARC ?? ""},{r.DKIM ?? ""},{r.Timestamp}");
                    }
                }
                Console.WriteLine($"Results saved to {csvFile}");
            }
        }
    }
}
