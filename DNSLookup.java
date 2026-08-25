// DNSLookup.java
import org.xbill.DNS.*;
import java.io.*;
import java.nio.file.*;
import java.time.Instant;
import java.util.*;
import com.google.gson.Gson;
import com.google.gson.GsonBuilder;

public class DNSLookup {
    static class Result {
        String domain;
        List<String> records = new ArrayList<>();
        String spf;
        String dmarc;
        String dkim;
        String timestamp;
    }

    private static Result queryDomain(String domain, String server, int timeout, boolean check) throws Exception {
        Resolver resolver = new SimpleResolver();
        if (server != null && !server.isEmpty()) {
            resolver = new SimpleResolver(server);
        }
        resolver.setTimeout(timeout);

        Record question = Record.newRecord(Name.fromString(domain), Type.TXT, DClass.IN);
        Message query = Message.newQuery(question);
        Message response = resolver.send(query);

        Result res = new Result();
        res.domain = domain;
        res.timestamp = Instant.now().toString();

        if (response.getHeader().getRcode() != Rcode.NOERROR) {
            System.err.println("Error: " + Rcode.string(response.getHeader().getRcode()));
            return res;
        }

        for (Record record : response.getSection(Section.ANSWER)) {
            if (record.getType() == Type.TXT) {
                TXTRecord txt = (TXTRecord) record;
                String txtStr = txt.toString();
                // parse TXT record content
                List<String> strings = txt.getStrings();
                String full = String.join("", strings);
                res.records.add(full);
                if (check) analyze(full, res);
            }
        }
        return res;
    }

    private static void analyze(String txt, Result res) {
        String lower = txt.toLowerCase();
        if (lower.startsWith("v=spf1")) res.spf = txt;
        if (lower.startsWith("v=dmarc")) res.dmarc = txt;
        if (lower.contains("dkim") || lower.contains("p=")) res.dkim = txt;
    }

    public static void main(String[] args) throws Exception {
        String server = null;
        int timeout = 5;
        String jsonFile = null;
        String csvFile = null;
        boolean check = false;
        List<String> domains = new ArrayList<>();

        for (int i = 0; i < args.length; i++) {
            switch (args[i]) {
                case "--server": server = args[++i]; break;
                case "--timeout": timeout = Integer.parseInt(args[++i]); break;
                case "--json": jsonFile = args[++i]; break;
                case "--csv": csvFile = args[++i]; break;
                case "--check": check = true; break;
                default: domains.add(args[i]); break;
            }
        }

        List<Result> results = new ArrayList<>();
        for (String domain : domains) {
            Result res = queryDomain(domain, server, timeout, check);
            results.add(res);
            System.out.println("Domain: " + res.domain);
            if (!res.records.isEmpty()) {
                System.out.println("TXT records:");
                for (String r : res.records) System.out.println("  " + r);
            }
            if (check) {
                System.out.println("SPF: " + (res.spf != null ? "found" : "not found"));
                System.out.println("DMARC: " + (res.dmarc != null ? "found" : "not found"));
                System.out.println("DKIM: " + (res.dkim != null ? "found" : "not found"));
            }
            System.out.println();
        }

        Gson gson = new GsonBuilder().setPrettyPrinting().create();
        if (jsonFile != null) {
            String json = gson.toJson(results);
            Files.write(Paths.get(jsonFile), json.getBytes());
            System.out.println("Results saved to " + jsonFile);
        }

        if (csvFile != null) {
            try (PrintWriter pw = new PrintWriter(csvFile)) {
                pw.println("domain,records,spf,dmarc,dkim,timestamp");
                for (Result r : results) {
                    String recs = String.join("; ", r.records);
                    pw.printf("%s,\"%s\",%s,%s,%s,%s%n",
                            r.domain, recs,
                            r.spf != null ? r.spf : "",
                            r.dmarc != null ? r.dmarc : "",
                            r.dkim != null ? r.dkim : "",
                            r.timestamp);
                }
            }
            System.out.println("Results saved to " + csvFile);
        }
    }
}
