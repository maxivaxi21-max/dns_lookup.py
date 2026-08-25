// dns_lookup.cpp
#include <iostream>
#include <string>
#include <vector>
#include <cstring>
#include <netdb.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>
#include <resolv.h>
#include <json/json.h> // nlohmann/json recommended, but using jsoncpp for demo
#include <fstream>
#include <chrono>
#include <iomanip>

using namespace std;

struct Result {
    string domain;
    vector<string> records;
    string spf;
    string dmarc;
    string dkim;
    string timestamp;
};

void analyze_txt(const string& txt, Result& res) {
    string lower = txt;
    transform(lower.begin(), lower.end(), lower.begin(), ::tolower);
    if (lower.find("v=spf1") == 0) res.spf = txt;
    if (lower.find("v=dmarc") == 0) res.dmarc = txt;
    if (lower.find("dkim") != string::npos || lower.find("p=") != string::npos) {
        if (res.dkim.empty()) res.dkim = txt;
    }
}

Result query_domain(const string& domain, const string& server, int timeout) {
    Result res;
    res.domain = domain;
    res.timestamp = to_string(chrono::system_clock::now().time_since_epoch().count()); // simplistic

    // Use res_query from libresolv
    unsigned char buf[65536];
    ns_msg msg;
    int len = res_query(domain.c_str(), ns_c_in, ns_t_txt, buf, sizeof(buf));
    if (len < 0) {
        cerr << "Failed to resolve " << domain << endl;
        return res;
    }
    if (ns_initparse(buf, len, &msg) < 0) {
        cerr << "ns_initparse error" << endl;
        return res;
    }

    int rrnum;
    for (rrnum = 0; rrnum < ns_msg_count(msg, ns_s_an); rrnum++) {
        ns_rr rr;
        if (ns_parserr(&msg, ns_s_an, rrnum, &rr) == 0) {
            if (ns_rr_type(rr) == ns_t_txt) {
                const unsigned char* data = ns_rr_rdata(rr);
                int rdlen = ns_rr_rdlen(rr);
                // Skip the length byte
                if (rdlen > 0) {
                    int txt_len = data[0];
                    string txt_str((char*)(data+1), txt_len);
                    res.records.push_back(txt_str);
                    analyze_txt(txt_str, res);
                }
            }
        }
    }
    return res;
}

int main(int argc, char* argv[]) {
    vector<string> domains;
    string server;
    int timeout = 5;
    string json_file, csv_file;
    bool check = false;

    for (int i = 1; i < argc; ++i) {
        string arg = argv[i];
        if (arg == "--server" && i+1 < argc) server = argv[++i];
        else if (arg == "--timeout" && i+1 < argc) timeout = stoi(argv[++i]);
        else if (arg == "--json" && i+1 < argc) json_file = argv[++i];
        else if (arg == "--csv" && i+1 < argc) csv_file = argv[++i];
        else if (arg == "--check") check = true;
        else domains.push_back(arg);
    }

    if (domains.empty()) {
        cerr << "Usage: dns_lookup <domain> [--server IP] [--timeout SEC] [--json file] [--csv file] [--check]" << endl;
        return 1;
    }

    vector<Result> results;
    for (const auto& d : domains) {
        Result res = query_domain(d, server, timeout);
        results.push_back(res);
        cout << "Domain: " << res.domain << endl;
        if (!res.records.empty()) {
            cout << "TXT records:" << endl;
            for (const auto& r : res.records) cout << "  " << r << endl;
        }
        if (check) {
            cout << "SPF: " << (res.spf.empty() ? "not found" : "found") << endl;
            cout << "DMARC: " << (res.dmarc.empty() ? "not found" : "found") << endl;
            cout << "DKIM: " << (res.dkim.empty() ? "not found" : "found") << endl;
        }
        cout << endl;
    }

    if (!json_file.empty()) {
        Json::Value root(Json::arrayValue);
        for (const auto& r : results) {
            Json::Value item;
            item["domain"] = r.domain;
            for (const auto& rec : r.records) item["records"].append(rec);
            item["spf"] = r.spf;
            item["dmarc"] = r.dmarc;
            item["dkim"] = r.dkim;
            item["timestamp"] = r.timestamp;
            root.append(item);
        }
        ofstream ofs(json_file);
        ofs << root;
        cout << "Results saved to " << json_file << endl;
    }

    if (!csv_file.empty()) {
        ofstream ofs(csv_file);
        ofs << "domain,records,spf,dmarc,dkim,timestamp\n";
        for (const auto& r : results) {
            string recs = "";
            for (size_t i = 0; i < r.records.size(); ++i) {
                recs += r.records[i];
                if (i != r.records.size()-1) recs += "; ";
            }
            ofs << r.domain << ",\"" << recs << "\","
                << r.spf << "," << r.dmarc << "," << r.dkim << "," << r.timestamp << "\n";
        }
        cout << "Results saved to " << csv_file << endl;
    }

    return 0;
}
