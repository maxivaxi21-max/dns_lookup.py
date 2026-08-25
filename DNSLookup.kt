// DNSLookup.kt
import org.xbill.DNS.*
import java.io.*
import java.time.Instant
import com.google.gson.GsonBuilder

data class Result(
    val domain: String,
    val records: MutableList<String> = mutableListOf(),
    var spf: String? = null,
    var dmarc: String? = null,
    var dkim: String? = null,
    val timestamp: String = Instant.now().toString()
)

fun queryDomain(domain: String, server: String?, timeout: Int, check: Boolean): Result {
    val resolver = if (server != null && server.isNotEmpty()) SimpleResolver(server) else SimpleResolver()
    resolver.timeout = timeout
    val question = Record.newRecord(Name.fromString(domain), Type.TXT, DClass.IN)
    val query = Message.newQuery(question)
    val response = resolver.send(query)

    val result = Result(domain)
    if (response.header.rcode != Rcode.NOERROR) {
        System.err.println("Error: ${Rcode.string(response.header.rcode)}")
        return result
    }

    for (record in response.getSection(Section.ANSWER)) {
        if (record.type == Type.TXT) {
            val txt = record as TXTRecord
            val full = txt.strings.joinToString("")
            result.records.add(full)
            if (check) analyze(full, result)
        }
    }
    return result
}

fun analyze(txt: String, result: Result) {
    val lower = txt.lowercase()
    when {
        lower.startsWith("v=spf1") -> result.spf = txt
        lower.startsWith("v=dmarc") -> result.dmarc = txt
        lower.contains("dkim") || lower.contains("p=") -> result.dkim = txt
    }
}

fun main(args: Array<String>) {
    var server: String? = null
    var timeout = 5
    var jsonFile: String? = null
    var csvFile: String? = null
    var check = false
    val domains = mutableListOf<String>()

    var i = 0
    while (i < args.size) {
        when (args[i]) {
            "--server" -> server = args[++i]
            "--timeout" -> timeout = args[++i].toInt()
            "--json" -> jsonFile = args[++i]
            "--csv" -> csvFile = args[++i]
            "--check" -> check = true
            else -> domains.add(args[i])
        }
        i++
    }

    val results = mutableListOf<Result>()
    for (domain in domains) {
        val res = queryDomain(domain, server, timeout, check)
        results.add(res)
        println("Domain: ${res.domain}")
        if (res.records.isNotEmpty()) {
            println("TXT records:")
            res.records.forEach { println("  $it") }
        }
        if (check) {
            println("SPF: ${if (res.spf != null) "found" else "not found"}")
            println("DMARC: ${if (res.dmarc != null) "found" else "not found"}")
            println("DKIM: ${if (res.dkim != null) "found" else "not found"}")
        }
        println()
    }

    val gson = GsonBuilder().setPrettyPrinting().create()
    jsonFile?.let {
        val json = gson.toJson(results)
        File(it).writeText(json)
        println("Results saved to $it")
    }

    csvFile?.let {
        File(it).printWriter().use { pw ->
            pw.println("domain,records,spf,dmarc,dkim,timestamp")
            results.forEach { r ->
                val recs = r.records.joinToString("; ")
                pw.println("${r.domain},\"$recs\",${r.spf ?: ""},${r.dmarc ?: ""},${r.dkim ?: ""},${r.timestamp}")
            }
        }
        println("Results saved to $it")
    }
}
