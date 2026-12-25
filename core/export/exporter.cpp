#include "core/export/exporter.hpp"
#include "core/common/string_util.hpp"

#include <nlohmann/json.hpp>

#include <fstream>
#include <sstream>

namespace regix::exporter {

namespace {

std::string MaybeMask(const std::string& s, const std::string& user, bool mask) {
    return mask ? str::MaskUsername(s, user) : s;
}

bool WriteUtf8File(const std::wstring& path, const std::string& content, std::string* outError) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) {
        if (outError) *outError = "Failed to open export file for writing";
        return false;
    }
    out.write(content.data(), static_cast<std::streamsize>(content.size()));
    if (!out) {
        if (outError) *outError = "Failed while writing export file";
        return false;
    }
    return true;
}

const char* SeverityColor(Severity s) {
    switch (s) {
        case Severity::Critical: return "#ff4d6d";
        case Severity::High: return "#ff8c42";
        case Severity::Medium: return "#ffd166";
        case Severity::Low: return "#4ea8de";
        case Severity::Info: return "#8d99ae";
    }
    return "#8d99ae";
}

} // namespace

bool ExportJson(const ScanReport& report, const std::wstring& path, bool maskUsername, std::string* outError) {
    const std::string& user = report.summary.windowsUser;
    nlohmann::json j;
    j["tool"] = "REGIX Core Forensic & Anti-Cheat Engine v7.0";
    j["summary"] = {
        { "verdict", ToString(report.summary.verdict) },
        { "risk_score", report.summary.riskScore },
        { "cleaning_score", report.summary.cleaningScore },
        { "detects", report.summary.detectsCount },
        { "anti_forensics", report.summary.antiForensicsCount },
        { "suspicious", report.summary.suspiciousCount },
        { "warnings", report.summary.warningsCount },
        { "integrity", report.summary.integrityCount },
        { "uptime_seconds", report.summary.uptimeSeconds },
        { "recent_reboot", report.summary.recentReboot },
        { "duration_ms", report.summary.totalDurationMs },
        { "items_checked", report.summary.totalItemsChecked },
        { "items_skipped", report.summary.totalSkipped },
        { "access_denied", report.summary.totalAccessDenied },
        { "generated_at", report.summary.generatedAtIso },
        { "host", report.summary.hostName },
        { "os", report.summary.osVersion },
        { "user", maskUsername ? "<USER>" : user },
        { "is_admin", report.summary.isAdmin },
        { "cancelled", report.summary.wasCancelled },
        { "narrative", MaybeMask(report.summary.narrative, user, maskUsername) }
    };

    j["modules"] = nlohmann::json::array();
    for (const auto& m : report.modules) {
        j["modules"].push_back({
            { "id", m.moduleId },
            { "name", m.moduleName },
            { "status", ToString(m.status) },
            { "detail", m.statusDetail },
            { "items_checked", m.itemsChecked },
            { "items_skipped", m.itemsSkipped },
            { "access_denied", m.accessDenied },
            { "duration_ms", m.durationMs }
        });
    }

    j["findings"] = nlohmann::json::array();
    for (const auto& f : report.findings) {
        nlohmann::json ev = nlohmann::json::object();
        for (const auto& [k, v] : f.evidence) {
            ev[k] = MaybeMask(v, user, maskUsername);
        }
        j["findings"].push_back({
            { "id", f.id },
            { "module", f.module },
            { "bucket", ToString(f.bucket) },
            { "severity", ToString(f.severity) },
            { "confidence", f.confidence },
            { "title", MaybeMask(f.title, user, maskUsername) },
            { "description", MaybeMask(f.description, user, maskUsername) },
            { "path", MaybeMask(f.path, user, maskUsername) },
            { "sha256", f.sha256 },
            { "timestamp", f.timestampIso },
            { "cloud_status", ToString(f.cloudStatus) },
            { "cloud_malicious", f.cloudMalicious },
            { "cloud_total", f.cloudTotal },
            { "evidence", ev },
            { "recommendation", f.recommendation }
        });
    }

    j["timeline"] = nlohmann::json::array();
    for (const auto& t : report.timeline) {
        j["timeline"].push_back({
            { "timestamp", t.timestampIso },
            { "source", t.source },
            { "action", t.action },
            { "target", MaybeMask(t.target, user, maskUsername) },
            { "detail", MaybeMask(t.detail, user, maskUsername) },
            { "severity", ToString(t.severity) }
        });
    }

    return WriteUtf8File(path, j.dump(2), outError);
}

bool ExportCsv(const ScanReport& report, const std::wstring& path, bool maskUsername, std::string* outError) {
    const std::string& user = report.summary.windowsUser;
    std::ostringstream os;
    os << "ID,Bucket,Severity,Confidence,Module,Title,Path,SHA256,Timestamp,CloudStatus,Description\r\n";
    for (const auto& f : report.findings) {
        os << str::EscapeCsv(f.id) << ','
           << str::EscapeCsv(ToString(f.bucket)) << ','
           << str::EscapeCsv(ToString(f.severity)) << ','
           << f.confidence << ','
           << str::EscapeCsv(f.module) << ','
           << str::EscapeCsv(MaybeMask(f.title, user, maskUsername)) << ','
           << str::EscapeCsv(MaybeMask(f.path, user, maskUsername)) << ','
           << str::EscapeCsv(f.sha256) << ','
           << str::EscapeCsv(f.timestampIso) << ','
           << str::EscapeCsv(ToString(f.cloudStatus)) << ','
           << str::EscapeCsv(MaybeMask(f.description, user, maskUsername)) << "\r\n";
    }
    return WriteUtf8File(path, os.str(), outError);
}

bool ExportTxt(const ScanReport& report, const std::wstring& path, bool maskUsername, std::string* outError) {
    const std::string& user = report.summary.windowsUser;
    const auto& s = report.summary;
    std::ostringstream os;
    os << "=================================================================\r\n";
    os << " REGIX CORE FORENSIC & ANTI-CHEAT ENGINE v7.0 REPORT\r\n";
    os << "=================================================================\r\n";
    os << "Generated : " << s.generatedAtIso << "\r\n";
    os << "Host / OS : " << s.hostName << " | " << s.osVersion << "\r\n";
    os << "User      : " << (maskUsername ? "<USER>" : user) << " (Admin: " << (s.isAdmin ? "Yes" : "No") << ")\r\n";
    os << "Uptime    : " << str::FormatUptime(s.uptimeSeconds) << (s.recentReboot ? " [RECENT REBOOT]" : "") << "\r\n";
    os << "Duration  : " << str::FormatDurationMs(s.totalDurationMs) << " | Checked: " << s.totalItemsChecked
       << " | Skipped: " << s.totalSkipped << " | Access Denied: " << s.totalAccessDenied << "\r\n";
    os << "VERDICT   : " << ToString(s.verdict) << " | Risk: " << s.riskScore << "/100 | Cleaning: " << s.cleaningScore << "/100\r\n";
    os << "SUMMARY   : " << MaybeMask(s.narrative, user, maskUsername) << "\r\n";
    os << "-----------------------------------------------------------------\r\n\r\n";

    os << "[FINDINGS: " << report.findings.size() << "]\r\n";
    for (const auto& f : report.findings) {
        os << "[" << f.id << "][" << ToString(f.bucket) << "][" << ToString(f.severity) << "] "
           << MaybeMask(f.title, user, maskUsername) << "\r\n";
        if (!f.path.empty()) os << "  Path   : " << MaybeMask(f.path, user, maskUsername) << "\r\n";
        if (!f.sha256.empty()) os << "  SHA256 : " << f.sha256 << "\r\n";
        if (!f.timestampIso.empty()) os << "  Time   : " << f.timestampIso << "\r\n";
        if (f.cloudStatus != CloudStatus::NotChecked) os << "  Cloud  : " << ToString(f.cloudStatus) << "\r\n";
        os << "  Detail : " << MaybeMask(f.description, user, maskUsername) << "\r\n\r\n";
    }
    return WriteUtf8File(path, os.str(), outError);
}

bool ExportHtml(const ScanReport& report, const std::wstring& path, bool maskUsername, std::string* outError) {
    const std::string& user = report.summary.windowsUser;
    const auto& s = report.summary;
    const char* verdictColor = (s.verdict == Verdict::Cheating) ? "#ff4d6d" :
                               (s.verdict == Verdict::Suspicious) ? "#ffd166" : "#2ec4b6";

    std::ostringstream os;
    os << R"(<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><title>REGIX Forensic Report</title>
<style>
:root{--bg:#0b0f17;--card:#121826;--border:#243047;--text:#e6edf7;--muted:#8fa1be;--accent:#38bdf8;}
*{box-sizing:border-box}body{margin:0;padding:24px;background:var(--bg);color:var(--text);font-family:'Segoe UI',system-ui,sans-serif;font-size:14px}
.wrap{max-width:1360px;margin:0 auto}.hdr{display:flex;justify-content:space-between;align-items:center;gap:16px;padding:20px 24px;background:var(--card);border:1px solid var(--border);border-radius:12px}
.brand{font-size:22px;font-weight:700;letter-spacing:.5px}.sub{color:var(--muted);margin-top:4px;font-size:12px}
.verdict{padding:10px 20px;border-radius:10px;font-weight:800;font-size:18px;border:2px solid )" << verdictColor << ";color:" << verdictColor << R"(}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin:16px 0}
.card{background:var(--card);border:1px solid var(--border);border-radius:10px;padding:14px 16px}.card .k{color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.6px}.card .v{font-size:24px;font-weight:700;margin-top:4px}
.panel{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:18px;margin-top:16px}
.controls{display:flex;flex-wrap:wrap;gap:10px;margin-bottom:12px}
input,select{background:#0d1320;color:var(--text);border:1px solid var(--border);border-radius:8px;padding:8px 12px;font-size:13px}
input{flex:1;min-width:220px}
table{width:100%;border-collapse:collapse}th,td{padding:10px;border-bottom:1px solid var(--border);text-align:left;vertical-align:top;word-break:break-word}
th{color:var(--muted);font-size:11px;text-transform:uppercase;background:#0f1624}tr:hover{background:#161f33}
.badge{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700}
a{color:var(--accent);text-decoration:none}a:hover{text-decoration:underline}.mono{font-family:Consolas,monospace;font-size:12px}
</style></head><body><div class="wrap">)";

    os << "<div class=\"hdr\"><div><div class=\"brand\">REGIX Core Forensic Report v7.0</div>"
       << "<div class=\"sub\">" << str::EscapeHtml(s.hostName) << " &bull; " << str::EscapeHtml(s.osVersion)
       << " &bull; User: " << str::EscapeHtml(maskUsername ? "<USER>" : user)
       << " &bull; Uptime: " << str::EscapeHtml(str::FormatUptime(s.uptimeSeconds))
       << " &bull; Generated: " << str::EscapeHtml(s.generatedAtIso) << "</div></div>"
       << "<div class=\"verdict\">" << ToString(s.verdict) << "</div></div>";

    os << "<div class=\"cards\">"
       << "<div class=\"card\"><div class=\"k\">Risk Score</div><div class=\"v\">" << s.riskScore << "/100</div></div>"
       << "<div class=\"card\"><div class=\"k\">Cleaning Score</div><div class=\"v\">" << s.cleaningScore << "/100</div></div>"
       << "<div class=\"card\"><div class=\"k\">Detects</div><div class=\"v\" style=\"color:#ff4d6d\">" << s.detectsCount << "</div></div>"
       << "<div class=\"card\"><div class=\"k\">Anti-Forensics</div><div class=\"v\" style=\"color:#ff8c42\">" << s.antiForensicsCount << "</div></div>"
       << "<div class=\"card\"><div class=\"k\">Suspicious</div><div class=\"v\" style=\"color:#ffd166\">" << s.suspiciousCount << "</div></div>"
       << "<div class=\"card\"><div class=\"k\">Warnings</div><div class=\"v\" style=\"color:#4ea8de\">" << s.warningsCount << "</div></div>"
       << "<div class=\"card\"><div class=\"k\">Checked</div><div class=\"v\">" << s.totalItemsChecked << "</div></div>"
       << "<div class=\"card\"><div class=\"k\">Duration</div><div class=\"v\">" << str::EscapeHtml(str::FormatDurationMs(s.totalDurationMs)) << "</div></div>"
       << "</div>";

    os << "<div class=\"panel\"><strong>Summary Analysis</strong><p style=\"color:#cbd5e1;margin:8px 0 0\">"
       << str::EscapeHtml(MaybeMask(s.narrative, user, maskUsername)) << "</p></div>";

    os << R"HTML(<div class="panel"><div class="controls">
<input id="q" placeholder="Search title, path, SHA-256, module..." oninput="flt()">
<select id="bkt" onchange="flt()"><option value="">All Buckets</option><option>Detects</option><option>Anti-Forensics</option><option>Suspicious</option><option>Warnings</option><option>Integrity</option></select>
<select id="sev" onchange="flt()"><option value="">All Severities</option><option>CRITICAL</option><option>HIGH</option><option>MEDIUM</option><option>LOW</option><option>INFO</option></select>
</div><table id="ft"><thead><tr><th>ID</th><th>Bucket</th><th>Severity</th><th>Title &amp; Detail</th><th>Path / Target</th><th>SHA-256 / Cloud</th><th>Time</th></tr></thead><tbody>)HTML";

    for (const auto& f : report.findings) {
        const std::string title = MaybeMask(f.title, user, maskUsername);
        const std::string desc = MaybeMask(f.description, user, maskUsername);
        const std::string fpath = MaybeMask(f.path, user, maskUsername);
        os << "<tr data-bkt=\"" << ToString(f.bucket) << "\" data-sev=\"" << ToString(f.severity) << "\">"
           << "<td class=\"mono\">" << str::EscapeHtml(f.id) << "</td>"
           << "<td>" << str::EscapeHtml(ToString(f.bucket)) << "</td>"
           << "<td><span class=\"badge\" style=\"background:" << SeverityColor(f.severity) << "22;color:" << SeverityColor(f.severity) << "\">" << ToString(f.severity) << "</span></td>"
           << "<td><strong>" << str::EscapeHtml(title) << "</strong><div class=\"sub\">" << str::EscapeHtml(desc) << "</div></td>"
           << "<td class=\"mono\">" << str::EscapeHtml(fpath) << "</td>"
           << "<td class=\"mono\">";
        if (!f.sha256.empty()) {
            os << "<a href=\"https://www.virustotal.com/gui/file/" << str::EscapeHtml(f.sha256)
               << "\" target=\"_blank\" rel=\"noopener\">" << str::EscapeHtml(f.sha256.substr(0, 16)) << "&hellip;</a>";
        }
        if (f.cloudStatus != CloudStatus::NotChecked) {
            os << "<div class=\"sub\">" << ToString(f.cloudStatus) << "</div>";
        }
        os << "</td><td class=\"mono\">" << str::EscapeHtml(f.timestampIso) << "</td></tr>";
    }
    os << "</tbody></table></div>";

    if (!report.timeline.empty()) {
        os << "<div class=\"panel\"><strong>Run History Timeline (" << report.timeline.size() << " events)</strong>"
           << "<table><thead><tr><th>Time</th><th>Source</th><th>Action</th><th>Target</th><th>Detail</th></tr></thead><tbody>";
        for (const auto& t : report.timeline) {
            os << "<tr><td class=\"mono\">" << str::EscapeHtml(t.timestampIso) << "</td>"
               << "<td>" << str::EscapeHtml(t.source) << "</td>"
               << "<td>" << str::EscapeHtml(t.action) << "</td>"
               << "<td class=\"mono\">" << str::EscapeHtml(MaybeMask(t.target, user, maskUsername)) << "</td>"
               << "<td>" << str::EscapeHtml(MaybeMask(t.detail, user, maskUsername)) << "</td></tr>";
        }
        os << "</tbody></table></div>";
    }

    os << R"HTML(<script>
function flt(){
  const q=document.getElementById('q').value.toLowerCase();
  const b=document.getElementById('bkt').value;
  const s=document.getElementById('sev').value;
  for(const tr of document.querySelectorAll('#ft tbody tr')){
    const okB=!b||tr.dataset.bkt===b;
    const okS=!s||tr.dataset.sev===s;
    const okQ=!q||tr.innerText.toLowerCase().includes(q);
    tr.style.display=(okB&&okS&&okQ)?'':'none';
  }
}
</script></div></body></html>)HTML";

    return WriteUtf8File(path, os.str(), outError);
}

} // namespace regix::exporter
