#include <FSMEngine.hpp>

#include <algorithm>
#include <cctype>
#include <map>
#include <set>
#include <stdexcept>
#include <tuple>
#include <utility>

std::string normalized_label(std::string label) {
    const auto first = label.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) {
        return {};
    }
    label = label.substr(first, label.find_last_not_of(" \t\r\n") - first + 1);
    for (char& ch : label) {
        ch = static_cast<char>(std::toupper(static_cast<unsigned char>(ch)));
    }
    return label;
}

namespace {
using json = nlohmann::json;
using ObservationsByPort = std::map<std::uint16_t, std::vector<const PortInfo*>>;

constexpr char camera_cpe[] = "cpe:/a:hikvision:ip_camera_firmware";

struct ServicePolicy {
    const char* id;
    const char* service;
    bool candidate_only;
    const char* title;
    const char* reason;
};

// A review prompt is never a claim that a connection uses plaintext.
constexpr ServicePolicy service_policies[] = {
    {"POL-TELNET-01", "TELNET", false, "Telnet service observed",
     "A probe reported Telnet. Review whether remote terminal access is needed."},
    {"POL-FTP-01", "FTP", false, "FTP service observed",
     "A probe reported FTP. Review whether file transfer is needed and how it is protected."},
    {"POL-HTTP-01", "HTTP", true, "HTTP transport review",
     "A probe reported HTTP on a surveillance candidate. Verify web transport settings."},
    {"POL-RTSP-01", "RTSP", true, "RTSP transport review",
     "A probe reported RTSP on a surveillance candidate. Verify stream transport settings."}
};

bool missing(const std::string& value) {
    return value.empty() || value == "UNKNOWN" || value == "N/A" || value == "UNAVAILABLE" || value == "-";
}

// Only exact, structured labels can suggest a role. No banner or substring searches.
std::string candidate_type(const std::string& value) {
    const auto label = normalized_label(value);
    if (label == "IP CAMERA" || label == "IP_CAMERA" || label == "NETWORK CAMERA") return "ip_camera";
    if (label == "NVR" || label == "NETWORK VIDEO RECORDER") return "nvr";
    if (label == "DVR" || label == "DIGITAL VIDEO RECORDER") return "dvr";
    return {};
}

void identify_device(const std::vector<const Device*>& records, const ObservationsByPort& ports,
                     DeviceAnalysis& result) {
    std::set<std::string> macs, vendors, models, firmware;
    for (const Device* device : records) {
        std::string mac = normalized_label(device->mac);
        if (!missing(mac)) {
            std::replace(mac.begin(), mac.end(), '-', ':');
            macs.insert(mac);
        }
        const auto vendor = normalized_label(device->vendor);
        const auto model = normalized_label(device->model);
        const auto version = normalized_label(device->firmware_version);
        if (!missing(vendor)) vendors.insert(vendor);
        if (!missing(model)) models.insert(model);
        if (!missing(version)) firmware.insert(version);
    }

    std::set<std::string> types;
    bool other_role = false;
    for (const auto& [number, observations] : ports) {
        std::set<std::pair<std::string, std::string>> evidence;
        for (const PortInfo* port : observations) {
            if (std::find(port->cpe.begin(), port->cpe.end(), camera_cpe) != port->cpe.end()) {
                types.insert("ip_camera");
                evidence.emplace("cpe", camera_cpe);
            }
            if (port->service_method != "probed") continue;
            const auto hint = normalized_label(port->device_type_hint);
            if (hint == "ROUTER" || hint == "PRINTER" || hint == "SWITCH") {
                other_role = true;
                evidence.emplace("device_type_hint", port->device_type_hint);
            }
            const auto role = candidate_type(port->device_type_hint);
            if (!role.empty()) {
                types.insert(role);
                evidence.emplace("device_type_hint", port->device_type_hint);
            }
            const auto product_role = candidate_type(port->product);
            if (!product_role.empty()) {
                types.insert(product_role);
                evidence.emplace("product", port->product);
            }
        }
        for (const auto& [field, value] : evidence) {
            result.identity_evidence.push_back({number, field, value});
        }
    }

    std::vector<std::string> conflicts;
    if (macs.size() > 1) conflicts.push_back("MAC addresses");
    if (vendors.size() > 1) conflicts.push_back("vendors");
    if (models.size() > 1) conflicts.push_back("models");
    if (firmware.size() > 1) conflicts.push_back("firmware versions");
    if (types.size() > 1 || (other_role && !types.empty())) conflicts.push_back("device roles");

    if (!conflicts.empty()) {
        result.identity = DeviceIdentity::Conflicting;
        result.identity_reason = "Conflicting " + conflicts.front();
        for (std::size_t i = 1; i < conflicts.size(); ++i) {
            result.identity_reason += ", " + conflicts[i];
        }
        result.identity_reason += " reported for this IP in one scan.";
        result.error = result.identity_reason;
    } else if (!types.empty()) {
        result.identity = DeviceIdentity::CctvCandidate;
        result.device_type = *types.begin();
        result.identity_reason = "A structured observation suggests a surveillance role. Model and firmware are unverified.";
    } else {
        result.identity_reason = "No supported surveillance role could be established from the observations.";
    }
}

// Resolve a port once for all policies. A table label cannot override a probe.
const PortInfo* resolve_service(const std::vector<const PortInfo*>& observations, bool& conflict) {
    const PortInfo* best = nullptr;
    for (const PortInfo* port : observations) {
        if (port->service_method != "probed") continue;
        const auto name = normalized_label(port->service);
        if (missing(name) || name == "TCPWRAPPED") continue;
        if (!port->tunnel.empty() && normalized_label(port->tunnel).empty()) return nullptr;
        if (best && (name != normalized_label(best->service)
                     || normalized_label(port->tunnel) != normalized_label(best->tunnel))) {
            conflict = true;
            return nullptr;
        }
        // Prefer reported confidence, then use a stable tie-break for repeated records.
        if (!best || std::tie(port->service_confidence, port->service, port->banner, port->cpe)
                   > std::tie(best->service_confidence, best->service, best->banner, best->cpe)) {
            best = port;
        }
    }
    if (!best) return nullptr;
    // Local threshold for explicit scores. Legacy probes can omit confidence.
    if (best->service_confidence && *best->service_confidence < 8) return nullptr;
    const auto tunnel = normalized_label(best->tunnel);
    if (!best->tunnel.empty() && tunnel != "SSL" && tunnel != "TLS") return nullptr;
    return best;
}

void evaluate_policies(const ObservationsByPort& ports, bool incomplete, DeviceAnalysis& result) {
    bool conflict = false;
    std::vector<const PortInfo*> resolved;
    for (const auto& [number, observations] : ports) {
        const auto* evidence = resolve_service(observations, conflict);
        if (evidence) resolved.push_back(evidence);
    }
    result.ports_evaluated = resolved.size();

    for (const auto& policy : service_policies) {
        if (policy.candidate_only && result.identity != DeviceIdentity::CctvCandidate) continue;
        RuleResult rule{policy.id, "insufficient_evidence", "No open port observations."};
        for (const PortInfo* port : resolved) {
            if (normalized_label(port->service) != policy.service || !port->tunnel.empty()) continue;
            result.findings.push_back({policy.id, "policy_observation", "network_service", policy.title, *port});
            rule.outcome = "matched";
            rule.reason = policy.reason;
        }

        // A single observation supports a match. Negative decisions need full coverage.
        if (rule.outcome == "matched") {
            rule.reason += " No tunnel was reported. Transport protection is unverified.";
        } else if (!ports.empty()) {
            if (incomplete) {
                rule.reason = "Incomplete scan observations prevent a negative decision.";
            } else if (resolved.size() != ports.size()) {
                rule.reason = "Some ports lack reliable service or tunnel evidence.";
            } else {
                rule.outcome = "not_matched";
                rule.reason = std::string("No qualifying ") + policy.service + " observation on the evaluated ports.";
            }
        }
        if (conflict) rule.reason += " Conflicting service or tunnel labels were excluded.";
        result.rule_results.push_back(rule);
    }
}

DeviceState summarize_assessment(const DeviceAnalysis& result, bool incomplete) {
    if (result.ports_evaluated == 0) return DeviceState::InsufficientEvidence;
    if (incomplete || result.ports_evaluated < result.ports_observed) return DeviceState::Partial;
    return DeviceState::Completed;
}

DeviceAnalysis analyze_device(const std::vector<const Device*>& records, const json& catalogue, bool incomplete) {
    DeviceAnalysis result;
    result.ip = records.front()->ip;
    ObservationsByPort ports;
    for (const Device* device : records) {
        for (const PortInfo& port : device->ports) {
            ports[port.port].push_back(&port);
        }
    }
    result.ports_observed = ports.size();

    try {
        while (true) {
            switch (result.state) {
            case DeviceState::IdentifyDevice:
                identify_device(records, ports, result);
                if (result.identity == DeviceIdentity::Conflicting) {
                    result.cve_assessment.reason = result.identity_reason;
                    result.state = DeviceState::Failed;
                } else {
                    result.state = catalogue.is_null() ? DeviceState::EvaluatePolicies : DeviceState::EvaluateCVEs;
                }
                break;

            case DeviceState::EvaluateCVEs:
                result.cve_assessment = evaluate_cves(records, result.identity, catalogue);
                result.state = DeviceState::EvaluatePolicies;
                break;

            case DeviceState::EvaluatePolicies:
                evaluate_policies(ports, incomplete, result);
                result.state = summarize_assessment(result, incomplete);
                break;

            case DeviceState::Completed:
            case DeviceState::Partial:
            case DeviceState::InsufficientEvidence:
            case DeviceState::Failed:
                return result;
            }
        }
    } catch (const std::runtime_error& error) {
        // Discard incomplete rule output and let the scan continue with other IPs.
        result.state = DeviceState::Failed;
        result.error = error.what();
        result.findings.clear();
        result.cve_assessment = {};
        result.cve_assessment.reason = result.error;
        result.rule_results.clear();
        result.ports_evaluated = 0;
        return result;
    }
}

const char* terminal_status(DeviceState state) {
    switch (state) {
    case DeviceState::Completed: return "completed";
    case DeviceState::Partial: return "partial";
    case DeviceState::InsufficientEvidence: return "insufficient_evidence";
    case DeviceState::Failed: return "failed";
    default: throw std::logic_error("Device assessment has not reached a terminal state");
    }
}
} // namespace

ScanAnalysis analyze_scan(const ScanResult& scan, const json& catalogue) {
    ScanAnalysis analysis;
    analysis.scan_id = scan.scan_id;
    analysis.scan_status = scan.status;
    if (scan.status == "failed") {
        analysis.analysis_status = "not_run";
        analysis.error = scan.error;
        return analysis;
    }

    analysis.analysis_status = "completed";
    std::map<std::string, std::vector<const Device*>> records_by_ip;
    for (const Device& device : scan.discovered_devices) {
        records_by_ip[device.ip].push_back(&device);
    }
    for (const auto& [ip, records] : records_by_ip) {
        DeviceAnalysis device = analyze_device(records, catalogue, scan.incomplete);
        if (device.state == DeviceState::Failed) {
            analysis.analysis_status = "partial";
        }
        analysis.devices.push_back(std::move(device));
    }
    return analysis;
}

nlohmann::json analysis_to_json(const ScanAnalysis& analysis) {
    json devices = json::array();
    std::set<std::string> cve_statuses;
    std::map<std::string, std::size_t> summary{
        {"completed", 0}, {"partial", 0}, {"insufficient_evidence", 0}, {"failed", 0}
    };
    for (const auto& device : analysis.devices) {
        ++summary[terminal_status(device.state)];
        std::string identity = "unknown";
        if (device.identity == DeviceIdentity::CctvCandidate) identity = "cctv_candidate";
        if (device.identity == DeviceIdentity::Conflicting) identity = "conflicting";

        json identity_evidence = json::array();
        for (const auto& item : device.identity_evidence) {
            identity_evidence.push_back({{"port", item.port}, {"field", item.field}, {"value", item.value}});
        }
        json rules = json::array();
        std::size_t evaluated = 0, matched = 0, insufficient = 0;
        for (const auto& rule : device.rule_results) {
            rules.push_back({{"rule_id", rule.rule_id}, {"outcome", rule.outcome}, {"reason", rule.reason}});
            if (rule.outcome == "matched") ++matched;
            if (rule.outcome == "matched" || rule.outcome == "not_matched") ++evaluated;
            if (rule.outcome == "insufficient_evidence") ++insufficient;
        }
        json findings = json::array();
        for (const auto& finding : device.findings) {
            const PortInfo& port = finding.evidence;
            json evidence = {{"port", port.port}, {"service", port.service}, {"service_method", port.service_method},
                             {"banner", port.banner}, {"cpe", port.cpe}};
            if (port.service_confidence) evidence["service_confidence"] = *port.service_confidence;
            findings.push_back({
                {"rule_id", finding.rule_id}, {"title", finding.title},
                {"type", finding.type}, {"scope", finding.scope},
                {"severity", nullptr}, {"remediation_status", "not_evaluated"},
                {"evidence", evidence}
            });
        }
        const auto& cve = device.cve_assessment;
        cve_statuses.insert(cve.status);
        devices.push_back({
            {"cve_assessment", {{"status", cve.status}, {"reason", cve.reason},
                                {"evaluated", cve.evaluated}, {"unresolved", cve.unresolved},
                                {"matches", cve.matches}}},
            {"ip", device.ip}, {"identity", identity}, {"device_type", device.device_type},
            {"identity_reason", device.identity_reason},
            {"identity_evidence", identity_evidence}, {"analysis_status", terminal_status(device.state)},
            {"ports_evaluated", device.ports_evaluated}, {"ports_observed", device.ports_observed},
            {"rule_results", rules},
            {"coverage", {{"rules_applicable", rules.size()}, {"rules_evaluated", evaluated},
                          {"rules_matched", matched}, {"rules_insufficient_evidence", insufficient}}},
            {"error", device.error.empty() ? json(nullptr) : json(device.error)}, {"findings", findings}
        });
    }
    std::string cve_status = "not_evaluated";
    if (!cve_statuses.empty()) cve_status = cve_statuses.size() == 1 ? *cve_statuses.begin() : "mixed";
    return {{"scan_id", analysis.scan_id}, {"scan_status", analysis.scan_status},
            {"analysis_status", analysis.analysis_status}, {"cve_status", cve_status},
            {"error", analysis.error.empty() ? json(nullptr) : json(analysis.error)},
            {"device_status_counts", summary}, {"devices", devices}};
}
