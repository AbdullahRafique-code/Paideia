#include <FSMEngine.hpp>

#include <algorithm>
#include <cctype>
#include <map>
#include <stdexcept>
#include <utility>

namespace {
using json = nlohmann::json;
using ObservationsByPort = std::map<std::uint16_t, std::vector<const PortInfo*>>;

constexpr char camera_cpe[] = "cpe:/a:hikvision:ip_camera_firmware";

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

void identify_device(const ObservationsByPort& ports, DeviceAnalysis& result) {
    for (const auto& [number, observations] : ports) {
        for (const PortInfo* port : observations) {
            if (std::find(port->cpe.begin(), port->cpe.end(), camera_cpe) != port->cpe.end()) {
                result.identity = DeviceIdentity::CctvCandidate;
                result.identity_evidence_ports.insert(number);
                break;
            }
        }
    }
}

void evaluate_policies(const ObservationsByPort& ports, DeviceAnalysis& result) {
    for (const auto& [number, observations] : ports) {
        const PortInfo* evidence = nullptr;
        std::string service;
        for (const PortInfo* port : observations) {
            if (port->service_method != "probed") {
                continue;
            }
            const std::string name = normalized_label(port->service);
            if (name.empty() || name == "UNKNOWN") {
                continue;
            }
            if (evidence && name != service) {
                // Conflicting probe labels leave this endpoint unresolved.
                evidence = nullptr;
                break;
            }
            if (!evidence) {
                evidence = port;
                service = name;
            }
        }
        if (!evidence) {
            continue;
        }
        ++result.ports_evaluated;
        if (service == "TELNET") {
            result.findings.push_back({"POL-TELNET-01", "policy_observation", "network_service",
                                       "Telnet service observed", *evidence});
        }
    }
}

DeviceAnalysis analyze_device(const std::vector<const Device*>& records) {
    DeviceAnalysis result;
    result.ip = records.front()->ip;
    ObservationsByPort ports;
    std::set<std::string> reported_macs;
    for (const Device* device : records) {
        const std::string mac = normalized_label(device->mac);
        if (!mac.empty() && mac != "UNKNOWN") {
            reported_macs.insert(mac);
        }
        for (const PortInfo& port : device->ports) {
            ports[port.port].push_back(&port);
        }
    }
    result.ports_observed = ports.size();

    try {
        while (true) {
            switch (result.state) {
            case DeviceState::IdentifyDevice:
                if (reported_macs.size() > 1) {
                    result.error = "Conflicting MAC addresses reported for this IP in one scan.";
                    result.state = DeviceState::Failed;
                    break;
                }
                identify_device(ports, result);
                result.state = ports.empty() ? DeviceState::InsufficientEvidence : DeviceState::EvaluatePolicies;
                break;

            case DeviceState::EvaluatePolicies:
                evaluate_policies(ports, result);
                if (result.ports_evaluated == 0) {
                    result.state = DeviceState::InsufficientEvidence;
                } else if (result.ports_evaluated < result.ports_observed) {
                    result.state = DeviceState::Partial;
                } else {
                    result.state = DeviceState::Completed;
                }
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

ScanAnalysis analyze_scan(const ScanResult& scan) {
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
        DeviceAnalysis device = analyze_device(records);
        if (device.state == DeviceState::Failed) {
            analysis.analysis_status = "partial";
        }
        analysis.devices.push_back(std::move(device));
    }
    return analysis;
}

nlohmann::json analysis_to_json(const ScanAnalysis& analysis) {
    json devices = json::array();
    for (const auto& device : analysis.devices) {
        json identity_evidence = json::array();
        for (const auto number : device.identity_evidence_ports) {
            identity_evidence.push_back({{"port", number}, {"field", "cpe"}, {"value", camera_cpe}});
        }
        json findings = json::array();
        for (const auto& finding : device.findings) {
            const PortInfo& port = finding.evidence;
            findings.push_back({
                {"rule_id", finding.rule_id}, {"title", finding.title},
                {"type", finding.type}, {"scope", finding.scope},
                {"severity", nullptr}, {"remediation_status", "not_evaluated"},
                {"evidence", {{"port", port.port}, {"service", port.service},
                              {"service_method", port.service_method}, {"banner", port.banner},
                              {"cpe", port.cpe}}}
            });
        }
        devices.push_back({
            {"ip", device.ip}, {"identity", device.identity == DeviceIdentity::CctvCandidate ? "cctv_candidate" : "unknown"},
            {"identity_evidence", identity_evidence}, {"analysis_status", terminal_status(device.state)},
            {"ports_evaluated", device.ports_evaluated}, {"ports_observed", device.ports_observed},
            {"error", device.error.empty() ? json(nullptr) : json(device.error)}, {"findings", findings}
        });
    }
    return {{"scan_id", analysis.scan_id}, {"scan_status", analysis.scan_status},
            {"analysis_status", analysis.analysis_status}, {"cve_status", "not_evaluated"},
            {"error", analysis.error.empty() ? json(nullptr) : json(analysis.error)}, {"devices", devices}};
}
