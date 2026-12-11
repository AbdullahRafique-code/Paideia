#pragma once

#include <Datatypes.hpp>
#include <json.hpp>
#include <cstddef>
#include <set>

// Phase-I diagram notes (UC-01). Fig. 4.3: these states belong to one device
// assessment. Fig. 4.4: analyze_scan consumes observations from the future
// orchestrator. Fig. 4.12: this module implements the assessment activity;
// scan control, storage and reporting belong to the surrounding workflow.
// The candidate rule and one service policy cover parts of FR-02/04/07.
// FR-06 CVE matching and FR-13 remediation eligibility are planned.
enum class DeviceState {
    IdentifyDevice, EvaluatePolicies, Completed, Partial, InsufficientEvidence, Failed
};

enum class DeviceIdentity { Unknown, CctvCandidate };

struct Finding {
    std::string rule_id;
    std::string type;
    std::string scope;
    std::string title;
    PortInfo evidence;
};

struct DeviceAnalysis {
    std::string ip;
    DeviceState state = DeviceState::IdentifyDevice;
    DeviceIdentity identity = DeviceIdentity::Unknown;
    std::set<std::uint16_t> identity_evidence_ports;
    std::size_t ports_observed = 0;
    std::size_t ports_evaluated = 0;
    std::string error;
    std::vector<Finding> findings;
};

struct ScanAnalysis {
    std::string scan_id;
    std::string scan_status;
    std::string analysis_status;
    std::string error;
    std::vector<DeviceAnalysis> devices;
};

ScanAnalysis analyze_scan(const ScanResult& scan);
nlohmann::json analysis_to_json(const ScanAnalysis& analysis);
