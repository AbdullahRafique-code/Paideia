#pragma once

#include <Datatypes.hpp>
#include <json.hpp>
#include <cstddef>

// Phase-I diagram notes (UC-01). Fig. 4.3: these states belong to one device
// assessment. Fig. 4.4: analyze_scan consumes observations from the Python
// orchestrator. Fig. 4.12: this module implements the assessment activity;
// scan control, storage and reporting belong to the surrounding workflow.
// Candidate classification and service review policies cover parts of FR-02/04/07.
// FR-06 covers exact offline inventory matches here. FR-13 remains planned.
enum class DeviceState {
    IdentifyDevice, EvaluateCVEs, EvaluatePolicies, Completed, Partial, InsufficientEvidence, Failed
};

enum class DeviceIdentity { Unknown, CctvCandidate, Conflicting };

struct IdentityEvidence {
    std::uint16_t port;
    std::string field;
    std::string value;
};

struct RuleResult {
    std::string rule_id;
    std::string outcome;
    std::string reason;
};

struct Finding {
    std::string rule_id;
    std::string type;
    std::string scope;
    std::string title;
    PortInfo evidence;
};

struct CveAssessment {
    std::string status = "not_evaluated";
    std::string reason = "No offline catalogue selected.";
    std::size_t evaluated = 0;
    std::size_t unresolved = 0;
    nlohmann::json matches = nlohmann::json::array();
};

struct DeviceAnalysis {
    std::string ip;
    DeviceState state = DeviceState::IdentifyDevice;
    DeviceIdentity identity = DeviceIdentity::Unknown;
    std::string device_type = "unknown";
    std::string identity_reason;
    std::vector<IdentityEvidence> identity_evidence;
    CveAssessment cve_assessment;
    std::vector<RuleResult> rule_results;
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

std::string normalized_label(std::string label);
CveAssessment evaluate_cves(const std::vector<const Device*>& records, DeviceIdentity identity,
                            const nlohmann::json& catalogue);
ScanAnalysis analyze_scan(const ScanResult& scan, const nlohmann::json& catalogue = nullptr);
nlohmann::json analysis_to_json(const ScanAnalysis& analysis);
