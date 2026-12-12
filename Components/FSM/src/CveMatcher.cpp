#include <FSMEngine.hpp>

#include <algorithm>
#include <cctype>
#include <map>
#include <set>

namespace {
using json = nlohmann::json;
enum class Decision { Affected, Unaffected, Unresolved };

bool known_label(const std::string& value) {
    const auto label = normalized_label(value);
    return !label.empty() && label != "UNKNOWN" && label != "UNAVAILABLE" && label != "N/A"
        && label != "NA" && label != "-" && label != "NONE" && label != "ALL" && label != "OTHER"
        && label.find_first_of("*?") == std::string::npos;
}

// Treat versions as literal identifiers. Never sort them or infer version ranges.
bool literal_version(const std::string& value) {
    if (value.empty() || value.find_first_of("0123456789") == std::string::npos) return false;
    if (!std::isalnum(static_cast<unsigned char>(value.front()))
        || !std::isalnum(static_cast<unsigned char>(value.back()))) return false;
    for (unsigned char ch : value) {
        if (!std::isalnum(ch) && ch != '.' && ch != '_') return false;
    }
    const auto label = normalized_label(value);
    return label.find(".X") == std::string::npos && label.find("..") == std::string::npos
        && label.find("_X") == std::string::npos;
}

Decision check_product(const json& row, const std::string& firmware) {
    const auto& product = row.at("product");
    if (row.at("conditional") != false || row.at("origin") != "CVE:CNA") return Decision::Unresolved;
    // A new qualifier (platform, module, CPE, etc.) needs its own evaluation.
    for (const auto& [key, value] : product.items()) {
        if (key != "vendor" && key != "product" && key != "versions" && key != "defaultStatus")
            return Decision::Unresolved;
    }
    if (!product.contains("versions") || !product.at("versions").is_array()) return Decision::Unresolved;
    std::set<Decision> decisions;
    for (const auto& entry : product.at("versions")) {
        if (!entry.is_object() || entry.size() != 2 || !entry.contains("version")
                || !entry.at("version").is_string() || !entry.contains("status")
                || !literal_version(entry.at("version").get<std::string>())) return Decision::Unresolved;
        if (entry.at("version") != firmware) continue;
        if (entry.at("status") == "affected") decisions.insert(Decision::Affected);
        else if (entry.at("status") == "unaffected") decisions.insert(Decision::Unaffected);
        else return Decision::Unresolved;
    }
    // An unlisted firmware or contradictory statuses cannot justify a decision.
    return decisions.size() == 1 ? *decisions.begin() : Decision::Unresolved;
}
} // namespace

CveAssessment evaluate_cves(const std::vector<const Device*>& records, DeviceIdentity identity,
                            const nlohmann::json& catalogue) {
    CveAssessment result;
    if (catalogue.at("metadata").at("status") != "ready") {
        result.status = "catalogue_unavailable";
        result.reason = "The offline catalogue could not be read.";
        return result;
    }
    result.status = "insufficient_evidence";
    if (identity != DeviceIdentity::CctvCandidate) {
        result.reason = "No supported surveillance device role.";
        return result;
    }

    // Require one complete device record. Do not assemble an identity from
    // different observations or fall back to service, banner or MAC information.
    const Device* inventory = nullptr;
    std::set<std::string> versions;
    for (const Device* device : records) {
        if (known_label(device->firmware_version)) versions.insert(device->firmware_version);
        if (known_label(device->vendor) && known_label(device->model)
                && literal_version(device->firmware_version)) inventory = device;
    }
    if (!inventory || versions.size() != 1) {
        result.reason = "One consistent record with vendor, model and literal device firmware is required.";
        return result;
    }

    const auto vendor = normalized_label(inventory->vendor);
    const auto model = normalized_label(inventory->model);
    const auto& firmware = inventory->firmware_version;
    std::map<std::string, Decision> decisions;
    for (const auto& row : catalogue.at("records")) {
        const auto& product = row.at("product");
        if (normalized_label(product.at("vendor").get<std::string>()) != vendor
            || normalized_label(product.at("product").get<std::string>()) != model) continue;

        const auto id = row.at("cve_id").get<std::string>();
        Decision decision = check_product(row, firmware);
        auto [item, inserted] = decisions.emplace(id, decision);
        if (!inserted && item->second != decision) item->second = Decision::Unresolved;
    }

    for (const auto& [id, decision] : decisions) {
        if (decision == Decision::Unresolved) {
            ++result.unresolved;
            continue;
        }
        ++result.evaluated;
        if (decision == Decision::Affected) {
            result.matches.push_back({{"cve_id", id}, {"source", "CVE:CNA"},
                                      {"vendor", inventory->vendor}, {"model", inventory->model},
                                      {"firmware_version", firmware}});
        }
    }
    if (decisions.empty()) {
        result.status = "no_records";
        result.reason = "No exact product records in this catalogue subset.";
    } else if (result.unresolved) {
        result.status = result.evaluated ? "partial" : "unsupported";
        result.reason = "Some records have unresolved conditions, versions or conflicting evidence.";
    } else if (result.matches.empty()) {
        result.status = "no_match";
        result.reason = "The reviewed records explicitly list this firmware as unaffected.";
    } else {
        result.status = "matched";
        result.reason = "The declared inventory matches an explicit affected version. Verify applicability.";
    }
    return result;
}
