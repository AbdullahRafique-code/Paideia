#pragma once

#include <Datatypes.hpp>
#include <json.hpp>

#include <fstream>
#include <sstream>
#include <stdexcept>
#include <string>

using json = nlohmann::json;

inline std::string read_file(const std::string& path) {
    std::ifstream input_file(path, std::ios::binary);
    if (!input_file.is_open()) {
        throw std::runtime_error("could not open the file");
    }

    std::ostringstream buffer;
    buffer << input_file.rdbuf();
    if (buffer.bad()) {
        throw std::runtime_error("could not read the file");
    }
    return buffer.str();
}

inline std::string read_string(const json& object, const char* field) {
    const auto& value = object.at(field);
    if (!value.is_string()) {
        throw std::invalid_argument(std::string(field) + " must be a string");
    }
    return value.get<std::string>();
}

inline std::string read_optional_string(const json& object, const char* field) {
    const auto value = object.find(field);
    if (value == object.end() || value->is_null()) {
        return {};
    }
    return read_string(object, field);
}

inline PortInfo parse_port(const json& j) {
    if (!j.is_object()) {
        throw std::invalid_argument("each open_ports entry must be an object");
    }

    PortInfo info;
    const auto& number = j.at("port");
    if (!number.is_number_integer() || number < 0 || number > 65535) {
        throw std::invalid_argument("port must be an integer from 0 to 65535");
    }
    info.port = number.get<std::uint16_t>();
    info.service = read_string(j, "service");
    info.banner = read_string(j, "banner");
    info.product = read_optional_string(j, "product");
    info.device_type_hint = read_optional_string(j, "device_type_hint");
    info.tunnel = read_optional_string(j, "tunnel");
    if (j.contains("service_confidence") && !j.at("service_confidence").is_null()) {
        const auto& confidence = j.at("service_confidence");
        if (!confidence.is_number_integer() || confidence < 0 || confidence > 10) {
            throw std::invalid_argument("service_confidence must be an integer from 0 to 10");
        }
        info.service_confidence = confidence.get<int>();
    }
    // Legacy fixtures and the Phase-I scanner both cover TCP only.
    const auto protocol = read_optional_string(j, "protocol");
    if (!protocol.empty() && protocol != "tcp" && protocol != "TCP") {
        throw std::invalid_argument("only TCP port observations are supported");
    }

    const auto& cpe = j.at("cpe");
    if (!cpe.is_array()) {
        throw std::invalid_argument("cpe must be an array");
    }
    for (const auto& entry : cpe) {
        if (!entry.is_string()) {
            throw std::invalid_argument("each cpe entry must be a string");
        }
        info.cpe.push_back(entry.get<std::string>());
    }

    if (j.contains("service_method") && !j.at("service_method").is_null()) {
        info.service_method = read_string(j, "service_method");
        if (info.service_method != "table" && info.service_method != "probed") {
            throw std::invalid_argument("service_method must be table or probed");
        }
    }

    return info;
}

inline Device parse_device(const json& j) {
    if (!j.is_object()) {
        throw std::invalid_argument("each discovered_devices entry must be an object");
    }

    Device device;
    device.ip = read_string(j, "ip");
    device.mac = read_string(j, "mac");

    const auto& ports = j.at("open_ports");
    if (!ports.is_array()) {
        throw std::invalid_argument("open_ports must be an array");
    }
    for (const auto& port : ports) {
        device.ports.push_back(parse_port(port));
    }

    device.vendor = read_optional_string(j, "vendor");
    device.model = read_optional_string(j, "model");
    device.firmware_version = read_optional_string(j, "firmware_version");
    return device;
}

inline ScanResult parse_scan_result(const json& j) {
    if (!j.is_object()) {
        throw std::invalid_argument("scan result must be a JSON object");
    }

    ScanResult result;
    result.scan_id = read_string(j, "scan_id");
    result.timestamp = read_string(j, "timestamp");
    result.target_network = read_string(j, "target_network");
    result.status = read_string(j, "status");
    const auto observation_status = read_optional_string(j, "observation_status");
    result.incomplete = observation_status == "incomplete";

    const auto& error = j.at("error");
    const auto& devices = j.at("discovered_devices");
    if (!devices.is_array()) {
        throw std::invalid_argument("discovered_devices must be an array");
    }

    if (result.status == "completed") {
        if (!observation_status.empty() && observation_status != "reported" && !result.incomplete) {
            throw std::invalid_argument("completed scan observations must be reported or incomplete");
        }
        if (!error.is_null()) {
            throw std::invalid_argument("error must be null for a completed scan");
        }
    } else if (result.status == "failed") {
        if (!observation_status.empty() && observation_status != "unavailable") {
            throw std::invalid_argument("failed scan observations must be unavailable");
        }
        result.error = read_string(j, "error");
        if (result.error.empty() || !devices.empty()) {
            throw std::invalid_argument("a failed scan needs an error message and an empty discovered_devices array");
        }
    } else {
        throw std::invalid_argument("status must be completed or failed");
    }

    for (const auto& device : devices) {
        result.discovered_devices.push_back(parse_device(device));
    }
    return result;
}
