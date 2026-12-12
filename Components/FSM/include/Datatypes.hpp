#ifndef DATATYPES_HPP
#define DATATYPES_HPP

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

struct PortInfo {
    std::uint16_t port{};
    std::string service;
    std::string banner;
    std::vector<std::string> cpe;
    std::string service_method; // Empty when Nmap did not report a method.
    std::string product;         // Service product, not the device model.
    std::string device_type_hint;
    std::string tunnel;
    std::optional<int> service_confidence;
};

struct Device {
    std::string ip;
    std::string mac;
    std::vector<PortInfo> ports;

    // Empty when identification information is unavailable.
    std::string vendor;
    std::string model;
    std::string firmware_version;
};

struct ScanResult {
    std::string scan_id;
    std::string timestamp;
    std::string target_network;
    std::string status;
    std::string error; // Empty for a completed scan.
    bool incomplete = false;
    std::vector<Device> discovered_devices;
};

#endif
