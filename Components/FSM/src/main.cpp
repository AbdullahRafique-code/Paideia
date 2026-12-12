#include <FSMEngine.hpp>
#include <JsonParser.hpp>

#include <exception>
#include <iostream>
#include <stdexcept>

int main(int argc, char* argv[]) {
    const bool analyze = argc > 1 && std::string(argv[1]) == "--analyze";
    const bool with_catalogue = analyze && argc == 5 && std::string(argv[3]) == "--catalogue-json";
    if (!with_catalogue && argc != (analyze ? 3 : 2)) {
        std::cerr << "Usage: fsm_engine <scan.json> or fsm_engine --analyze <scan.json> [--catalogue-json <references.json>]\n";
        return 2;
    }

    const char* path = argv[analyze ? 2 : 1];
    try {
        const json scan_json = json::parse(read_file(path));
        const ScanResult result = parse_scan_result(scan_json);

        if (analyze) {
            json catalogue = nullptr;
            if (with_catalogue) {
                catalogue = json::parse(read_file(argv[4]));
                const auto status = catalogue.at("metadata").at("status").get<std::string>();
                if ((status != "ready" && status != "unavailable") || !catalogue.at("records").is_array()) {
                    throw std::runtime_error("Invalid catalogue reference data");
                }
            }
            const ScanAnalysis analysis = analyze_scan(result, catalogue);
            std::cout << analysis_to_json(analysis).dump(2) << '\n';
            if (result.status == "failed") {
                std::cerr << "Scan failed: " << result.error << '\n';
                return 1;
            }
            for (const auto& device : analysis.devices) {
                if (device.state == DeviceState::Failed) {
                    std::cerr << device.ip << ": " << device.error << '\n';
                }
            }
            return 0;
        }

        std::cout << "Status: " << result.status << '\n'
                  << "Scan ID: " << result.scan_id << '\n'
                  << "Timestamp: " << result.timestamp << '\n'
                  << "Target network: " << result.target_network << '\n';

        if (result.status == "failed") {
            std::cerr << "Scan failed: " << result.error << '\n';
            return 1;
        }

        std::cout << "Devices found: " << result.discovered_devices.size() << '\n';
        for (const auto& device : result.discovered_devices) {
            std::cout << device.ip << " (" << device.mac << ") - "
                      << device.ports.size() << " open ports\n";
        }
    } catch (const std::exception& error) {
        std::cerr << "Could not load scan JSON from " << path << ": " << error.what() << '\n';
        return 2;
    }

    return 0;
}
