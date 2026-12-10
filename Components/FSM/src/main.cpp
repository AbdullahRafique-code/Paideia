#include <JsonParser.hpp>

#include <exception>
#include <iostream>

int main(int argc, char* argv[]) {
    if (argc != 2) {
        std::cerr << "Usage: fsm_engine <scan.json>\n";
        return 2;
    }

    try {
        const json scan_json = json::parse(read_file(argv[1]));
        const ScanResult result = parse_scan_result(scan_json);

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
        std::cerr << "Could not load scan JSON from " << argv[1] << ": " << error.what() << '\n';
        return 2;
    }

    return 0;
}
