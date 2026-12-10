# Runs Nmap and converts its XML output into Paideia's scan JSON.

import argparse
import datetime
import ipaddress
import json
import subprocess
import sys
import uuid
import xml.etree.ElementTree as ET


def parse_nmap_xml(xml_output):
    """Extract IPv4 host and open-port observations from Nmap XML."""
    root = ET.fromstring(xml_output)
    if root.tag != 'nmaprun':
        raise ValueError("Expected an Nmap XML document.")

    finished = root.find('runstats/finished')
    if finished is None:
        raise ValueError("Nmap XML is missing the scan completion record.")
    if finished.get('exit') == 'error':
        raise ValueError(finished.get('errormsg') or "Nmap reported a scan failure in its XML.")

    discovered_devices = []
    for host_number, host in enumerate(root.findall('host'), start=1):
        status = host.find('status')
        host_state = status.get('state') if status is not None else None
        if host_state not in ('up', 'down', 'unknown', 'skipped'):
            print(f"Skipping Nmap host #{host_number}: missing or invalid host state.", file=sys.stderr)
            continue
        if host_state != 'up':
            continue

        ip_address = None
        mac_address = 'UNKNOWN'
        for address in host.findall('address'):
            addr_type = address.get('addrtype')
            if addr_type == 'ipv4':
                ip_address = address.get('addr')
            elif addr_type == 'mac':
                mac_address = address.get('addr') or 'UNKNOWN'

        try:
            ipaddress.IPv4Address(ip_address)
        except ValueError:
            print(f"Skipping Nmap host #{host_number}: missing or invalid IPv4 address.", file=sys.stderr)
            continue

        open_ports = []
        for port in host.findall('ports/port'):
            state = port.find('state')
            port_state = state.get('state') if state is not None else None
            if port_state != 'open':
                if port_state not in ('closed', 'filtered', 'unfiltered', 'open|filtered', 'closed|filtered'):
                    print(f"Skipping Nmap port record on {ip_address}: missing or invalid port state.", file=sys.stderr)
                continue

            try:
                port_id = int(port.get('portid', ''))
                if not 0 <= port_id <= 65535:
                    raise ValueError
            except ValueError:
                print(f"Skipping Nmap port record on {ip_address}: missing or invalid port number.", file=sys.stderr)
                continue

            service_node = port.find('service')
            service_name = 'UNKNOWN'
            banner = 'UNKNOWN'
            cpe_list = []
            service_method = None
            if service_node is not None:
                service_name = (service_node.get('name') or 'UNKNOWN').upper()
                product = service_node.get('product', '')
                version = service_node.get('version', '')
                extra_info = service_node.get('extrainfo', '')
                banner = ' '.join(filter(None, [product, version, extra_info])).strip() or 'UNKNOWN'
                for cpe in service_node.findall('cpe'):
                    if cpe.text and cpe.text.strip():
                        cpe_list.append(cpe.text.strip())
                service_method = service_node.get('method')

            port_info = {
                "port": port_id,
                "service": service_name,
                "banner": banner,
                "cpe": cpe_list,
            }
            if service_method in ('table', 'probed'):
                port_info["service_method"] = service_method

            open_ports.append(port_info)

        if not open_ports:
            continue

        discovered_devices.append({
            "ip": ip_address,
            "mac": mac_address,
            "open_ports": open_ports,
        })

    return discovered_devices


def run_network_scan(target_subnet):
    """Return scan JSON for an IPv4 target the caller has explicit permission to scan."""
    response_schema = {
        "scan_id": str(uuid.uuid4()),
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "target_network": target_subnet if isinstance(target_subnet, str) else "",
        "status": "failed",
        "error": None,
        "discovered_devices": [],
    }

    try:
        if not isinstance(target_subnet, str):
            raise ValueError
        if '/' in target_subnet:
            network = ipaddress.IPv4Network(target_subnet)
            if target_subnet != network.with_prefixlen:
                raise ValueError
        else:
            ipaddress.IPv4Address(target_subnet)
    except ValueError:
        response_schema["error"] = "Provide an IPv4 address or an IPv4 network in CIDR notation."
        return json.dumps(response_schema, indent=2)

    nmap_cmd = ["nmap", "-n", "-sS", "-sV", "--open",
                "-T4", "--max-retries", "3", "--host-timeout", "2m",
                "-p", "21,22,23,80,443,554,161,8000,8080,8443,37777,35000",
                "-oX", "-", target_subnet]

    try:
        print(f"Running nmap scan on {target_subnet}", file=sys.stderr)
        cmd_result = subprocess.run(nmap_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

        if cmd_result.returncode != 0:
            err_text = cmd_result.stderr.decode('utf-8', errors='replace').strip()
            if "requires root" in err_text.lower() or "privileges" in err_text.lower():
                err_text = "Nmap needs elevated privileges for this scan."
            response_schema["error"] = err_text or f"Nmap exited with code {cmd_result.returncode}."
        else:
            response_schema["discovered_devices"] = parse_nmap_xml(cmd_result.stdout)
            response_schema["status"] = "completed"
    except FileNotFoundError:
        response_schema["error"] = "Nmap was not found. Install it and make sure it is on PATH."
    except (OSError, subprocess.SubprocessError) as error:
        response_schema["error"] = f"Could not run Nmap: {error}"
    except ET.ParseError as error:
        response_schema["error"] = f"Could not parse Nmap XML: {error}"
    except ValueError as error:
        response_schema["error"] = str(error)

    return json.dumps(response_schema, indent=2)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Collect observations from an authorized local IPv4 target.")
    parser.add_argument("target_subnet", help="IPv4 address or network in CIDR notation")
    parser.add_argument("--authorized", action="store_true",
                        help="Confirm you have permission to scan the specified target")
    args = parser.parse_args()
    if not args.authorized:
        parser.error("--authorized is required to confirm permission for the specified target")

    result = run_network_scan(args.target_subnet)
    print(result)
    sys.exit(0 if json.loads(result)["status"] == "completed" else 1)
