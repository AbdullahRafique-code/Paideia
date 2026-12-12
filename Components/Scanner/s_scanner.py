# Runs Nmap and converts its XML output into Paideia's scan JSON.

import argparse
import datetime
import ipaddress
import json
import os
import subprocess
import sys
import uuid
import xml.etree.ElementTree as ET


SCAN_TIMEOUT_SECONDS = 600
PRIVATE_LANS = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)


def validate_lan_target(target_subnet):
    """Require the entire requested target to be inside the configured LAN."""
    try:
        if not isinstance(target_subnet, str):
            raise ValueError
        target = ipaddress.IPv4Network(target_subnet)
        if '/' in target_subnet and target_subnet != target.with_prefixlen:
            raise ValueError
    except ValueError:
        raise ValueError("Provide an IPv4 address or an IPv4 network in CIDR notation.") from None

    boundary = os.environ.get("PAIDEIA_AUTHORIZED_LAN", "").strip()
    if not boundary:
        raise ValueError("Set PAIDEIA_AUTHORIZED_LAN to the explicitly approved LAN CIDR first.")
    try:
        lan = ipaddress.IPv4Network(boundary)
        if boundary != str(lan) or not any(lan.subnet_of(block) for block in PRIVATE_LANS):
            raise ValueError
    except ValueError:
        raise ValueError("PAIDEIA_AUTHORIZED_LAN must be a private IPv4 network in CIDR notation.") from None
    if not target.subnet_of(lan):
        raise ValueError(f"The entire target must be within the approved LAN ({lan}).")


def parse_nmap_xml(xml_output, warnings=None):
    """Extract IPv4 host and open-port observations from Nmap XML."""
    def warn(message):
        print(message, file=sys.stderr)
        if warnings is not None:
            warnings.append(message)

    root = ET.fromstring(xml_output)
    if root.tag != 'nmaprun':
        raise ValueError("Expected an Nmap XML document.")

    completions = root.findall('runstats/finished')
    if not completions:
        raise ValueError("Nmap XML is missing the scan completion record.")
    if len(completions) != 1:
        raise ValueError("Nmap XML has multiple scan completion records.")
    finished = completions[0]
    if finished.get('exit') == 'error':
        raise ValueError(finished.get('errormsg') or "Nmap reported a scan failure in its XML.")
    if finished.get('exit') != 'success':
        raise ValueError("Nmap XML has a missing or unrecognized completion status.")

    discovered_devices = []
    for host_number, host in enumerate(root.findall('host'), start=1):
        status = host.find('status')
        host_state = status.get('state') if status is not None else None
        if host_state not in ('up', 'down', 'unknown', 'skipped'):
            warn(f"Skipping Nmap host #{host_number}: missing or invalid host state.")
            continue
        if host.get('timedout') in ('true', '1'):
            warn(f"Nmap host #{host_number} timed out. Observations may be incomplete.")
        if host_state in ('unknown', 'skipped'):
            warn(f"Nmap host #{host_number} has state {host_state}.")
        if host_state != 'up':
            continue

        ip_address = None
        mac_address = 'UNKNOWN'
        mac_vendor = None
        for address in host.findall('address'):
            addr_type = address.get('addrtype')
            if addr_type == 'ipv4':
                ip_address = address.get('addr')
            elif addr_type == 'mac':
                mac_address = address.get('addr') or 'UNKNOWN'
                mac_vendor = address.get('vendor')

        try:
            ipaddress.IPv4Address(ip_address)
        except ValueError:
            warn(f"Skipping Nmap host #{host_number}: missing or invalid IPv4 address.")
            continue

        open_ports = []
        for port in host.findall('ports/port'):
            state = port.find('state')
            port_state = state.get('state') if state is not None else None
            if port_state != 'open':
                if port_state not in ('closed', 'filtered', 'unfiltered', 'open|filtered', 'closed|filtered'):
                    warn(f"Skipping Nmap port record on {ip_address}: missing or invalid port state.")
                continue

            try:
                port_id = int(port.get('portid', ''))
                if not 0 <= port_id <= 65535:
                    raise ValueError
            except ValueError:
                warn(f"Skipping Nmap port record on {ip_address}: missing or invalid port number.")
                continue

            port_info = {
                "port": port_id,
                "service": "UNKNOWN",
                "banner": "UNKNOWN",
                "cpe": [],
            }
            if port.get('protocol'):
                port_info["protocol"] = port.get('protocol')

            service_node = port.find('service')
            if service_node is not None:
                port_info["service"] = (service_node.get('name') or 'UNKNOWN').upper()
                product = service_node.get('product', '')
                version = service_node.get('version', '')
                extra_info = service_node.get('extrainfo', '')
                port_info["banner"] = ' '.join(filter(None, [product, version, extra_info])).strip() or 'UNKNOWN'
                if product:
                    port_info["product"] = product
                if version:
                    port_info["service_version"] = version
                if service_node.get('devicetype'):
                    port_info["device_type_hint"] = service_node.get('devicetype')
                if service_node.get('tunnel'):
                    port_info["tunnel"] = service_node.get('tunnel')
                for cpe in service_node.findall('cpe'):
                    if cpe.text and cpe.text.strip():
                        port_info["cpe"].append(cpe.text.strip())
                service_method = service_node.get('method')
                if service_method in ('table', 'probed'):
                    port_info["service_method"] = service_method
                elif service_method:
                    warn(f"Ignoring invalid service method on {ip_address} port {port_id}.")
                confidence = service_node.get('conf')
                if confidence is not None:
                    try:
                        value = int(confidence)
                        if not 0 <= value <= 10:
                            raise ValueError
                        port_info["service_confidence"] = value
                    except ValueError:
                        warn(f"Ignoring invalid service confidence on {ip_address} port {port_id}.")

            open_ports.append(port_info)

        device = {
            "ip": ip_address,
            "mac": mac_address,
            "open_ports": open_ports,
        }
        if mac_vendor:
            device["mac_vendor"] = mac_vendor
        discovered_devices.append(device)

    # Filtered XML can omit hosts. A count cannot recover their addresses.
    hosts = root.find('runstats/hosts')
    if hosts is None:
        warn("Nmap XML has no host count. The reported hosts cannot be cross-checked.")
    else:
        try:
            up = int(hosts.get('up', ''))
            if up < 0:
                raise ValueError
            if up != len(discovered_devices):
                warn(f"Nmap counted {up} hosts up but provided {len(discovered_devices)} usable host records. "
                     "Output filtering or invalid records may explain the difference.")
        except ValueError:
            warn("Nmap reported an invalid count of hosts up.")

    return discovered_devices


def run_network_scan(target_subnet):
    """Return scan JSON for an IPv4 target the caller has explicit permission to scan."""
    response_schema = {
        "scan_id": str(uuid.uuid4()),
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "target_network": target_subnet if isinstance(target_subnet, str) else "",
        "status": "failed",
        "error": None,
        "observation_status": "unavailable",
        "warnings": [],
        "discovered_devices": [],
    }

    try:
        validate_lan_target(target_subnet)
    except ValueError as error:
        response_schema["error"] = str(error)
        return json.dumps(response_schema, indent=2)

    # Filter ports in the parser. Nmap's --open can hide reachable hosts.
    nmap_cmd = ["nmap", "-n", "-sS", "-sV",
                "-T4", "--max-retries", "3", "--host-timeout", "2m",
                "-p", "21,22,23,80,443,554,161,8000,8080,8443,37777,35000",
                "-oX", "-", target_subnet]

    try:
        print(f"Running nmap scan on {target_subnet}", file=sys.stderr)
        cmd_result = subprocess.run(nmap_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    timeout=SCAN_TIMEOUT_SECONDS)
        err_text = cmd_result.stderr.decode('utf-8', errors='replace').strip()

        if cmd_result.returncode != 0:
            if "requires root" in err_text.lower() or "privileges" in err_text.lower():
                response_schema["warnings"].append(err_text)
                err_text = "Nmap needs elevated privileges for this scan."
            response_schema["error"] = err_text or f"Nmap exited with code {cmd_result.returncode}."
        else:
            warnings = response_schema["warnings"]
            if err_text:
                warnings.extend(err_text.splitlines())
            response_schema["discovered_devices"] = parse_nmap_xml(cmd_result.stdout, warnings)
            response_schema["status"] = "completed"
            response_schema["observation_status"] = "incomplete" if warnings else "reported"
    except subprocess.TimeoutExpired as error:
        response_schema["error"] = f"Nmap timed out after {SCAN_TIMEOUT_SECONDS} seconds. The scan did not finish."
        if error.stderr:
            response_schema["warnings"].extend(error.stderr.decode('utf-8', errors='replace').splitlines())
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
