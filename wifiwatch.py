from scapy.all import sniff, Dot11, Dot11Beacon, Dot11ProbeResp, Dot11Elt, RadioTap, Dot11AssoResp, Dot11ReassoResp

import argparse
import csv
import json
import re
import shutil
import subprocess
import sys
# Store discovered access points
access_points = {}
# Store discovered wireless clients
clients = {}
security_audits = {}
# Optional user-defined trusted access point baseline
KNOWN_GOOD_BASELINE = []
BASELINE_LOADED = False
alerted_access_points = set()
alerted_rogue_candidates = set()
# Counters that distinguish "no frames arrived" from
# "frames arrived but were not raw 802.11 (Dot11) frames".
CAPTURE_STATS = {"total": 0, "dot11": 0, "beacon_probe": 0}
def load_baseline(filename):
    global KNOWN_GOOD_BASELINE, BASELINE_LOADED

    KNOWN_GOOD_BASELINE = []
    BASELINE_LOADED = False

    try:
        with open(filename, "r", encoding="utf-8") as file:
            data = json.load(file)

        if not isinstance(data, list):
            raise ValueError("Baseline must contain a JSON list.")

        validated_entries = []

        for entry in data:
            if not isinstance(entry, dict):
                raise ValueError("Each baseline entry must be an object.")

            ssid = entry.get("SSID")
            bssid = entry.get("BSSID")
            security = entry.get("security")

            if not all(
                isinstance(value, str) and value.strip()
                for value in (ssid, bssid, security)
            ):
                raise ValueError(
                    "Each entry requires SSID, BSSID and security."
                )

            bssid = bssid.strip().lower()

            parts = bssid.split(":")
            if len(parts) != 6 or any(
                len(part) != 2
                or any(char not in "0123456789abcdef" for char in part)
                for part in parts
            ):
                raise ValueError(f"Invalid BSSID: {bssid}")

            validated_entries.append({
                "SSID": ssid.strip(),
                "BSSID": bssid,
                "security": security.strip()
            })

        KNOWN_GOOD_BASELINE = validated_entries
        BASELINE_LOADED = True

        print(
            f"[WiFiWatch] Loaded {len(KNOWN_GOOD_BASELINE)} "
            "trusted access point(s)."
        )
        return True

    except (OSError, json.JSONDecodeError, ValueError) as error:
        print(f"[WiFiWatch] Baseline error: {error}")
        return False

def discover_access_point(packet):

    # Check whether the packet contains a Wi-Fi beacon or probe response
    if not (packet.haslayer(Dot11Beacon) or packet.haslayer(Dot11ProbeResp)):
        return None, False

    # Get the access point MAC address
    bssid = packet[Dot11].addr3

    if not bssid:
        return None, False

    # Read the Wi-Fi network name (SSID)
    ssid = "<Hidden>"

    element = packet.getlayer(Dot11Elt)

    while element:
        if element.ID == 0:
            ssid = element.info.decode(errors="replace")
            if not ssid:
                ssid = "<Hidden>"
            break

        element = element.payload.getlayer(Dot11Elt)

    # Read the Wi-Fi channel
    channel = "Unknown"

    element = packet.getlayer(Dot11Elt)

    while element:
        if element.ID == 3 and len(element.info) >= 1:
            channel = element.info[0]
            break

        element = element.payload.getlayer(Dot11Elt)

    # Read signal strength
    signal = "Unknown"

    if packet.haslayer(RadioTap):
        try:
            signal = packet[RadioTap].dBm_AntSignal
        except AttributeError:
            pass

    # Save or update the access point, deduplicated by BSSID and
    # keeping the strongest signal seen for that BSSID.
    is_new = bssid not in access_points
    if is_new:
        access_points[bssid] = {
            "SSID": ssid,
            "Channel": channel,
            "Signal": signal
        }
    else:
        old_ap = access_points[bssid]
        old_signal = old_ap.get("Signal", "Unknown")

        # Update hidden SSID when a visible SSID is received
        if ssid != "<Hidden>":
            old_ap["SSID"] = ssid

        # Update signal and channel when a stronger signal is received
        if isinstance(signal, int) and (
            not isinstance(old_signal, int) or signal > old_signal
        ):
            old_ap["Signal"] = signal

        if channel != "Unknown":
            old_ap["Channel"] = channel

    return bssid, is_new

def record_client(client_mac, event, bssid=None):

    if not client_mac:
        return

    client_mac = client_mac.lower()

    # Ignore broadcast and multicast addresses
    try:
        first_octet = int(client_mac.split(":")[0], 16)
        if first_octet & 1:
            return
    except (ValueError, IndexError):
        return

    # Create a record for a newly discovered client
    is_new_client = client_mac not in clients
    if is_new_client:
        clients[client_mac] = {
            "probe_requests": 0,
            "association_requests": 0,
            "data_frames": 0,
            "events": set(),
            "access_points": set(),
            "observed_bssids": set(),
            "associated_bssids": set(),
            "association_candidates": set()
        }

    client = clients[client_mac]

    # Count observed activity
    if event == "probe":
        client["probe_requests"] += 1

    elif event == "association":
        client["association_requests"] += 1

    elif event == "data":
        client["data_frames"] += 1

    # Remember activity type
    client["events"].add(event)

    # Remember the access point

    if bssid and bssid.lower() != client_mac:

        bssid = bssid.lower()

        if bssid not in client["access_points"]:
            client["access_points"].add(bssid)

        if event == "association":
            client["association_candidates"].add(bssid)

        elif event == "data":
            client["observed_bssids"].add(bssid)

        elif event == "association_confirmed":
            client["associated_bssids"].add(bssid)

    # One line when a client is first seen; the organised client
    # table is printed in the final report, not per frame.
    if is_new_client:
        if bssid and bssid.lower() != client_mac:
            print(f"[Client] {client_mac} -> {bssid.lower()} ({event})")
        else:
            print(f"[Client] {client_mac} ({event})")

def discover_client(packet):

    if not packet.haslayer(Dot11):
        return

    dot11 = packet[Dot11]

    # 1. Probe Request
    # Management frame subtype = 4
    if dot11.type == 0 and dot11.subtype == 4:

        record_client(
            client_mac=dot11.addr2,
            event="probe"
        )

    # 2. Association Request or Reassociation Request
    # Subtype 0 = Association Request
    # Subtype 2 = Reassociation Request
    elif dot11.type == 0 and dot11.subtype in (0, 2):

        record_client(
            client_mac=dot11.addr2,
            event="association",
            bssid=dot11.addr1
        )

    # 3. Association Response or Reassociation Response
    # Subtype 1 = Association Response
    # Subtype 3 = Reassociation Response
    elif dot11.type == 0 and dot11.subtype in (1, 3):

        if dot11.subtype == 1:
            response = packet.getlayer(Dot11AssoResp)
        else:
            response = packet.getlayer(Dot11ReassoResp)

        if response and getattr(response, "status", None) == 0:

            record_client(
                client_mac=dot11.addr1,
                event="association_confirmed",
                bssid=dot11.addr2
            )


    # 4. Data Frames
    elif dot11.type == 2:

        frame_control = int(dot11.FCfield)

        to_ds = frame_control & 0x01
        from_ds = frame_control & 0x02

        # Client sending data to an access point
        if to_ds and not from_ds:

            record_client(
                client_mac=dot11.addr2,
                event="data",
                bssid=dot11.addr1
            )

        # Access point sending data to a client
        elif from_ds and not to_ds:

            record_client(
                client_mac=dot11.addr1,
                event="data",
                bssid=dot11.addr2
            )

def decode_suites(data, count, offset):
    """Read cipher or authentication suite selectors."""
    suites = {
        0: "Use group cipher",
        1: "WEP-40",
        2: "TKIP",
        4: "CCMP",
        5: "WEP-104",
        8: "GCMP",
        9: "GCMP-256",
        10: "CCMP-256"
    }

    result = []

    for _ in range(count):
        if offset + 4 > len(data):
            break

        suite = data[offset:offset + 4]
        result.append(suites.get(suite[3], f"Unknown ({suite.hex()})"))
        offset += 4

    return result, offset


def parse_security_info(info, wpa=False):

    """Parse the cipher and authentication suites in RSN or WPA information."""
    if wpa:
        # Skip WPA vendor identifier: 00:50:F2:01
        info = info[4:]

    if len(info) < 8:
        return [], [], []

    offset = 2  # Skip version
    group_cipher = info[offset:offset + 4]
    offset += 4

    group_name = {
        1: "WEP-40",
        2: "TKIP",
        4: "CCMP",
        5: "WEP-104",
        8: "GCMP",
        9: "GCMP-256",
        10: "CCMP-256"
    }.get(group_cipher[3], "Unknown")

    if offset + 2 > len(info):
        return [group_name], [], []

    pairwise_count = int.from_bytes(info[offset:offset + 2], "little")
    offset += 2

    pairwise, offset = decode_suites(info, pairwise_count, offset)

    if offset + 2 > len(info):
        return [group_name], pairwise, []

    akm_count = int.from_bytes(info[offset:offset + 2], "little")
    offset += 2

    akm_names = {
        1: "802.1X",
        2: "PSK",
        8: "SAE",
        18: "OWE"
    }

    authentication = []

    for _ in range(akm_count):
        if offset + 4 > len(info):
            break

        suite = info[offset:offset + 4]
        authentication.append(
            akm_names.get(suite[3], f"Unknown ({suite.hex()})")
        )
        offset += 4

    return [group_name], pairwise, authentication

def parse_pmf_capabilities(info):
    """Extract PMF capabilities from an RSN information element."""

    offset = 2 + 4

    if offset + 2 > len(info):
        return False, False

    pairwise_count = int.from_bytes(info[offset:offset+2], "little")
    offset += 2

    if pairwise_count > (len(info) - offset) // 4:
        return False, False

    offset += pairwise_count * 4

    if offset + 2 > len(info):
        return False, False

    akm_count = int.from_bytes(info[offset:offset+2], "little")
    offset += 2

    if akm_count > (len(info) - offset) // 4:
        return False, False

    offset += akm_count * 4

    if offset + 2 > len(info):
        return False, False

    capabilities = int.from_bytes(info[offset:offset+2], "little")

    pmf_capable = bool(capabilities & 0x0040)
    pmf_required = bool(capabilities & 0x0080)

    return pmf_capable, pmf_required


def audit_security(packet):

    """Passively audit the security information in an access point beacon."""

    if not (packet.haslayer(Dot11Beacon) or packet.haslayer(Dot11ProbeResp)):
        return

    dot11 = packet.getlayer(Dot11)
    beacon = packet.getlayer(Dot11Beacon) or packet.getlayer(Dot11ProbeResp)
    bssid = dot11.addr2

    if not bssid:
        return

    privacy_enabled = bool(int(beacon.cap) & 0x10)

    rsn_found = False
    wpa_found = False
    wps_found = False
    pmf_capable = False
    pmf_required = False

    group_ciphers = []
    pairwise_ciphers = []
    authentication = []

    element = packet.getlayer(Dot11Elt)

    while isinstance(element, Dot11Elt):

        # RSN information element: ID 48
        if element.ID == 48:
            rsn_found = True
            pmf_capable, pmf_required = parse_pmf_capabilities(
            bytes(element.info)
            )

            group, pairwise, auth = parse_security_info(
                bytes(element.info)
            )

            group_ciphers.extend(group)
            pairwise_ciphers.extend(pairwise)
            authentication.extend(auth)

        # Vendor-specific information element: ID 221
        elif element.ID == 221:
            info = bytes(element.info)

            # WPA vendor information: 00:50:F2:01
            if info.startswith(b"\x00\x50\xf2\x01"):
                wpa_found = True

                group, pairwise, auth = parse_security_info(
                    info, wpa=True
                )

                group_ciphers.extend(group)
                pairwise_ciphers.extend(pairwise)
                authentication.extend(auth)

            # WPS vendor information: 00:50:F2:04
            elif info.startswith(b"\x00\x50\xf2\x04"):
                wps_found = True

        next_element = element.payload

        if not isinstance(next_element, Dot11Elt):
            break

        element = next_element

    # Classify the network
    if rsn_found and "OWE" in authentication:
        security = "Enhanced Open (OWE)"

    elif rsn_found and "SAE" in authentication and "PSK" in authentication:
        security = "WPA2/WPA3 transition"

    elif rsn_found and "SAE" in authentication:
        if pmf_capable and pmf_required:
            security = "WPA3-Personal"
        else:
            security = "SAE (PMF requirements not met)"

    elif rsn_found:
        security = "WPA2"

    elif wpa_found:
        security = "WPA"

    elif privacy_enabled:
        security = "WEP"

    else:
        security = "Open"

    all_ciphers = group_ciphers + pairwise_ciphers
    tkip_detected = "TKIP" in all_ciphers
    wpa_tkip_warning = security == "WPA" and tkip_detected

    security_audits[bssid] = {
        "security": security,
        "group_ciphers": sorted(set(group_ciphers)),
        "pairwise_ciphers": sorted(set(pairwise_ciphers)),
        "authentication": sorted(set(authentication)),
        "wps": wps_found,
        "tkip": tkip_detected,
        "wpa_tkip_warning": wpa_tkip_warning
    }

def canonical_security(security):
    """Normalise encryption labels so baseline comparison is fair.

    Live capture may report "WPA3-Personal" while a baseline (or a CSV
    import) says "WPA3"; those are the same encryption for rogue
    detection and must not be flagged as a mismatch.
    """
    if not security:
        return "Unknown"
    label = str(security).strip()
    aliases = {
        "WPA3-Personal": "WPA3",
        "WPA3-SAE": "WPA3",
        "SAE (PMF requirements not met)": "WPA3",
        "WPA2-PSK": "WPA2",
        "WPA2/WPA3": "WPA2/WPA3 transition",
        "Enhanced Open (OWE)": "OWE",
    }
    return aliases.get(label, label)


def audit_flags(audit):
    """Return the audit flags for one access point, per the requirements."""
    if not audit:
        return ["Unknown"]
    flags = []
    security = audit.get("security", "Unknown")
    if security == "Open":
        flags.append("OPEN")
    elif security == "WEP":
        flags.append("WEP")
    if audit.get("tkip"):
        flags.append("WPA-TKIP" if security == "WPA" else "TKIP")
    if audit.get("wps") is True:
        flags.append("WPS")
    return flags or ["-"]


def detect_rogue_access_points():

    if not BASELINE_LOADED or not KNOWN_GOOD_BASELINE:
        return None

    rogue_candidates = []

    for bssid, ap_details in access_points.items():

        ssid = ap_details.get("SSID", "")
        observed_bssid = bssid.lower()

        observed_security = security_audits.get(
            bssid, {}
        ).get("security", "Unknown")

        trusted_entries = [
            entry for entry in KNOWN_GOOD_BASELINE
            if entry["SSID"] == ssid
        ]

        if not trusted_entries:
            continue

        expected_pairs = {
            (
                entry["BSSID"].lower(),
                canonical_security(entry["security"])
            )
            for entry in trusted_entries
        }

        expected_bssids = {
            entry["BSSID"].lower()
            for entry in trusted_entries
        }

        expected_security = {
            canonical_security(entry["security"])
            for entry in trusted_entries
        }

        reasons = []

        if observed_bssid not in expected_bssids:
            reasons.append("BSSID differs from trusted baseline")

        if observed_security != "Unknown":
            if canonical_security(observed_security) not in expected_security:
                reasons.append(
                    "Encryption differs from trusted baseline"
                )
            elif (observed_bssid,
                  canonical_security(observed_security)) not in expected_pairs:
                reasons.append(
                    "BSSID and security combination differs "
                    "from trusted baseline"
                )

        if reasons:
            rogue_candidates.append({
                "SSID": ssid,
                "BSSID": bssid,
                "security": observed_security,
                "reasons": reasons
            })

    return rogue_candidates

def load_airodump_csv(csv_file):
    """Load AP and client information from an airodump-ng CSV file."""

    print("\nLoading CSV file:", csv_file)

    with open(csv_file, "r", newline="", encoding="utf-8-sig") as file:
        rows = list(csv.reader(file))

    section = None
    ap_header = []
    client_header = []

    for row in rows:
        row = [value.strip() for value in row]

        # Identify the access point table
        if row and row[0] == "BSSID" and "ESSID" in row:
            ap_header = row
            section = "access_points"
            continue

        # Identify the wireless client table
        if row and row[0] == "Station MAC":
            client_header = row
            section = "clients"
            continue

        if not row or not any(row):
            continue

        # Process access points
        if section == "access_points" and ap_header:

            details = dict(zip(ap_header, row))

            bssid = details.get("BSSID", "").lower()

            if not bssid:
                continue

            ssid = details.get("ESSID", "") or "<Hidden>"

            channel = details.get("channel", "Unknown")
            try:
                channel = int(channel)
            except (ValueError, TypeError):
                pass

            signal = details.get("Power", "Unknown")
            try:
                signal = int(signal)
            except (ValueError, TypeError):
                pass

            access_points[bssid] = {
                "SSID": ssid,
                "Channel": channel,
                "Signal": signal
            }

            privacy = details.get("Privacy", "").upper()
            cipher_text = details.get("Cipher", "").upper()
            auth_text = details.get("Authentication", "").upper()

            # Determine the security type from CSV fields
            if "SAE" in auth_text and "PSK" in auth_text:
                security = "WPA2/WPA3 transition"
            elif "SAE" in auth_text or "WPA3" in privacy:
                security = "WPA3"
            elif "WPA2" in privacy:
                security = "WPA2"
            elif "WPA" in privacy:
                security = "WPA"
            elif "WEP" in privacy:
                security = "WEP"
            else:
                security = "Open"

            ciphers = [
                item for item in cipher_text.split()
                if item not in ("", "NONE")
            ]

            authentication = [
                item for item in auth_text.split()
                if item not in ("", "NONE")
            ]

            security_audits[bssid] = {
                "security": security,
                "group_ciphers": [],
                "pairwise_ciphers": ciphers,
                "authentication": authentication,
                "wps": None,
                "tkip": "TKIP" in cipher_text
            }

        # Process wireless clients
        elif section == "clients" and client_header:

            details = dict(zip(client_header, row))

            client_mac = details.get("Station MAC", "").lower()

            if not client_mac:
                continue

            bssid = details.get("BSSID", "").lower()

            # Ignore unassociated-client markers
            if bssid in ("", "(not associated)", "not associated"):
                bssid = None

            packets = details.get("# packets", "0")

            try:
                packets = int(packets)
            except (ValueError, TypeError):
                packets = 0

            if client_mac not in clients:

                clients[client_mac] = {
                    "probe_requests": 0,
                    "association_requests": 0,
                    "data_frames": 0,
                    "events": {"csv"},
                    "access_points": set(),
                    "observed_bssids": set(),
                    "association_candidates": set(),
                    "associated_bssids": set(),
                    "csv_reported_bssids": set(),
                    "csv_packets": packets
                }

            else:
                client = clients[client_mac]

                client.setdefault("observed_bssids", set())
                client.setdefault("association_candidates", set())
                client.setdefault("associated_bssids", set())
                client.setdefault("csv_reported_bssids", set())
                client.setdefault("access_points", set())
                client.setdefault("csv_packets", 0)

                client["csv_packets"] += packets

            # Store CSV-reported AP relationships separately
            if bssid:
                clients[client_mac]["access_points"].add(bssid)

                clients[client_mac]["csv_reported_bssids"].add(bssid)

    print("CSV import completed.")
    print("Access points loaded:", len(access_points))
    print("Clients loaded:", len(clients))

def analyze_channels():

    channel_counts = {}

    # Count access points on each channel
    for bssid, details in access_points.items():

        channel = details.get("channel", details.get("Channel", "Unknown"))

        try:
            channel = int(channel)
        except (ValueError, TypeError):
            channel = "Unknown"

        if channel == "Unknown":
            continue

        channel_counts[channel] = channel_counts.get(channel, 0) + 1

    # Sort channels numerically
    sorted_channels = dict(sorted(channel_counts.items()))

    # Identify congestion
    congested_channels = []

    for channel, count in sorted_channels.items():

        if count >= 3:
            congested_channels.append({
                "channel": channel,
                "access_points": count,
                "status": "High congestion"
            })

        elif count == 2:
            congested_channels.append({
                "channel": channel,
                "access_points": count,
                "status": "Moderate congestion"
            })

    # Identify potentially overlapping 2.4 GHz channels
    channels_24ghz = [
        channel for channel in sorted_channels
        if 1 <= channel <= 14
    ]

    overlapping_channels = []

    for i, channel1 in enumerate(channels_24ghz):

        for channel2 in channels_24ghz[i + 1:]:

            # Channels within four channel numbers may overlap
            if abs(channel1 - channel2) <= 4:

                overlapping_channels.append({
                    "channel_1": channel1,
                    "channel_2": channel2,
                    "aps_on_channel_1": sorted_channels[channel1],
                    "aps_on_channel_2": sorted_channels[channel2]
                })

    return {
        "channel_counts": sorted_channels,
        "congested_channels": congested_channels,
        "overlapping_channels": overlapping_channels
    }


def build_report_data():

    rogue_candidates = detect_rogue_access_points()
    channel_analysis = analyze_channels()

    # Sort access points by strongest signal first
    sorted_aps = sorted(
        access_points.items(),
        key=lambda item: (
            isinstance(item[1]["Signal"], int),
            item[1]["Signal"] if isinstance(item[1]["Signal"], int) else -999
        ),
        reverse=True
    )

    ap_report = []

    for bssid, details in sorted_aps:
        audit = security_audits.get(bssid, {})
        ap_report.append({
            "BSSID": bssid,
            "SSID": details["SSID"],
            "Channel": details["Channel"],
            "Signal": details["Signal"],
            "security": audit.get("security", "Unknown"),
            "flags": audit_flags(audit)
        })

    client_report = []

    for mac, details in clients.items():
        client_report.append({
            "MAC": mac,
            "probe_requests": details["probe_requests"],
            "association_requests": details["association_requests"],
            "data_frames": details["data_frames"],
            "csv_packets": details.get("csv_packets"),
            "access_points": sorted(details["access_points"]),
            "observed_bssids": sorted(details.get("observed_bssids", set())),
            "csv_reported_bssids": sorted(
                details.get("csv_reported_bssids", set())
            ),
            "associated_bssids": sorted(details["associated_bssids"]),
            "association_candidates": sorted(
                details["association_candidates"]
            ),
            "events": sorted(details["events"])
        })

    # Prepare security information for JSON
    security_report = {}

    for bssid, details in security_audits.items():
        security_report[bssid] = {
            "security": details["security"],
            "group_ciphers": details["group_ciphers"],
            "pairwise_ciphers": details["pairwise_ciphers"],
            "authentication": details["authentication"],
            "wps": details["wps"],
            "tkip": details["tkip"]
        }

    open_count = sum(
        1 for item in security_audits.values()
        if item["security"] == "Open"
    )

    wep_count = sum(
        1 for item in security_audits.values()
        if item["security"] == "WEP"
    )

    wpa2_count = sum(
        1 for item in security_audits.values()
        if item["security"] in ("WPA2", "WPA2/WPA3 transition")
    )

    wpa3_count = sum(
        1 for item in security_audits.values()
        if item["security"] in (
           "WPA3",
           "WPA3-Personal",
           "WPA2/WPA3 transition")
    )

    tkip_count = sum(
        1 for item in security_audits.values()
        if item["tkip"]
    )

    wps_count = sum(
        1 for item in security_audits.values()
        if item["wps"] is True
    )

    summary = {
        "total_access_points": len(access_points),
        "total_clients": len(clients),
        "audited_access_points": len(security_audits),
        "open_networks": open_count,
        "wep_networks": wep_count,
        "wpa2_networks": wpa2_count,
        "wpa3_networks": wpa3_count,
        "networks_using_tkip": tkip_count,
        "networks_with_wps_detected": wps_count,
        "total_rogue_candidates": len(rogue_candidates or [])
    }

    return {
    "access_points": ap_report,
    "clients": client_report,
    "security_audits": security_report,
    "baseline_loaded": BASELINE_LOADED,
    "rogue_candidates": rogue_candidates or [],
    "channel_analysis": channel_analysis,
    "summary": summary
}

def _signal_text(signal):
    return f"{signal} dBm" if isinstance(signal, int) else "Unknown"


def format_report(report_data):
    """
    Build the organised report once, as text.

    The exact same text is printed on the terminal and saved to the
    TXT report file, as the requirements ask for.
    """
    summary = report_data["summary"]
    lines = []
    add = lines.append

    add("=" * 72)
    add("WiFiWatch Report")
    add("=" * 72)
    add(f"Access points: {summary['total_access_points']}   "
        f"Clients: {summary['total_clients']}   "
        f"Audited: {summary['audited_access_points']}")
    if report_data.get("baseline_loaded"):
        add(f"Rogue candidates: {summary['total_rogue_candidates']}")
    else:
        add("Rogue candidates: baseline not loaded, detection unavailable")

    # --- Access points, deduplicated by BSSID, sorted by signal ---
    add("")
    add("-" * 72)
    add("Access Points (sorted by signal strength)")
    add("-" * 72)
    if report_data["access_points"]:
        add(f"{'SSID':<24} {'BSSID':<17} {'CH':>3} {'Signal':>8}  "
            f"{'Encryption':<22} Flags")
        add(f"{'-' * 24} {'-' * 17} {'-' * 3} {'-' * 8}  "
            f"{'-' * 22} {'-' * 12}")
        for ap in report_data["access_points"]:
            ssid = str(ap["SSID"])[:24]
            add(f"{ssid:<24} {ap['BSSID']:<17} {str(ap['Channel']):>3} "
                f"{_signal_text(ap['Signal']):>8}  "
                f"{ap.get('security', 'Unknown'):<22} "
                f"{', '.join(ap.get('flags', ['-']))}")
    else:
        add("No access points discovered.")

    # --- Clients mapped to the BSSID they communicate with ---
    add("")
    add("-" * 72)
    add("Clients")
    add("-" * 72)
    if report_data["clients"]:
        show_csv = any(c.get("csv_packets") is not None
                       for c in report_data["clients"])
        header = (f"{'Client MAC':<17} {'BSSID(s)':<35} "
                  f"{'Probes':>6} {'Data':>6} {'Assoc.':>6}")
        if show_csv:
            header += f" {'CSV pkts':>8}"
        add(header)
        add(f"{'-' * 17} {'-' * 35} {'-' * 6} {'-' * 6} {'-' * 6}"
            + (f" {'-' * 8}" if show_csv else ""))
        for client in report_data["clients"]:
            bssids = (client.get("associated_bssids")
                      or client.get("access_points") or [])
            bssid_text = ", ".join(bssids) if bssids else "-"
            row = (f"{client['MAC']:<17} {bssid_text:<35} "
                   f"{client['probe_requests']:>6} "
                   f"{client['data_frames']:>6} "
                   f"{client['association_requests']:>6}")
            if show_csv:
                csv_packets = client.get("csv_packets")
                row += f" {csv_packets if csv_packets is not None else '-':>8}"
            add(row)
        add("BSSID(s) shows confirmed associations first, otherwise the")
        add("access point(s) the client was observed communicating with.")
        add("'-' means the client was only seen probing, not associated.")
    else:
        add("No clients discovered.")

    # --- Encryption audit ---
    add("")
    add("-" * 72)
    add("Encryption Audit")
    add("-" * 72)
    add(f"Open networks:          {summary['open_networks']}")
    add(f"WEP networks:           {summary['wep_networks']}")
    add(f"WPA2 networks:          {summary['wpa2_networks']}")
    add(f"WPA3 networks:          {summary['wpa3_networks']}")
    add(f"Networks using TKIP:    {summary['networks_using_tkip']}")
    add(f"Networks with WPS:      {summary['networks_with_wps_detected']}")
    flagged = [ap for ap in report_data["access_points"]
               if ap.get("flags") and ap["flags"] != ["-"]]
    if flagged:
        add("")
        add("Flagged access points:")
        for ap in flagged:
            add(f"  {ap['SSID']} ({ap['BSSID']}) - "
                f"{ap.get('security', 'Unknown')}: "
                f"{', '.join(ap['flags'])}")
    else:
        add("No open, WEP, TKIP or WPS access points flagged.")
    if any(audit.get("wps") is None
           for audit in report_data["security_audits"].values()):
        add("Note: WPS status is not available from CSV input.")

    # --- Rogue access points ---
    add("")
    add("-" * 72)
    add("Rogue Access Point Candidates")
    add("-" * 72)
    if not report_data.get("baseline_loaded"):
        add("Baseline not loaded; rogue detection unavailable.")
    elif report_data["rogue_candidates"]:
        for ap in report_data["rogue_candidates"]:
            add(f"  {ap['SSID']} ({ap['BSSID']}) - {ap['security']}")
            for reason in ap["reasons"]:
                add(f"      Reason: {reason}")
    else:
        add("No rogue access point candidates detected.")

    # --- Channel analysis (stretch) ---
    channel_data = report_data["channel_analysis"]
    add("")
    add("-" * 72)
    add("Channel Analysis")
    add("-" * 72)
    if channel_data["channel_counts"]:
        for channel, count in channel_data["channel_counts"].items():
            add(f"  Channel {channel}: {count} access point(s)")
        if channel_data["congested_channels"]:
            add("  Congested channels:")
            for item in channel_data["congested_channels"]:
                add(f"    Channel {item['channel']}: "
                    f"{item['access_points']} APs - {item['status']}")
        if channel_data["overlapping_channels"]:
            add("  Potentially overlapping 2.4 GHz channels:")
            for item in channel_data["overlapping_channels"]:
                add(f"    Channel {item['channel_1']} and "
                    f"Channel {item['channel_2']} may overlap.")
    else:
        add("No channel information available.")

    add("")
    add("=" * 72)
    return "\n".join(lines) + "\n"


def write_json_report(filename, report_data):

    with open(filename, "w", encoding="utf-8") as file:
        json.dump(report_data, file, indent=4)

    print("JSON report saved:", filename)


def write_txt_report(filename, report_data):
    """Save the same organised report that is shown on the terminal."""
    with open(filename, "w", encoding="utf-8") as file:
        file.write(format_report(report_data))
    print("TXT report saved:", filename)

def alert_new_access_point(bssid):

    details = access_points.get(bssid)

    if not details or bssid in alerted_access_points:
        return

    alerted_access_points.add(bssid)

    ssid = details.get("SSID", "<Hidden>")
    channel = details.get("Channel", "Unknown")
    security = security_audits.get(bssid, {}).get("security", "Unknown")
    signal = details.get("Signal", "Unknown")

    print("\n" + "!" * 45)
    print("[NEW ACCESS POINT DETECTED]")
    print(f"SSID:     {ssid}")
    print(f"BSSID:    {bssid}")
    print(f"Channel:  {channel}")
    print(f"Security: {security}")
    print(f"Signal:   {signal}")
    print("!" * 45)

    # Rogue detection requires a loaded baseline.
    if not BASELINE_LOADED or not KNOWN_GOOD_BASELINE:
        return

    rogue_candidates = detect_rogue_access_points()

    for ap in rogue_candidates or []:

        if ap["BSSID"] != bssid:
            continue

        if bssid in alerted_rogue_candidates:
            continue

        alerted_rogue_candidates.add(bssid)

        print("\n" + "!" * 45)
        print("[ROGUE ACCESS POINT CANDIDATE]")
        print(f"SSID: {ap['SSID']}")
        print(f"BSSID: {ap['BSSID']}")

        for reason in ap["reasons"]:
            print("Reason:", reason)

        print("!" * 45 + "\n")

def process_packet(packet, watch=False):
    """Handle one captured frame. Passive only: nothing is transmitted."""
    CAPTURE_STATS["total"] += 1
    if packet.haslayer(Dot11):
        CAPTURE_STATS["dot11"] += 1
    if packet.haslayer(Dot11Beacon) or packet.haslayer(Dot11ProbeResp):
        CAPTURE_STATS["beacon_probe"] += 1

    bssid, is_new_ap = discover_access_point(packet)
    # Audit before announcing, so the encryption is known.
    audit_security(packet)
    discover_client(packet)

    if is_new_ap and bssid in access_points:
        if watch:
            # Stretch: alert immediately on a new AP / rogue candidate.
            alert_new_access_point(bssid)
        else:
            details = access_points[bssid]
            security = security_audits.get(bssid, {}).get(
                "security", "Unknown")
            print(f"[AP] {details['SSID']} ({bssid}) "
                  f"CH {details['Channel']} "
                  f"{_signal_text(details['Signal'])} {security}")

def _iw_output(args):
    """Run `iw` and return stdout, '' on failure, or None if iw is absent."""
    if not shutil.which("iw"):
        return None
    try:
        result = subprocess.run(
            ["iw"] + args, capture_output=True, text=True, timeout=5
        )
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return result.stdout if result.returncode == 0 else ""


def interface_type(interface):
    """Return the nl80211 type of an interface, e.g. 'monitor'/'managed'."""
    output = _iw_output(["dev", interface, "info"])
    if output is None:
        return None  # Cannot verify: iw is not installed.
    if not output:
        return "missing"
    match = re.search(r"^\s*type\s+(\S+)", output, re.MULTILINE)
    return match.group(1) if match else "unknown"


def monitor_interfaces():
    """List interfaces currently in monitor mode, according to `iw dev`."""
    output = _iw_output(["dev"]) or ""
    found = []
    for match in re.finditer(
        r"Interface\s+(\S+)(.*?)(?=\n\s*Interface\s+|\Z)",
        output,
        re.DOTALL,
    ):
        if re.search(r"^\s*type\s+monitor\s*$", match.group(2), re.MULTILINE):
            found.append(match.group(1))
    return found


def resolve_monitor_interface(interface):
    """
    Return an interface that is really in monitor mode, or None.

    WiFiWatch can only see beacon/probe frames on a monitor interface.
    The common mistake is passing wlan0 after `airmon-ng start wlan0`
    has created wlan0mon, so if exactly one monitor interface exists,
    use it and say so instead of silently reporting zero results.
    """
    iface_type = interface_type(interface)

    if iface_type is None:
        print("[WiFiWatch] Warning: 'iw' not found, so monitor mode "
              "could not be verified.")
        return interface

    if iface_type == "monitor":
        return interface

    monitors = monitor_interfaces()
    if len(monitors) == 1:
        print(f"[WiFiWatch] '{interface}' is type '{iface_type}', "
              f"not monitor. Using monitor interface "
              f"'{monitors[0]}' instead.")
        return monitors[0]

    print(f"[WiFiWatch] Error: '{interface}' is type '{iface_type}', "
          "not monitor, so no 802.11 frames can be captured on it.")
    if monitors:
        print("[WiFiWatch] Monitor interface(s) available: "
              + ", ".join(monitors))
        print("[WiFiWatch] Re-run with --interface <one of the above>.")
    else:
        print("[WiFiWatch] Enable monitor mode first, for example:")
        print("    sudo airmon-ng check kill")
        print(f"    sudo airmon-ng start {interface}")
        print("    sudo python3 wifiwatch.py --interface wlan0mon")
    return None


def run_live_capture(interface, watch=False):
    interface = resolve_monitor_interface(interface)
    if interface is None:
        return False

    if watch:
        print("\n[WiFiWatch] Continuous Watch Mode is active.")
        print("[WiFiWatch] Listening for new access points and rogue candidates...")
    print(f"[WiFiWatch] Capturing on {interface}. Press Ctrl+C to stop.\n")

    try:
        try:
            # monitor=True is required when Scapy is using libpcap;
            # without it, frames may not be delivered as Dot11.
            sniff(
                iface=interface,
                prn=lambda packet: process_packet(packet, watch=watch),
                store=False,
                monitor=True,
            )
        except TypeError:
            # Older Scapy versions do not accept the monitor argument.
            sniff(
                iface=interface,
                prn=lambda packet: process_packet(packet, watch=watch),
                store=False,
            )
    except KeyboardInterrupt:
        print("\n[WiFiWatch] Monitoring stopped by user.")

    # Diagnostic only, so an empty result explains itself instead of
    # silently reporting zero (the original bug report).
    if CAPTURE_STATS["dot11"] == 0:
        print(f"[WiFiWatch] Warning: {CAPTURE_STATS['total']} packet(s) "
              "received, but no raw 802.11 frames. Check the interface "
              "is in monitor mode and tuned to a channel with nearby "
              "access points.")
    return True

def print_final_report(report_data=None):
    if report_data is None:
        report_data = build_report_data()
    print()
    print(format_report(report_data), end="")

def main():

    parser = argparse.ArgumentParser(
        description="WiFiWatch - Passive Wi-Fi Security Monitoring"
    )

    parser.add_argument(
        "--csv",
        dest="csv_file",
        help="Load an airodump-ng CSV file instead of live capture"
    )

    parser.add_argument(
        "--interface",
        default="wlan0",
        help="Wireless monitor interface (default: wlan0)"
    )

    parser.add_argument(
        "--txt-report",
        default="wifiwatch_report.txt",
        help="TXT report filename"
    )

    parser.add_argument(
        "--json-report",
        default="wifiwatch_report.json",
        help="JSON report filename"
    )

    parser.add_argument(
        "--watch",
        action="store_true",
        help="Continuously monitor and alert on new access points"
    )

    parser.add_argument(
    "--baseline",
    help="Optional JSON file containing trusted access points"
    )

    args = parser.parse_args()

    if args.baseline:
        if not load_baseline(args.baseline):
            parser.error("Could not load baseline file.")
    else:
        print("[WiFiWatch] No baseline supplied; rogue detection unavailable.")


    # Choose CSV input or live passive capture
    if args.csv_file:
        load_airodump_csv(args.csv_file)

    else:
        captured = run_live_capture(args.interface, watch=args.watch)
        if not captured:
            sys.exit(2)

    # Build the report once, display it, then save the same report
    report_data = build_report_data()
    print_final_report(report_data)

    write_txt_report(
        args.txt_report,
        report_data
    )

    write_json_report(
        args.json_report,
        report_data
    )


if __name__ == "__main__":
    main()



