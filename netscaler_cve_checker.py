#!/usr/bin/env python3
"""
NetScaler CVE Indicators of Compromise (IoC)
=============================================
This script inspects NetScaler configuration files (ns.conf) to determine
if an appliance meets the preconditions for specific CVEs.

CVEs Covered:
- CVE-2026-8451: SAML IdP Profile
- CVE-2026-8452: Authentication/Gateway Vservers
- CVE-2026-8655: Oracle/DNS Load Balancing Vservers + DNS Recursive Resolution
- CVE-2026-10817: TCP Profiles with TimeStamp ENABLED
- CVE-2026-13474: HTTP Profiles with http2 ENABLED

Usage:
    python netscaler_cve_checker.py <path_to_ns.conf>
    python netscaler_cve_checker.py --ssh <hostname> <username> <password>
    python netscaler_cve_checker.py --ssh-paramiko <hostname> <username> <password>

Dependencies (for SSH mode):
    - paramiko: pip install paramiko
    - OR sshpass (system package)

Author: Derek
"""

import re
import sys
import argparse
import subprocess
import socket
from collections import defaultdict
from typing import Dict, List, Tuple, Set, Optional


class CVEChecker:

    def __init__(self, config_lines: List[str]):
        self.config_lines = [line.strip() for line in config_lines if line.strip()]
        self.results = {}

    def check_all_cves(self) -> Dict:
        self.results = {
            'CVE-2026-8451': self.check_cve_2026_8451(),
            'CVE-2026-8452': self.check_cve_2026_8452(),
            'CVE-2026-8655': self.check_cve_2026_8655(),
            'CVE-2026-10817': self.check_cve_2026_10817(),
            'CVE-2026-13474': self.check_cve_2026_13474(),
        }
        return self.results

    # ===================================================================
    # CVE-2026-8451: SAML IdP Profile
    # ===================================================================
    def check_cve_2026_8451(self) -> Dict:
        """
        Check for SAML IdP Profile configuration.
        Precondition: add authentication samlIdPProfile .*
        """
        pattern = re.compile(r'^add authentication samlIdPProfile\s', re.IGNORECASE)
        matches = []

        for line in self.config_lines:
            if pattern.match(line):
                matches.append(line)

        return {
            'cve': 'CVE-2026-8451',
            'description': 'SAML IdP Profile Configuration',
            'precondition': 'add authentication samlIdPProfile .*',
            'vulnerable': len(matches) > 0,
            'matches': matches,
            'count': len(matches),
            'severity': 'HIGH' if matches else 'NONE',
            'recommendation': 'Review SAML IdP profiles and apply vendor patches if available.'
        }

    # ===================================================================
    # CVE-2026-8452: Authentication Vserver / Gateway Vserver
    # ===================================================================
    def check_cve_2026_8452(self) -> Dict:
        """
        Check for Authentication Vserver and Gateway (VPN) Vserver configurations.
        Preconditions:
        - add authentication vserver .* (Auth Server / AAA Vserver)
        - add vpn vserver .* (Gateway: VPN, ICA Proxy, CVPN, RDP Proxy)
        """
        auth_pattern = re.compile(r'^add authentication vserver\s', re.IGNORECASE)
        vpn_pattern = re.compile(r'^add vpn vserver\s', re.IGNORECASE)

        auth_matches = []
        vpn_matches = []

        for line in self.config_lines:
            if auth_pattern.match(line):
                auth_matches.append(line)
            if vpn_pattern.match(line):
                vpn_matches.append(line)

        vulnerable = len(auth_matches) > 0 or len(vpn_matches) > 0

        return {
            'cve': 'CVE-2026-8452',
            'description': 'Authentication Vserver / Gateway (VPN) Vserver',
            'preconditions': [
                'add authentication vserver .* (AAA Vserver)',
                'add vpn vserver .* (Gateway: VPN, ICA Proxy, CVPN, RDP Proxy)'
            ],
            'vulnerable': vulnerable,
            'auth_vservers': auth_matches,
            'vpn_vservers': vpn_matches,
            'auth_count': len(auth_matches),
            'vpn_count': len(vpn_matches),
            'total_count': len(auth_matches) + len(vpn_matches),
            'severity': 'HIGH' if vulnerable else 'NONE',
            'recommendation': 'Review AAA and VPN vservers. Apply patches and restrict access.'
        }

    # ===================================================================
    # CVE-2026-8655: Oracle/DNS Vservers + DNS Recursive Resolution
    # ===================================================================
    def check_cve_2026_8655(self) -> Dict:
        """
        Check for:
        - LB/CS vserver of type Oracle
        - CS/LB vserver of type DNS, DNS_TCP, DOT, or SSL with DNSoverHTTPS
        - DNS global parameter or dns profile with recursive resolution enabled
        """
        # Oracle LB vserver
        oracle_lb_pattern = re.compile(r'^add lb vserver\s.*\sORACLE\s', re.IGNORECASE)

        # DNS vservers
        dns_cs_pattern = re.compile(r'^add cs vserver\s.*\sDNS\s', re.IGNORECASE)
        dns_lb_pattern = re.compile(r'^add lb vserver\s.*\sDNS\s', re.IGNORECASE)
        dot_cs_pattern = re.compile(r'^add cs vserver\s.*\sDOT\s', re.IGNORECASE)
        dot_lb_pattern = re.compile(r'^add lb vserver\s.*\sDOT\s', re.IGNORECASE)

        # SSL with DNSoverHTTPS
        ssl_dns_cs_pattern = re.compile(r'^add cs vserver\s.*\sSSL\s.*dnsOverHttps', re.IGNORECASE)
        ssl_dns_lb_pattern = re.compile(r'^add lb vserver\s.*\sSSL\s.*dnsOverHttps', re.IGNORECASE)

        # DNS recursive resolution
        dns_recursion_param = re.compile(r'^set dns parameter\s.*-recursion\s+ENABLED', re.IGNORECASE)
        dns_recursion_profile = re.compile(r'^add dns profile\s.*recursiveResolution\s+ENABLED', re.IGNORECASE)

        oracle_matches = []
        dns_cs_matches = []
        dns_lb_matches = []
        dot_cs_matches = []
        dot_lb_matches = []
        ssl_dns_cs_matches = []
        ssl_dns_lb_matches = []
        dns_recursion_param_matches = []
        dns_recursion_profile_matches = []

        for line in self.config_lines:
            if oracle_lb_pattern.search(line):
                oracle_matches.append(line)
            if dns_cs_pattern.search(line):
                dns_cs_matches.append(line)
            if dns_lb_pattern.search(line):
                dns_lb_matches.append(line)
            if dot_cs_pattern.search(line):
                dot_cs_matches.append(line)
            if dot_lb_pattern.search(line):
                dot_lb_matches.append(line)
            if ssl_dns_cs_pattern.search(line):
                ssl_dns_cs_matches.append(line)
            if ssl_dns_lb_pattern.search(line):
                ssl_dns_lb_matches.append(line)
            if dns_recursion_param.search(line):
                dns_recursion_param_matches.append(line)
            if dns_recursion_profile.search(line):
                dns_recursion_profile_matches.append(line)

        oracle_vulnerable = len(oracle_matches) > 0
        dns_vulnerable = (len(dns_cs_matches) > 0 or len(dns_lb_matches) > 0 or
                         len(dot_cs_matches) > 0 or len(dot_lb_matches) > 0 or
                         len(ssl_dns_cs_matches) > 0 or len(ssl_dns_lb_matches) > 0)
        recursion_vulnerable = (len(dns_recursion_param_matches) > 0 or 
                               len(dns_recursion_profile_matches) > 0)

        vulnerable = oracle_vulnerable or dns_vulnerable or recursion_vulnerable

        return {
            'cve': 'CVE-2026-8655',
            'description': 'Oracle/DNS Load Balancing + DNS Recursive Resolution',
            'preconditions': [
                'add lb vserver .* ORACLE .*',
                'add cs vserver .* DNS .*',
                'add lb vserver .* DNS .*',
                'add cs vserver .* DOT .*',
                'add lb vserver .* DOT .*',
                'add cs vserver .* SSL .* dnsOverHttps .*',
                'add lb vserver .* SSL .* dnsOverHttps .*',
                'set dns parameter .* -recursion ENABLED .*',
                'add dns profile .* recursiveResolution ENABLED'
            ],
            'vulnerable': vulnerable,
            'oracle_vservers': oracle_matches,
            'dns_cs_vservers': dns_cs_matches,
            'dns_lb_vservers': dns_lb_matches,
            'dot_cs_vservers': dot_cs_matches,
            'dot_lb_vservers': dot_lb_matches,
            'ssl_dns_cs_vservers': ssl_dns_cs_matches,
            'ssl_dns_lb_vservers': ssl_dns_lb_matches,
            'dns_recursion_params': dns_recursion_param_matches,
            'dns_recursion_profiles': dns_recursion_profile_matches,
            'severity': 'HIGH' if vulnerable else 'NONE',
            'recommendation': 'Disable unnecessary DNS recursion. Review Oracle and DNS vservers. Apply patches.'
        }

    # ===================================================================
    # CVE-2026-10817: TCP Profiles with TimeStamp ENABLED
    # ===================================================================
    def check_cve_2026_10817(self) -> Dict:
        """
        Check for TCP profiles with TimeStamp ENABLED.
        Then find which vservers and services use these profiles.
        Note: nstcp_default_profile with TimeStamp ENABLED affects all vservers/services
        without explicit TCP profile.
        """
        # Find TCP profiles with TimeStamp ENABLED
        tcp_profile_pattern = re.compile(
            r'^add ns tcpProfile\s+(\S+)\s.*-TimeStamp\s+ENABLED',
            re.IGNORECASE
        )

        # Also check nstcp_default_profile (set command)
        default_tcp_pattern = re.compile(
            r'^set ns tcpParam\s.*-TimeStamp\s+ENABLED',
            re.IGNORECASE
        )
        # Alternative: set ns tcpProfile nstcp_default_profile
        default_profile_set = re.compile(
            r'^set ns tcpProfile\s+nstcp_default_profile\s.*-TimeStamp\s+ENABLED',
            re.IGNORECASE
        )

        timestamp_profiles = []  # List of (profile_name, config_line)
        default_timestamp_enabled = False

        for line in self.config_lines:
            match = tcp_profile_pattern.search(line)
            if match:
                profile_name = match.group(1)
                timestamp_profiles.append((profile_name, line))

            if default_tcp_pattern.search(line) or default_profile_set.search(line):
                default_timestamp_enabled = True

        # Now find vservers and services using these profiles
        profile_to_vservers = defaultdict(list)
        profile_to_services = defaultdict(list)

        # Vservers with explicit tcpProfileName
        vserver_tcp_pattern = re.compile(
            r'^(add lb vserver|add cs vserver|add vpn vserver)\s+(\S+)\s.*-tcpProfileName\s+(\S+)',
            re.IGNORECASE
        )

        # Services with explicit tcpProfileName
        service_tcp_pattern = re.compile(
            r'^add service\s+(\S+)\s.*-tcpProfileName\s+(\S+)',
            re.IGNORECASE
        )

        # Also check service groups
        servicegroup_tcp_pattern = re.compile(
            r'^add serviceGroup\s+(\S+)\s.*-tcpProfileName\s+(\S+)',
            re.IGNORECASE
        )

        all_vservers = []  # For default profile tracking
        all_services = []
        all_servicegroups = []

        for line in self.config_lines:
            # Vservers with explicit profile
            vs_match = vserver_tcp_pattern.search(line)
            if vs_match:
                vserver_type = vs_match.group(1)
                vserver_name = vs_match.group(2)
                profile_name = vs_match.group(3)
                profile_to_vservers[profile_name].append({
                    'name': vserver_name,
                    'type': vserver_type,
                    'line': line
                })
                all_vservers.append((vserver_name, vserver_type, line))

            # Services with explicit profile
            svc_match = service_tcp_pattern.search(line)
            if svc_match:
                svc_name = svc_match.group(1)
                profile_name = svc_match.group(2)
                profile_to_services[profile_name].append({
                    'name': svc_name,
                    'line': line
                })
                all_services.append((svc_name, line))

            # Service groups with explicit profile
            sg_match = servicegroup_tcp_pattern.search(line)
            if sg_match:
                sg_name = sg_match.group(1)
                profile_name = sg_match.group(2)
                profile_to_services[profile_name].append({
                    'name': sg_name,
                    'type': 'serviceGroup',
                    'line': line
                })
                all_servicegroups.append((sg_name, line))

            # Also collect all vservers without explicit profile (for default tracking)
            if not vs_match:
                generic_vs = re.search(r'^(add lb vserver|add cs vserver|add vpn vserver)\s+(\S+)', line, re.IGNORECASE)
                if generic_vs and not vserver_tcp_pattern.search(line):
                    all_vservers.append((generic_vs.group(2), generic_vs.group(1), line))

        # Build impact summary
        impacted_vservers = []
        impacted_services = []

        for profile_name, profile_line in timestamp_profiles:
            vs_list = profile_to_vservers.get(profile_name, [])
            svc_list = profile_to_services.get(profile_name, [])
            impacted_vservers.extend(vs_list)
            impacted_services.extend(svc_list)

        # If default profile has timestamp enabled, ALL vservers/services without explicit profile are impacted
        default_impacted_vservers = []
        default_impacted_services = []

        if default_timestamp_enabled:
            # Find vservers without explicit tcpProfileName
            for vs_name, vs_type, line in all_vservers:
                if not any(v["name"] == vs_name for v in impacted_vservers):
                    default_impacted_vservers.append({
                        'name': vs_name,
                        'type': vs_type,
                        'line': line,
                        'uses_default': True
                    })

            # Find services without explicit tcpProfileName
            for svc_name, line in all_services:
                if not any(s["name"] == svc_name for s in impacted_services):
                    default_impacted_services.append({
                        'name': svc_name,
                        'line': line,
                        'uses_default': True
                    })

        vulnerable = (len(timestamp_profiles) > 0 or default_timestamp_enabled)

        total_impacted = len(impacted_vservers) + len(impacted_services) + \
                        len(default_impacted_vservers) + len(default_impacted_services)

        return {
            'cve': 'CVE-2026-10817',
            'description': 'TCP Profiles with TimeStamp ENABLED',
            'precondition': 'TCP profiles with -TimeStamp ENABLED',
            'vulnerable': vulnerable,
            'timestamp_profiles': [{'name': p[0], 'line': p[1]} for p in timestamp_profiles],
            'default_timestamp_enabled': default_timestamp_enabled,
            'profile_vserver_mapping': {
                p: profile_to_vservers.get(p, []) for p, _ in timestamp_profiles
            },
            'profile_service_mapping': {
                p: profile_to_services.get(p, []) for p, _ in timestamp_profiles
            },
            'impacted_vservers': impacted_vservers,
            'impacted_services': impacted_services,
            'default_impacted_vservers': default_impacted_vservers,
            'default_impacted_services': default_impacted_services,
            'total_impacted': total_impacted,
            'severity': 'CRITICAL' if total_impacted > 10 else ('HIGH' if vulnerable else 'NONE'),
            'recommendation': 'Disable TimeStamp on TCP profiles unless required. Review all impacted vservers and services.'
        }

    # ===================================================================
    # CVE-2026-13474: HTTP Profiles with http2 ENABLED
    # ===================================================================
    def check_cve_2026_13474(self) -> Dict:
        """
        Check for HTTP profiles with http2 ENABLED.
        Then identify LB, CS, and VPN vServers that reference these profiles.
        If default nshttp_default_profile has http2 enabled, identify vServers
        using default (without explicit -httpProfileName).
        """
        # Find HTTP profiles with http2 ENABLED
        http_profile_pattern = re.compile(
            r'^add ns httpProfile\s+(\S+)\s.*-http2\s+ENABLED',
            re.IGNORECASE
        )

        # Check default profile
        default_http_pattern = re.compile(
            r'^set ns httpProfile\s+nshttp_default_profile\s.*-http2\s+ENABLED',
            re.IGNORECASE
        )

        http2_profiles = []
        default_http2_enabled = False

        for line in self.config_lines:
            match = http_profile_pattern.search(line)
            if match:
                profile_name = match.group(1)
                http2_profiles.append((profile_name, line))

            if default_http_pattern.search(line):
                default_http2_enabled = True

        # Find vservers using these profiles
        profile_to_vservers = defaultdict(list)

        # LB, CS, VPN vservers with explicit httpProfileName
        vserver_http_pattern = re.compile(
            r'^(add lb vserver|add cs vserver|add vpn vserver)\s+(\S+)\s.*-httpProfileName\s+(\S+)',
            re.IGNORECASE
        )

        all_vservers = []

        for line in self.config_lines:
            vs_match = vserver_http_pattern.search(line)
            if vs_match:
                vserver_type = vs_match.group(1)
                vserver_name = vs_match.group(2)
                profile_name = vs_match.group(3)
                profile_to_vservers[profile_name].append({
                    'name': vserver_name,
                    'type': vserver_type,
                    'line': line
                })

            # Collect all vservers for default tracking
            generic_vs = re.search(r'^(add lb vserver|add cs vserver|add vpn vserver)\s+(\S+)', line, re.IGNORECASE)
            if generic_vs:
                all_vservers.append({
                    'name': generic_vs.group(2),
                    'type': generic_vs.group(1),
                    'line': line
                })

        # Build impact
        impacted_vservers = []
        for profile_name, _ in http2_profiles:
            vs_list = profile_to_vservers.get(profile_name, [])
            impacted_vservers.extend(vs_list)

        # Default profile impact
        default_impacted = []
        if default_http2_enabled:
            for vs in all_vservers:
                if not any(v["name"] == vs["name"] for v in impacted_vservers):
                    default_impacted.append(vs)

        vulnerable = (len(http2_profiles) > 0 or default_http2_enabled)
        total_impacted = len(impacted_vservers) + len(default_impacted)

        return {
            'cve': 'CVE-2026-13474',
            'description': 'HTTP Profiles with http2 ENABLED',
            'precondition': 'HTTP profiles with -http2 ENABLED',
            'vulnerable': vulnerable,
            'http2_profiles': [{'name': p[0], 'line': p[1]} for p in http2_profiles],
            'default_http2_enabled': default_http2_enabled,
            'profile_vserver_mapping': {
                p: profile_to_vservers.get(p, []) for p, _ in http2_profiles
            },
            'impacted_vservers': impacted_vservers,
            'default_impacted_vservers': default_impacted,
            'total_impacted': total_impacted,
            'severity': 'CRITICAL' if total_impacted > 10 else ('HIGH' if vulnerable else 'NONE'),
            'recommendation': 'Disable http2 on HTTP profiles unless required. Review all impacted vservers.'
        }


# ===================================================================
# SSH Connection Helpers
# ===================================================================

def fetch_config_via_paramiko(hostname: str, username: str, password: str) -> List[str]:
    try:
        import paramiko
    except ImportError:
        raise ImportError("paramiko is not installed. Run: pip install paramiko")

    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

    try:
        client.connect(
            hostname=hostname,
            username=username,
            password=password,
            timeout=30,
            look_for_keys=False,
            allow_agent=False
        )

        stdin, stdout, stderr = client.exec_command('show ns runningconfig', timeout=60)
        output = stdout.read().decode('utf-8', errors='ignore')
        error = stderr.read().decode('utf-8', errors='ignore')

        if error and not output:
            raise RuntimeError(f"SSH command failed: {error.strip()}")

        return output.splitlines()
    except paramiko.AuthenticationException:
        raise RuntimeError(f"Authentication failed for {username}@{hostname}")
    except paramiko.SSHException as e:
        raise RuntimeError(f"SSH connection error: {e}")
    except socket.timeout:
        raise RuntimeError(f"Connection to {hostname} timed out")
    except socket.gaierror:
        raise RuntimeError(f"Unable to resolve hostname: {hostname}")
    finally:
        client.close()


def fetch_config_via_sshpass(hostname: str, username: str, password: str) -> List[str]:
    try:
        cmd = [
            'sshpass', '-p', password,
            'ssh', '-o', 'StrictHostKeyChecking=no',
            '-o', 'UserKnownHostsFile=/dev/null',
            '-o', 'ConnectTimeout=30',
            f'{username}@{hostname}',
            'show ns runningconfig'
        ]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=90)
        if result.returncode == 0:
            return result.stdout.splitlines()
        else:
            raise RuntimeError(f"SSH command failed: {result.stderr.strip()}")
    except FileNotFoundError:
        raise RuntimeError("sshpass not found. Install it or use --ssh-paramiko instead.")
    except subprocess.TimeoutExpired:
        raise RuntimeError("SSH connection timed out")


def fetch_config_via_ssh(hostname: str, username: str, password: str, use_paramiko: bool = False) -> List[str]:
    """
    Fetch NetScaler config via SSH.
    Tries paramiko first if requested, otherwise sshpass.
    """
    if use_paramiko:
        try:
            return fetch_config_via_paramiko(hostname, username, password)
        except ImportError:
            print("[!] paramiko not available, falling back to sshpass...")
            return fetch_config_via_sshpass(hostname, username, password)
    else:
        # Try sshpass first, fall back to paramiko
        try:
            return fetch_config_via_sshpass(hostname, username, password)
        except RuntimeError as e:
            if "sshpass not found" in str(e):
                print("[!] sshpass not available, falling back to paramiko...")
                return fetch_config_via_paramiko(hostname, username, password)
            raise


# ===================================================================
# Output Formatters
# ===================================================================

def print_banner():
    """Print script banner."""
    print("=" * 80)
    print("  NetScaler CVE IoC")
    print("  Version: 1.6")
    print("=" * 80)
    print()


def print_cve_result(result: Dict):
    """Print formatted CVE check result."""
    cve = result["cve"]
    description = result["description"]
    vulnerable = result["vulnerable"]
    severity = result.get("severity", "UNKNOWN")

    # Color codes (ANSI)
    RED = "\033[91m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    CYAN = "\033[96m"
    RESET = "\033[0m"
    BOLD = "\033[1m"

    if vulnerable:
        status_color = RED if severity in ["CRITICAL", "HIGH"] else YELLOW
        status_text = f"{status_color}VULNERABLE{RESET}"
    else:
        status_color = GREEN
        status_text = f"{status_color}NOT VULNERABLE{RESET}"

    print(f"\n{BOLD}{CYAN}[{cve}]{RESET} {description}")
    print(f"  Status: {status_text} (Severity: {severity})")

    if "precondition" in result:
        print(f"  Precondition: {result['precondition']}")
    elif "preconditions" in result:
        print(f"  Preconditions:")
        for pre in result["preconditions"]:
            print(f"    - {pre}")

    if vulnerable:
        print(f"  {YELLOW}⚠ Findings:{RESET}")

        # CVE-2026-8451
        if "matches" in result:
            for match in result["matches"]:
                print(f"    > {match}")

        # CVE-2026-8452
        if "auth_vservers" in result:
            if result["auth_vservers"]:
                print(f"    Authentication Vservers ({len(result['auth_vservers'])}):")
                for m in result["auth_vservers"]:
                    print(f"      > {m}")
            if result["vpn_vservers"]:
                print(f"    VPN/Gateway Vservers ({len(result['vpn_vservers'])}):")
                for m in result["vpn_vservers"]:
                    print(f"      > {m}")

        # CVE-2026-8655
        if "oracle_vservers" in result:
            if result["oracle_vservers"]:
                print(f"    Oracle LB Vservers ({len(result['oracle_vservers'])}):")
                for m in result["oracle_vservers"]:
                    print(f"      > {m}")
            if result["dns_cs_vservers"] or result["dns_lb_vservers"]:
                print(f"    DNS Vservers (CS: {len(result['dns_cs_vservers'])}, LB: {len(result['dns_lb_vservers'])})")
                for m in result["dns_cs_vservers"] + result["dns_lb_vservers"]:
                    print(f"      > {m}")
            if result["dot_cs_vservers"] or result["dot_lb_vservers"]:
                print(f"    DOT Vservers (CS: {len(result['dot_cs_vservers'])}, LB: {len(result['dot_lb_vservers'])})")
                for m in result["dot_cs_vservers"] + result["dot_lb_vservers"]:
                    print(f"      > {m}")
            if result["ssl_dns_cs_vservers"] or result["ssl_dns_lb_vservers"]:
                print(f"    SSL+DNSoverHTTPS Vservers (CS: {len(result['ssl_dns_cs_vservers'])}, LB: {len(result['ssl_dns_lb_vservers'])})")
                for m in result["ssl_dns_cs_vservers"] + result["ssl_dns_lb_vservers"]:
                    print(f"      > {m}")
            if result["dns_recursion_params"] or result["dns_recursion_profiles"]:
                print(f"    DNS Recursive Resolution:")
                for m in result["dns_recursion_params"] + result["dns_recursion_profiles"]:
                    print(f"      > {m}")

        # CVE-2026-10817
        if "timestamp_profiles" in result:
            if result["timestamp_profiles"]:
                print(f"    TCP Profiles with TimeStamp ENABLED ({len(result['timestamp_profiles'])}):")
                for p in result["timestamp_profiles"]:
                    print(f"      > Profile: {p['name']}")
                    print(f"        Config: {p['line']}")
                    # Show attached vservers
                    vs_list = result.get("profile_vserver_mapping", {}).get(p["name"], [])
                    svc_list = result.get("profile_service_mapping", {}).get(p["name"], [])
                    if vs_list:
                        print(f"        Attached Vservers ({len(vs_list)}):")
                        for vs in vs_list:
                            print(f"          - {vs['name']} ({vs['type']})")
                    if svc_list:
                        print(f"        Attached Services ({len(svc_list)}):")
                        for svc in svc_list:
                            print(f"          - {svc['name']}")

            if result.get("default_timestamp_enabled"):
                print(f"    {RED}⚠ DEFAULT PROFILE (nstcp_default_profile) has TimeStamp ENABLED!{RESET}")
                print(f"      All vservers/services without explicit TCP profile are impacted.")
                if result.get("default_impacted_vservers"):
                    print(f"      Default-impacted Vservers ({len(result['default_impacted_vservers'])}):")
                    for vs in result["default_impacted_vservers"][:10]:  # Limit output
                        print(f"        - {vs['name']} ({vs['type']})")
                    if len(result["default_impacted_vservers"]) > 10:
                        print(f"        ... and {len(result['default_impacted_vservers']) - 10} more")
                if result.get("default_impacted_services"):
                    print(f"      Default-impacted Services ({len(result['default_impacted_services'])}):")
                    for svc in result["default_impacted_services"][:10]:
                        print(f"        - {svc['name']}")
                    if len(result["default_impacted_services"]) > 10:
                        print(f"        ... and {len(result['default_impacted_services']) - 10} more")

        # CVE-2026-13474
        if "http2_profiles" in result:
            if result["http2_profiles"]:
                print(f"    HTTP Profiles with http2 ENABLED ({len(result['http2_profiles'])}):")
                for p in result["http2_profiles"]:
                    print(f"      > Profile: {p['name']}")
                    print(f"        Config: {p['line']}")
                    vs_list = result.get("profile_vserver_mapping", {}).get(p["name"], [])
                    if vs_list:
                        print(f"        Attached Vservers ({len(vs_list)}):")
                        for vs in vs_list:
                            print(f"          - {vs['name']} ({vs['type']})")

            if result.get("default_http2_enabled"):
                print(f"    {RED}⚠ DEFAULT PROFILE (nshttp_default_profile) has http2 ENABLED!{RESET}")
                print(f"      All vservers without explicit HTTP profile are impacted.")
                if result.get("default_impacted_vservers"):
                    print(f"      Default-impacted Vservers ({len(result['default_impacted_vservers'])}):")
                    for vs in result["default_impacted_vservers"][:10]:
                        print(f"        - {vs['name']} ({vs['type']})")
                    if len(result["default_impacted_vservers"]) > 10:
                        print(f"        ... and {len(result['default_impacted_vservers']) - 10} more")

        print(f"  {CYAN}Recommendation: {result.get('recommendation', 'N/A')}{RESET}")
    else:
        print(f"  {GREEN}✓ No matching preconditions found.{RESET}")


def print_summary(results: Dict):
    RED = "\033[91m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    RESET = "\033[0m"
    BOLD = "\033[1m"

    print("\n" + "=" * 80)
    print(f"  {BOLD}SUMMARY{RESET}")
    print("=" * 80)

    vulnerable_count = sum(1 for r in results.values() if r["vulnerable"])

    for cve, result in results.items():
        status = f"{RED}VULNERABLE{RESET}" if result["vulnerable"] else f"{GREEN}SAFE{RESET}"
        print(f"  {cve}: {status}")

    print(f"\n  Total CVEs checked: {len(results)}")
    print(f"  Vulnerable: {vulnerable_count}")
    print(f"  Safe: {len(results) - vulnerable_count}")

    if vulnerable_count > 0:
        print(f"\n  {RED}{BOLD}ACTION REQUIRED: Review findings above and apply vendor patches.{RESET}")
    else:
        print(f"\n  {GREEN}{BOLD}No CVE preconditions detected in this configuration.{RESET}")

    print("=" * 80)



def read_config_file(filepath: str) -> List[str]:
    """Read NetScaler configuration file."""
    try:
        with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
            return f.readlines()
    except Exception as e:
        print(f"Error reading file {filepath}: {e}")
        sys.exit(1)


def main():
    parser = argparse.ArgumentParser(
        description="NetScaler CVE IoC",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Check local ns.conf file
  python netscaler_cve_checker.py /path/to/ns.conf

  # Check via SSH (auto-detects paramiko or sshpass)
  python netscaler_cve_checker.py --ssh 192.168.1.1 nsroot password

  # Force paramiko for SSH (pure Python, no external deps)
  python netscaler_cve_checker.py --ssh-paramiko 192.168.1.1 nsroot password

  # Output JSON for automation
  python netscaler_cve_checker.py --json /path/to/ns.conf

  # Install paramiko first if needed:
  pip install paramiko
        """
    )

    parser.add_argument("config", nargs="?", help="Path to ns.conf file")
    parser.add_argument("--ssh", nargs=3, metavar=("HOST", "USER", "PASS"),
                       help="Fetch config via SSH (auto-detects paramiko or sshpass)")
    parser.add_argument("--ssh-paramiko", nargs=3, metavar=("HOST", "USER", "PASS"),
                       help="Fetch config via SSH using paramiko (pure Python)")
    parser.add_argument("--json", action="store_true",
                       help="Output results in JSON format")
    parser.add_argument("--quiet", "-q", action="store_true",
                       help="Only show vulnerable CVEs")

    args = parser.parse_args()

    # Determine SSH mode
    ssh_args = None
    use_paramiko = False
    if args.ssh_paramiko:
        ssh_args = args.ssh_paramiko
        use_paramiko = True
    elif args.ssh:
        ssh_args = args.ssh
        use_paramiko = False

    # Get configuration lines
    if ssh_args:
        hostname, username, password = ssh_args
        try:
            config_lines = fetch_config_via_ssh(hostname, username, password, use_paramiko=use_paramiko)
        except ImportError as e:
            print(f"[ERROR] {e}")
            print("\nTo use SSH mode, install paramiko:")
            print("  pip install paramiko")
            print("\nOr install sshpass on your system:")
            print("  Ubuntu/Debian: sudo apt-get install sshpass")
            print("  RHEL/CentOS:  sudo yum install sshpass")
            print("  macOS:         brew install sshpass")
            sys.exit(1)
        except RuntimeError as e:
            print(f"[ERROR] {e}")
            sys.exit(1)
    elif args.config:
        config_lines = read_config_file(args.config)
    else:
        parser.print_help()
        sys.exit(1)

    # Run checks
    checker = CVEChecker(config_lines)
    results = checker.check_all_cves()

    # Output results
    if args.json:
        import json
        # Make results JSON serializable
        print(json.dumps(results, indent=2, default=str))
    else:
        print_banner()
        for cve, result in results.items():
            if args.quiet and not result["vulnerable"]:
                continue
            print_cve_result(result)
        print_summary(results)


if __name__ == '__main__':
    main()
