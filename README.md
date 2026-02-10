import pyttsx3
import datetime
import pytz
import os
import zipfile
import subprocess
import re
import urllib.request
import platform
import shutil
import sys
import requests
import socket
import warnings
from urllib3.exceptions import InsecureRequestWarning
from xml.etree import ElementTree as ET
from urllib.parse import urlparse


# WARNING SUPPRESSION 
warnings.simplefilter("ignore", InsecureRequestWarning)


# TIMEZONE 
LAGOS_TZ = pytz.timezone("Africa/Lagos")


# REPORT OUTPUT DIRECTORY
REPORT_DIR = r"E:\test"
os.makedirs(REPORT_DIR, exist_ok=True)


# SPEECH 
engine = pyttsx3.init()
engine.setProperty("rate", 160)
engine.setProperty("voice", engine.getProperty("voices")[0].id)

def speak(text):
    print(text)
    engine.say(text)
    engine.runAndWait()


# DATE / TIME 
def now_date():
    return datetime.datetime.now(LAGOS_TZ).strftime("%A, %B %d, %Y")

def now_time():
    return datetime.datetime.now(LAGOS_TZ).strftime("%I:%M %p")


# PATH CLEAN 
def clean_input(value):
    return value.strip().strip('"').strip("'")


# FINDING FORMAT 
def finding(title, severity, cvss, details):
    return f"[{severity}] (CVSS {cvss}) {title}\n{details}"


# APKTOOL
APKTOOL_DIR = "tools"
APKTOOL_JAR = os.path.join(APKTOOL_DIR, "apktool.jar")
APKTOOL_BAT = os.path.join(APKTOOL_DIR, "apktool.bat")

def ensure_apktool():
    if os.path.isfile(APKTOOL_JAR) and os.path.isfile(APKTOOL_BAT):
        return True
    try:
        os.makedirs(APKTOOL_DIR, exist_ok=True)
        urllib.request.urlretrieve(
            "https://raw.githubusercontent.com/iBotPeaches/Apktool/master/scripts/windows/apktool.bat",
            APKTOOL_BAT
        )
        urllib.request.urlretrieve(
            "https://bitbucket.org/iBotPeaches/apktool/downloads/apktool_2.9.3.jar",
            APKTOOL_JAR
        )
        return True
    except:
        return False

# SECRET SCAN
def scan_for_secrets(data, file_path):
    findings = []
    patterns = {
        "AWS API Key": (r"AKIA[0-9A-Z]{16}", "CRITICAL", "9.5"),
        "Google API Key": (r"AIza[0-9A-Za-z\-_]{35}", "HIGH", "7.5"),
        "Hardcoded Credential": (
            r"(password\s*=\s*['\"][^'\"]+['\"]|token\s*=\s*['\"][^'\"]+['\"])",
            "MEDIUM", "5.3"
        )
    }

    for line in data.splitlines():
        for title, (pattern, sev, cvss) in patterns.items():
            if re.search(pattern, line, re.IGNORECASE):
                findings.append(
                    finding(
                        title, sev, cvss,
                        f"File: {file_path}\nContext: {line.strip()}"
                    )
                )
    return findings

# APK ANALYSIS
def analyze_apk(apk_path):
    speak("Analyzing Android application.")
    findings = []

    out_dir = os.path.join(REPORT_DIR, "apk_out")
    os.makedirs(out_dir, exist_ok=True)

    # --------- DECOMPILE APK ---------
    if ensure_apktool():
        subprocess.run(
            ["cmd", "/c", APKTOOL_BAT, "d", apk_path, "-o", out_dir, "-f"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL
        )
    else:
        with zipfile.ZipFile(apk_path, "r") as z:
            z.extractall(out_dir)

    manifest_path = os.path.join(out_dir, "AndroidManifest.xml")


    #  MANIFEST ANALYSIS
    if os.path.exists(manifest_path):
        try:
            tree = ET.parse(manifest_path)
            root = tree.getroot()
            app = root.find("application")

            if app is not None:
                if app.attrib.get("{http://schemas.android.com/apk/res/android}debuggable") == "true":
                    findings.append(finding(
                        "Security Misconfiguration",
                        "HIGH",
                        "A05",
                        "Application is debuggable in production"
                    ))

                if app.attrib.get("{http://schemas.android.com/apk/res/android}allowBackup") == "true":
                    findings.append(finding(
                        "Security Misconfiguration",
                        "MEDIUM",
                        "A05",
                        "Application allows backups which may expose sensitive data"
                    ))

                if app.attrib.get("{http://schemas.android.com/apk/res/android}usesCleartextTraffic") == "true":
                    findings.append(finding(
                        "Security Misconfiguration",
                        "HIGH",
                        "A02",
                        "Cleartext network traffic is enabled"
                    ))
        except:
            pass

    # CODE & FILE ANALYSIS
    weak_crypto_hits = set()

    weak_crypto_patterns = {
        "MD5": r"MessageDigest\.getInstance\(\"MD5\"\)",
        "SHA1": r"MessageDigest\.getInstance\(\"SHA-?1\"\)",
        "ECB": r"Cipher\.getInstance\(\".*ECB.*\"\)",
        "Hardcoded Crypto Key": r"SecretKeySpec\(.+\".+\"",
        "Weak PRNG": r"java\.util\.Random"
    }

    for root_dir, _, files in os.walk(out_dir):
        for file in files:
            path = os.path.join(root_dir, file)
            try:
                with open(path, errors="ignore") as fh:
                    data = fh.read()
                    findings.extend(scan_for_secrets(data, path))
                    for label, pattern in weak_crypto_patterns.items():
                        if re.search(pattern, data):
                            weak_crypto_hits.add(label)
            except:
                pass

    if weak_crypto_hits:
        findings.append(finding(
            "Weak Cryptography",
            "HIGH",
            "A02",
            "Detected insecure cryptographic usage: " + ", ".join(weak_crypto_hits)
        ))

    # APK REPUTATION (STATIC HEURISTIC)
    score = 100
    high_count = 0
    medium_count = 0

    for f in findings:
        if f.startswith("[HIGH]"):
            high_count += 1
        elif f.startswith("[MEDIUM]"):
            medium_count += 1

    score -= 15 * high_count
    score -= 7 * medium_count
    score = max(score, 0)

    findings.append(
        finding(
            "APK Reputation Score",
            "INFO",
            "0.0",
            f"Final Score: {score}/100"
        )
    )

    return list(set(findings))

# SUBDOMAIN ENUMERATION
def enumerate_subdomains(base_url):
    findings = []
    discovered = []

    parsed = urlparse(base_url).netloc
    common = ["www", "admin", "api", "dev", "staging", "test"]

    for sub in common:
        host = f"{sub}.{parsed}"
        try:
            socket.gethostbyname(host)
            r = requests.get(f"http://{host}", timeout=5, verify=False)
            discovered.append(f"{host} (HTTP {r.status_code})")
        except:
            pass

    if discovered:
        findings.append(
            finding(
                "Subdomain Enumeration",
                "INFO",
                "0.0",
                "Discovered Subdomains:\n" + "\n".join(discovered)
            )
        )
    return findings

# WEB APPLICATION ANALYSIS
def analyze_web_apps(urls):
    speak("Starting web application security testing.")
    findings = []

    sensitive_paths = [
        "/admin", "/administrator", "/dashboard",
        "/manage", "/internal", "/config", "/settings"
    ]

    idor_params = ["id=", "user_id=", "account=", "profile="]

    required_headers = [
        "X-Frame-Options",
        "X-Content-Type-Options",
        "Content-Security-Policy",
        "Referrer-Policy"
    ]

    for url in urls:
        findings.extend(enumerate_subdomains(url))

        try:
            r = requests.get(url, timeout=10, verify=False, allow_redirects=True)
            headers = r.headers
            body = r.text.lower()

            if not url.startswith("https://"):
                findings.append(
                    finding(
                        "Insecure Transport",
                        "HIGH",
                        "7.4",
                        "Application allows HTTP access\nRemediation: Enforce HTTPS"
                    )
                )

            if "strict-transport-security" not in headers:
                findings.append(
                    finding(
                        "Missing HSTS",
                        "MEDIUM",
                        "6.1",
                        "HSTS not enabled\nImpact: SSL stripping risk"
                    )
                )

            for header in required_headers:
                if header not in headers:
                    findings.append(
                        finding(
                            f"Missing Security Header: {header}",
                            "LOW",
                            "3.2",
                            f"{header} header not set"
                        )
                    )

            cookies = headers.get("Set-Cookie", "")
            if cookies:
                if "Secure" not in cookies:
                    findings.append(
                        finding(
                            "Insecure Cookie Flag",
                            "MEDIUM",
                            "5.6",
                            "Session cookies missing Secure flag"
                        )
                    )
                if "HttpOnly" not in cookies:
                    findings.append(
                        finding(
                            "Missing HttpOnly Cookie Flag",
                            "MEDIUM",
                            "5.4",
                            "Cookies accessible via client-side scripts"
                        )
                    )

            if "x-frame-options" not in headers:
                findings.append(
                    finding(
                        "Clickjacking Protection Missing",
                        "MEDIUM",
                        "6.0",
                        "X-Frame-Options header not set"
                    )
                )

            if headers.get("Access-Control-Allow-Origin") == "*":
                findings.append(
                    finding(
                        "CORS Misconfiguration",
                        "HIGH",
                        "7.2",
                        "Wildcard Access-Control-Allow-Origin detected"
                    )
                )

            for path in sensitive_paths:
                try:
                    s = requests.get(url.rstrip("/") + path, timeout=5, verify=False)
                    if s.status_code == 200 and "login" not in s.text.lower():
                        findings.append(
                            finding(
                                "Potential Broken Access Control",
                                "HIGH",
                                "8.1",
                                f"Unauthenticated access to sensitive path: {path}"
                            )
                        )
                except:
                    pass

            for param in idor_params:
                try:
                    t = requests.get(url + f"?{param}1", timeout=5, verify=False)
                    if t.status_code == 200 and "error" not in t.text.lower():
                        findings.append(
                            finding(
                                "Potential IDOR",
                                "HIGH",
                                "7.7",
                                f"Direct object reference parameter detected: {param}"
                            )
                        )
                        break
                except:
                    pass

            if "captcha" not in body and "recaptcha" not in body:
                findings.append(
                    finding(
                        "Missing Anti-Automation",
                        "MEDIUM",
                        "6.0",
                        "No CAPTCHA or bot protection detected"
                    )
                )

        except Exception as e:
            findings.append(
                finding(
                    "Connection Error",
                    "LOW",
                    "3.1",
                    str(e)
                )
            )

    return list(set(findings))

# PCI DSS ASSESSMENT 
def analyze_pcidss():
    speak("Please provide the list of IP addresses to scope the PCI DSS scan.")
    ip_input = input("IP Addresses (comma separated) > ").strip()

    ip_list = [ip.strip() for ip in ip_input.split(",") if ip.strip()]

    if not ip_list:
        speak("No valid IP addresses provided. PCI DSS scan aborted.")
        return [], []

    speak("PCI DSS scan scope defined.")
    speak(f"Scanning {len(ip_list)} IP addresses.")

    findings = []
    pan_locations = []

    pan_regex = re.compile(
        r"\b(?:\d{4}[- ]?){3}\d{4}\b|\b\d{13,19}\b"
    )

    def luhn_check(number):
        digits = [int(d) for d in number]
        checksum = 0
        parity = len(digits) % 2
        for i, d in enumerate(digits):
            if i % 2 == parity:
                d *= 2
                if d > 9:
                    d -= 9
            checksum += d
        return checksum % 10 == 0

    speak("Starting PAN discovery across scoped systems.")

    for ip in ip_list:
        speak(f"Scanning system: {ip}")

        scan_dirs = []

        # -------- LOCAL SYSTEM --------
        if ip in ["127.0.0.1", "localhost"]:
            user_home = os.path.expanduser("~")
            scan_dirs.extend([
                os.path.join(user_home, "Desktop"),
                os.path.join(user_home, "Documents"),
                os.path.join(user_home, "Downloads")
            ])

        # REMOTE SYSTEM (MOUNTED / SHARED)
        else:
            # Expected pre-mounted or shared paths
            possible_remote_paths = [
                f"\\\\{ip}\\Users\\Public",
                f"\\\\{ip}\\C$\\Users",
                f"/mnt/{ip}/Desktop",
                f"/mnt/{ip}/Documents",
                f"/mnt/{ip}/Downloads"
            ]

            for p in possible_remote_paths:
                if os.path.isdir(p):
                    scan_dirs.append(p)

            if not scan_dirs:
                findings.append(
                    finding(
                        "Remote System Not Accessible",
                        "INFO",
                        "0.0",
                        f"No accessible file shares found for system {ip}. "
                        "Ensure the filesystem is mounted or shared with proper permissions."
                    )
                )
                continue

        for base_dir in scan_dirs:
            if not os.path.isdir(base_dir):
                continue

            for root, _, files in os.walk(base_dir):
                for file in files:
                    if not file.lower().endswith((".txt", ".csv", ".log", ".json", ".xml")):
                        continue

                    path = os.path.join(root, file)

                    try:
                        fragment_buffer = []

                        with open(path, errors="ignore") as f:
                            for line_number, line in enumerate(f):

                                matches = pan_regex.findall(line)
                                for raw_pan in matches:
                                    clean_pan = re.sub(r"[- ]", "", raw_pan)

                                    if 13 <= len(clean_pan) <= 19 and luhn_check(clean_pan):
                                        masked = "*" * (len(clean_pan) - 4) + clean_pan[-4:]
                                        pan_locations.append((path, raw_pan))

                                        findings.append(
                                            finding(
                                                "Unencrypted PAN Storage Detected",
                                                "CRITICAL",
                                                "9.0",
                                                f"PCI-DSS Requirement 3.4 violation\n"
                                                f"System: {ip}\n"
                                                f"File: {path}\n"
                                                f"Masked PAN: {masked}"
                                            )
                                        )

                                fragments = re.findall(r"\b\d{3,6}\b", line)
                                for frag in fragments:
                                    fragment_buffer.append((line_number, frag))

                                fragment_buffer = fragment_buffer[-6:]
                                reconstructed = "".join(frag for _, frag in fragment_buffer)

                                if 13 <= len(reconstructed) <= 19 and luhn_check(reconstructed):
                                    masked = "*" * (len(reconstructed) - 4) + reconstructed[-4:]
                                    pan_locations.append((path, reconstructed))

                                    findings.append(
                                        finding(
                                            "Obfuscated PAN Storage Detected (Multi-line)",
                                            "CRITICAL",
                                            "9.5",
                                            f"PCI-DSS Requirement 3.4 violation\n"
                                            f"System: {ip}\n"
                                            f"File: {path}\n"
                                            f"Masked PAN: {masked}\n"
                                            f"Technique: Fragmented PAN across multiple lines"
                                        )
                                    )

                                    fragment_buffer.clear()

                    except:
                        pass

    if not findings:
        findings.append(
            finding(
                "PAN Storage Check",
                "INFO",
                "0.0",
                "No Primary Account Numbers detected in scanned directories."
            )
        )

    return list(set(findings)), pan_locations

# NMAP AVAILABILITY CHECK
def ensure_nmap_installed():
    # 1. Try PATH first (enterprise-correct)
    nmap_in_path = shutil.which("nmap")
    if nmap_in_path:
        return nmap_in_path

    # 2. Fallback to known Windows install locations
    possible_paths = [
        r"C:\Program Files\Nmap\nmap.exe",
        r"C:\Program Files (x86)\Nmap\nmap.exe"
    ]

    for path in possible_paths:
        if os.path.isfile(path):
            return path

    return None

# NMAP QUICK SCAN 
def analyze_nmap_quick(target):
    findings = []

    speak(f"Running SimeonAI quick Nmap exposure scan on {target}")

    nmap_path = ensure_nmap_installed()
    if not nmap_path:
        findings.append(finding(
            "Nmap Not Available",
            "CRITICAL",
            "9.8",
            "SimeonAI could not locate Nmap executable.\n"
            "Detected installation path not found.\n"
            "Remediation:\n"
            "• Confirm Nmap is installed\n"
            "• Default path: C:\\Program Files (x86)\\Nmap\\nmap.exe\n"
            "• Reinstall Nmap if missing"
        ))
        return findings

    args = [
        nmap_path,
        "-T4",
        "--top-ports", "100",
        "--open",
        "--reason",
        target
    ]

    try:
        result = subprocess.run(
            args,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=300
        )

        output = result.stdout.lower()
        ports = re.findall(r"(\d+/tcp)\s+open\s+(\S+)", output)

        for port, service in ports:
            findings.append(finding(
                f"Open Network Port Identified: {port}",
                "LOW",
                "3.5",
                f"SimeonAI identified exposed service '{service}' on {target}.\n"
                "Recommendation:\n"
                "• Validate business necessity\n"
                "• Restrict exposure using firewall rules\n"
                "• Disable service if not required"
            ))

        if not findings:
            findings.append(finding(
                "Minimal Network Exposure Detected",
                "INFO",
                "0.0",
                "SimeonAI quick scan did not identify exposed services "
                "among the top 100 commonly targeted ports."
            ))

    except subprocess.TimeoutExpired:
        findings.append(finding(
            "Nmap Quick Scan Timeout",
            "LOW",
            "2.0",
            "Scan exceeded execution limits. Reduce scope or scan fewer targets."
        ))

    except Exception as e:
        findings.append(finding(
            "Nmap Quick Scan Error",
            "LOW",
            "3.1",
            str(e)
        ))

    return findings


# 🌐 SDN / DOMAIN INTELLIGENCE MODULE

import requests
import dns.resolver
import whois
import ssl
import socket



# MAIN SDN CHECK ENGINE

def run_web_infra_checks(domain):
    findings = []
    findings.append(check_doh(domain))
    findings.append(get_dns_records(domain))
    findings.append(check_dnssec(domain))
    findings.append(get_domain_info(domain))
    findings.append(check_domain_reputation(domain))
    findings.append(check_http_versions(domain))
    return findings


# DNS over HTTPS 
def check_doh(domain):
    try:
        r = requests.get(f"https://dns.google/resolve?name={domain}", timeout=5)
        if r.status_code == 200:
            return {"Check": "DNS over HTTPS", "Result": "Supported (Google DoH Responded)"}
    except:
        pass
    return {"Check": "DNS over HTTPS", "Result": "Not confirmed"}


# DNS Records 
def get_dns_records(domain):
    record_types = ["A", "AAAA", "MX", "NS", "TXT", "CNAME"]
    results = {}

    for rtype in record_types:
        try:
            answers = dns.resolver.resolve(domain, rtype)
            results[rtype] = [str(a) for a in answers]
        except:
            results[rtype] = []

    return {"Check": "DNS Records", "Result": results}


# DNSSEC 
def check_dnssec(domain):
    try:
        dns.resolver.resolve(domain, "DNSKEY")
        return {"Check": "DNSSEC", "Result": "Enabled"}
    except:
        return {"Check": "DNSSEC", "Result": "Not Enabled"}


# Domain Info (WHOIS + RDAP Fallback)
import whois
import requests

def extract_root_domain(domain):
    domain = domain.replace("http://", "").replace("https://", "").split("/")[0]
    parts = domain.split(".")
    if len(parts) > 2:
        return ".".join(parts[-2:])
    return domain


def get_domain_info(domain):
    root_domain = extract_root_domain(domain)

    # TRY WHOIS FIRST 
    try:
        w = whois.whois(root_domain)

        if w and w.domain_name:
            return {
                "Check": "Domain Info",
                "Result": {
                    "Source": "WHOIS",
                    "Domain": root_domain,
                    "Registrar": w.registrar or "Unknown",
                    "Creation Date": str(w.creation_date),
                    "Expiration Date": str(w.expiration_date),
                    "Name Servers": w.name_servers,
                },
            }
    except Exception:
        pass

    # RDAP FALLBACK 
    try:
        r = requests.get(f"https://rdap.org/domain/{root_domain}", timeout=6)
        data = r.json()

        registrar = None
        if "entities" in data:
            for e in data["entities"]:
                if "roles" in e and "registrar" in e["roles"]:
                    registrar = e.get("vcardArray", [["", []]])[1][1][3]

        creation = None
        for event in data.get("events", []):
            if event.get("eventAction") == "registration":
                creation = event.get("eventDate")

        return {
            "Check": "Domain Info",
            "Result": {
                "Source": "RDAP",
                "Domain": root_domain,
                "Registrar": registrar or "Unknown",
                "Creation Date": creation or "Unknown",
                "Status": data.get("status", []),
            },
        }
    except Exception:
        return {
            "Check": "Domain Info",
            "Result": {
                "Domain": root_domain,
                "Error": "WHOIS & RDAP lookup failed"
            },
        }


# Reputation Logic
def check_domain_reputation(domain):
    suspicious = ["dev", "test", "staging", "internal"]
    if any(word in domain.lower() for word in suspicious):
        return {"Check": "Domain Reputation", "Result": "Possible non-production environment"}
    return {"Check": "Domain Reputation", "Result": "No obvious red flags"}


# HTTP Version Check (TLS + ALPN) 
def check_http_versions(domain):
    try:
        context = ssl.create_default_context()
        context.set_alpn_protocols(["h2", "http/1.1"])

        with socket.create_connection((domain, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as ssock:
                protocol = ssock.selected_alpn_protocol()

        if protocol == "h2":
            return {"Check": "HTTP Protocols", "Result": "HTTP/2 Supported"}
        elif protocol == "http/1.1":
            return {"Check": "HTTP Protocols", "Result": "Only HTTP/1.1 Supported"}
        else:
            return {"Check": "HTTP Protocols", "Result": "Could not determine"}
    except:
        return {"Check": "HTTP Protocols", "Result": "Connection failed"}



# NETWORK & SERVER INTEL

import socket, ssl, subprocess, requests, dns.resolver, datetime, whois



# NETWORK + SERVER INTEL

def run_network_server_intel(domain):
    findings = []
    try:
        ip = socket.gethostbyname(domain)
    except:
        return [{"Check": "IP Resolution", "Result": "Failed"}]

    findings.append({"Check": "IP Info", "Result": ip})

    # Open Ports 
    open_ports = []
    for port in [21,22,25,53,80,110,139,143,443,445,3389,8080]:
        s = socket.socket()
        s.settimeout(1)
        if s.connect_ex((ip, port)) == 0:
            open_ports.append(port)
        s.close()
    findings.append({"Check": "Open Ports", "Result": open_ports or "None detected"})

    # Server Info 
    try:
        r = requests.get(f"http://{domain}", timeout=5)
        findings.append({"Check": "Server Info", "Result": r.headers.get("Server","Unknown")})
    except:
        findings.append({"Check": "Server Info", "Result": "Unavailable"})

    # SSL Expiry 
    try:
        ctx = ssl.create_default_context()
        with ctx.wrap_socket(socket.socket(), server_hostname=domain) as s:
            s.connect((domain,443))
            cert = s.getpeercert()
            expiry = datetime.datetime.strptime(cert['notAfter'], "%b %d %H:%M:%S %Y %Z")
            days = (expiry - datetime.datetime.utcnow()).days
            findings.append({"Check": "SSL Expiry", "Result": f"{days} days left"})
            findings.append({"Check": "TLS Cipher", "Result": s.cipher()})
    except:
        findings.append({"Check": "SSL/TLS", "Result": "Failed"})

    # Traceroute
    try:
        tr = subprocess.check_output(["tracert" if "win" in subprocess.os.name else "traceroute", domain], text=True)
        findings.append({"Check": "Traceroute", "Result": "Route captured"})
    except:
        findings.append({"Check": "Traceroute", "Result": "Failed"})

    # WHOIS 
    try:
        w = whois.whois(domain)
        findings.append({"Check": "WHOIS", "Result": w.registrar})
    except:
        findings.append({"Check": "WHOIS", "Result": "Lookup failed"})

    # TXT 
    try:
        txt = dns.resolver.resolve(domain,'TXT')
        findings.append({"Check": "TXT Records", "Result": [r.to_text() for r in txt]})
    except:
        findings.append({"Check": "TXT Records", "Result": "None"})

    # ASN
    try:
        asn = requests.get(f"https://api.hackertarget.com/aslookup/?q={ip}").text.strip()
        findings.append({"Check": "ASN Lookup", "Result": asn})
    except:
        findings.append({"Check": "ASN Lookup", "Result": "Failed"})

    return findings



# ASSOCIATED HOST
import socket
import dns.resolver
import requests
from tabulate import tabulate

#  DOMAIN BASE EXTRACTION
def extract_base(domain):
    return domain.replace("www.", "").split(".")[0]


#  DNS RECORD ENUMERATION
def dns_record_enum(domain):
    print("[*] Enumerating DNS records...")
    hosts = set()

    try:
        for r in dns.resolver.resolve(domain, "NS"):
            hosts.add(str(r.target).rstrip("."))

        for r in dns.resolver.resolve(domain, "MX"):
            hosts.add(str(r.exchange).rstrip("."))

    except:
        pass

    return hosts


# DEEP SUBDOMAIN WORDLIST 
SUBDOMAIN_WORDLIST = [
    "ns1", "ns2", "mail", "webmail", "ftp", "cpanel", "whm",
    "webdisk", "autodiscover", "vpn", "portal", "secure",
    "api", "dev", "test", "staging", "ibank", "ibank-dr"
]

def deep_subdomain_enum(domain):
    print("[*] Deep subdomain enumeration...")
    found = set()

    for sub in SUBDOMAIN_WORDLIST:
        full = f"{sub}.{domain}"
        try:
            socket.gethostbyname(full)
            found.add(full)
        except:
            pass

    return found


# COUNTRY DOMAIN CORRELATION ---------------- #
COUNTRY_TLDS = ["ng", "gh", "ug", "rw", "sl", "ke", "tz", "ci" "lr"]

def country_domain_expansion(base):
    print("[*] Country domain expansion...")
    domains = set()

    for cc in COUNTRY_TLDS:
        domains.add(f"{base}.{cc}")
        domains.add(f"{base}bank.{cc}")
        domains.add(f"{base}.co.{cc}")

    return domains


#  BRAND SHORTNAME VARIANTS
def brand_shortnames(base):
    print("[*] Brand abbreviation discovery...")
    variants = set()
    variants.add(base[:3] + ".sl")
    variants.add(base[:3] + ".com")
    return variants


# VALIDATE DOMAINS
def validate(domains):
    valid = set()
    for d in domains:
        try:
            socket.gethostbyname(d)
            valid.add(d)
        except:
            pass
    return valid



# MAIN ENGINE
def run_associated_host_discovery(target):
    print("\n[+] Running Associated Infrastructure Discovery...\n")

    domain = target.replace("www.", "").strip()
    base = extract_base(domain)

    all_hosts = set()

    all_hosts |= dns_record_enum(domain)
    all_hosts |= deep_subdomain_enum(domain)
    all_hosts |= validate(country_domain_expansion(base))
    all_hosts |= validate(brand_shortnames(base))

    # remove root
    all_hosts.discard(domain)

    if not all_hosts:
        print("[!] No associated infrastructure discovered.")
        return []

    table = [["—", h] for h in sorted(all_hosts)]
    print(tabulate(table, headers=["IP Address", "Associated Host"], tablefmt="grid"))

    return list(all_hosts)


# NMAP DEEP ENTERPRISE SCAN (STABLE)
import subprocess
import re

def analyze_nmap(target):
    findings = []

    speak(f"Running SimeonAI deep enterprise Nmap security assessment on {target}")

    nmap_path = ensure_nmap_installed()
    if not nmap_path:
        findings.append(finding(
            "Nmap Not Available",
            "CRITICAL",
            "9.8",
            "Nmap executable could not be located."
        ))
        return findings

    # PHASE 1: Fast Port & Service Discovery
    fast_scan_args = [
        nmap_path,
        "-sS",
        "-sV",
        "-Pn",
        "-T3",              # More stable than T4
        "--open",
        "--reason",
        "--max-retries", "2",
        "--host-timeout", "10m",
        target
    ]

    try:
        fast_result = subprocess.run(
            fast_scan_args,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=900
        )

        output = fast_result.stdout.lower()

        # Extract open ports properly
        ports = re.findall(r"(\d+/tcp)\s+open\s+([^\s]+)", output)

        for port, service in ports:
            findings.append(finding(
                f"Exposed Network Service: {port}",
                "MEDIUM",
                "5.3",
                f"Service detected: {service}\n"
                "Recommendation:\n"
                "• Restrict exposure via firewall\n"
                "• Harden configuration\n"
                "• Disable if unnecessary"
            ))

        # PHASE 2: Targeted Script Scan (Only if ports found)
        if ports:
            script_scan_args = [
                nmap_path,
                "-sV",
                "--script", "default,safe,vuln",
                "--script-args", "unsafe=0",
                "-T3",
                "--max-retries", "2",
                target
            ]

            script_result = subprocess.run(
                script_scan_args,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=900
            )

            script_output = script_result.stdout.lower()

            if "vulnerable" in script_output:
                findings.append(finding(
                    "Confirmed Vulnerability Identified",
                    "HIGH",
                    "8.6",
                    "NSE scripts confirmed one or more vulnerabilities."
                ))

            if any(x in script_output for x in ["anonymous login", "authentication bypass"]):
                findings.append(finding(
                    "Weak Authentication Controls Detected",
                    "HIGH",
                    "8.2",
                    "Weak or misconfigured authentication detected."
                ))

        # Legacy Service Detection
        if any(s in output for s in ["ftp", "telnet", "rlogin", "rexec"]):
            findings.append(finding(
                "Insecure Legacy Service Detected",
                "HIGH",
                "7.5",
                "Legacy plaintext service exposed."
            ))

        # OS Detection (Optional / Non-blocking) 
        try:
            os_scan = subprocess.run(
                [nmap_path, "-O", "-Pn", target],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=600
            )
            if "running:" in os_scan.stdout.lower():
                findings.append(finding(
                    "Operating System Fingerprinting Successful",
                    "LOW",
                    "3.7",
                    "Target OS fingerprinted."
                ))
        except:
            pass  # OS detection should never break scan

        if not findings:
            findings.append(finding(
                "No Significant Network Exposure",
                "INFO",
                "0.0",
                "No major exposed services detected."
            ))

    except subprocess.TimeoutExpired:
        findings.append(finding(
            "Nmap Scan Timeout",
            "LOW",
            "2.0",
            "Scan exceeded allowed execution time."
        ))

    except Exception as e:
        findings.append(finding(
            "Nmap Execution Error",
            "LOW",
            "3.1",
            str(e)
        ))

    return findings



# CLOUD SECURITY ASSESSMENT (ENTERPRISE STYLE)
def analyze_cloud_assets():
    speak("Starting enterprise cloud security assessment.")
    findings = []

    speak("Enter organization primary domain (e.g., example.com)")
    domain = clean_input(input("Domain > ")).lower().strip()

    if not domain:
        speak("No domain provided. Cloud scan aborted.")
        return findings

    base_host = domain.split(".")[0]



    # PHASE 1 — CLOUD STORAGE EXPOSURE

    speak("Phase 1: Checking cloud storage exposure.")

    bucket_names = [
        domain.replace(".", "-"),
        domain.replace(".", ""),
        f"{base_host}-backup",
        f"{base_host}-data",
        f"{base_host}-files",
        f"{base_host}-storage",
        f"{base_host}-dev",
        f"{base_host}-prod"
    ]

    for bucket in bucket_names:
        try:
            url = f"http://{bucket}.s3.amazonaws.com"
            r = requests.get(url, timeout=6)

            if "ListBucketResult" in r.text:
                findings.append(finding(
                    "Public S3 Bucket — Object Listing Enabled",
                    "CRITICAL", "9.5",
                    f"Affected Asset: {url}"
                ))

            elif r.status_code == 403:
                findings.append(finding(
                    "S3 Bucket Exists (Access Restricted)",
                    "INFO", "0.0",
                    f"Bucket confirmed but listing blocked: {bucket}"
                ))
        except:
            pass

    # Azure
    azure_urls = [
        f"https://{base_host}.blob.core.windows.net",
        f"https://{base_host}storage.blob.core.windows.net"
    ]

    for url in azure_urls:
        try:
            r = requests.get(url, timeout=6)
            if "<EnumerationResults>" in r.text:
                findings.append(finding(
                    "Public Azure Blob Container",
                    "CRITICAL", "9.3",
                    f"Affected Asset: {url}"
                ))
        except:
            pass

    # GCP
    try:
        gcp_url = f"https://storage.googleapis.com/{domain}"
        r = requests.get(gcp_url, timeout=6)
        if "<ListBucketResult>" in r.text:
            findings.append(finding(
                "Public GCP Storage Bucket",
                "CRITICAL", "9.4",
                f"Affected Asset: {gcp_url}"
            ))
    except:
        pass


    # PHASE 2 — EXPOSED CLOUD APPLICATION FILES
    
    speak("Phase 2: Checking exposed cloud application files.")

    sensitive_paths = [
        "/.env",
        "/config.json",
        "/settings.py",
        "/backup.zip",
        "/db.sql"
    ]

    for path in sensitive_paths:
        try:
            full_url = f"http://{domain}{path}"
            r = requests.get(full_url, timeout=5)

            if r.status_code == 200 and len(r.text) > 50:
                findings.append(finding(
                    "Exposed Cloud Application File",
                    "CRITICAL", "9.2",
                    f"Affected Asset: {full_url}\n"
                    "Exposure Type: Publicly accessible sensitive file"
                ))
        except:
            pass


    # PHASE 3 — METADATA / SSRF EXPOSURE CHECK
    
    speak("Phase 3: Checking metadata endpoint exposure.")

    metadata_urls = [
        "http://169.254.169.254/latest/meta-data/",
        "http://169.254.169.254/metadata/instance"
    ]

    for url in metadata_urls:
        try:
            r = requests.get(url, timeout=3)
            if r.status_code == 200:
                findings.append(finding(
                    "Cloud Metadata Endpoint Accessible",
                    "HIGH", "8.7",
                    "Instance metadata service reachable — SSRF risk."
                ))
        except:
            pass

    # PHASE 4 — KUBERNETES EXPOSURE
    
    speak("Phase 4: Checking Kubernetes API exposure.")

    try:
        ip = socket.gethostbyname(domain)
        for port in [6443, 8080, 10250]:
            s = socket.socket()
            s.settimeout(2)
            if s.connect_ex((ip, port)) == 0:
                findings.append(finding(
                    "Exposed Kubernetes API Port",
                    "HIGH", "8.6",
                    f"Affected Asset: {ip}:{port}"
                ))
            s.close()
    except:
        pass

    
    # PHASE 5 — CLOUD PROVIDER IDENTIFICATION

    speak("Phase 5: Identifying cloud hosting provider.")

    try:
        ip = socket.gethostbyname(domain)

        if ip.startswith(("52.", "54.", "3.")):
            findings.append(finding("Hosted on AWS Infrastructure", "INFO", "0.0", ip))
        elif ip.startswith(("20.", "40.")):
            findings.append(finding("Hosted on Microsoft Azure", "INFO", "0.0", ip))
        elif ip.startswith(("34.", "35.")):
            findings.append(finding("Hosted on Google Cloud", "INFO", "0.0", ip))
    except:
        pass

    if not findings:
        findings.append(finding(
            "Cloud Exposure Summary",
            "INFO", "0.0",
            "No externally observable cloud misconfigurations detected."
        ))

    return findings

# LIGHTWEIGHT WEB TECH FINGERPRINT
def detect_web_technologies_light(url):
    import requests
    import re

    findings = []
    technologies = {}

    try:
        if not url.startswith(("http://", "https://")):
            url = "http://" + url

        r = requests.get(url, timeout=8, headers={"User-Agent": "Mozilla/5.0"})
        headers = r.headers
        html = r.text.lower()

        
        # 🔹 SERVER HEADER
        
        if "Server" in headers:
            technologies["Server"] = headers["Server"]

        if "X-Powered-By" in headers:
            technologies["X-Powered-By"] = headers["X-Powered-By"]

        
        # CMS DETECTION
        
        if "wp-content" in html or "wordpress" in html:
            technologies["WordPress"] = "Detected"

        if "drupal.settings" in html:
            technologies["Drupal"] = "Detected"

        if "joomla" in html:
            technologies["Joomla"] = "Detected"


        # JAVASCRIPT LIBRARIES
        
        if "jquery" in html:
            match = re.search(r'jquery[.-](\d+\.\d+(\.\d+)?)', html)
            technologies["jQuery"] = match.group(1) if match else "Detected"

        if "react" in html:
            technologies["React"] = "Detected"

        if "vue" in html:
            technologies["Vue.js"] = "Detected"

        
        # BACKEND LANGUAGES

        if "php" in headers.get("X-Powered-By", "").lower():
            technologies["PHP"] = headers["X-Powered-By"]

        if "asp.net" in headers.get("X-Powered-By", "").lower():
            technologies["ASP.NET"] = headers["X-Powered-By"]

        
        # CDN / PROTECTION
        
        if "cloudflare" in headers.get("Server", "").lower():
            technologies["Cloudflare"] = "CDN/Protection"

        if "akamai" in headers.get("Server", "").lower():
            technologies["Akamai"] = "CDN"

        
        # META GENERATOR
        
        meta_gen = re.search(r'<meta name="generator" content="([^"]+)"', html)
        if meta_gen:
            technologies["Generator"] = meta_gen.group(1)


        # SAVE FINDING
        
        if technologies:
            tech_list = "\n".join(f"• {k}: {v}" for k, v in technologies.items())
            findings.append(finding(
                "Web Technology Stack Identified",
                "INFO",
                "0.0",
                tech_list
            ))

    except:
        pass

    return findings

# RISK ISSUES ENGINE
def run_risk_issues(target):
    speak("Running Risk Issues vulnerability engine.")
    findings = []

    target = target.replace("http://", "").replace("https://", "").strip()

    
    # HTTP SECURITY HEADER CHECK
    
    try:
        r = requests.get(f"http://{target}", timeout=6)

        missing_headers = []
        required = [
            "X-Frame-Options",
            "Content-Security-Policy",
            "Strict-Transport-Security",
            "X-Content-Type-Options"
        ]

        for h in required:
            if h not in r.headers:
                missing_headers.append(h)

        if missing_headers:
            findings.append(finding(
                "Missing Security Headers",
                "MEDIUM",
                "6.5",
                f"Missing headers: {', '.join(missing_headers)}"
            ))
    except:
        pass


    # HTTP → HTTPS REDIRECT CHECK
    
    try:
        r = requests.get(f"http://{target}", allow_redirects=False, timeout=6)
        if "https://" not in r.headers.get("Location", ""):
            findings.append(finding(
                "HTTP Not Redirecting to HTTPS",
                "HIGH",
                "8.1",
                "Site allows unencrypted HTTP traffic."
            ))
    except:
        pass

    
    # ADMIN PANEL EXPOSURE
    admin_paths = ["/admin", "/administrator", "/wp-admin", "/login"]

    for path in admin_paths:
        try:
            url = f"http://{target}{path}"
            r = requests.get(url, timeout=5)

            if r.status_code in [200, 401, 403]:
                findings.append(finding(
                    "Exposed Admin Interface",
                    "HIGH",
                    "8.0",
                    f"Administrative endpoint discovered: {url}"
                ))
        except:
            pass

    
    # DIRECTORY LISTING
    try:
        r = requests.get(f"http://{target}/uploads/", timeout=5)
        if "Index of /" in r.text:
            findings.append(finding(
                "Directory Listing Enabled",
                "HIGH",
                "8.2",
                "Public file listing detected in /uploads/"
            ))
    except:
        pass


    # SERVER HEADER DISCLOSURE
    try:
        r = requests.get(f"http://{target}", timeout=6)
        if "Server" in r.headers:
            findings.append(finding(
                "Server Version Disclosure",
                "LOW",
                "4.3",
                f"Server header exposed: {r.headers['Server']}"
            ))
    except:
        pass


    # TECHNOLOGY STACK RISK ANALYSIS (LIGHTWEIGHT + VERSION AWARE)
    try:
        tech_findings = detect_web_technologies_light(target)

        if tech_findings:
            findings.extend(tech_findings)

            tech_text = " ".join(str(f).lower() for f in tech_findings)

            # WordPress
            if "wordpress" in tech_text:
                findings.append(finding(
                    "CMS Detected — WordPress Attack Surface",
                    "MEDIUM",
                    "6.8",
                    "WordPress identified. Common attack surface includes plugin/theme exploits, "
                    "XML-RPC abuse, brute-force login attempts, and outdated components."
                ))

            # PHP
            if "php" in tech_text:
                findings.append(finding(
                    "Server-Side Language Exposure — PHP",
                    "LOW",
                    "4.0",
                    "PHP detected in the stack. Misconfigurations or outdated versions may expose "
                    "RCE, file inclusion, or deserialization vulnerabilities."
                ))

            # Apache
            if "apache" in tech_text:
                findings.append(finding(
                    "Web Server Technology Identified — Apache",
                    "LOW",
                    "3.8",
                    "Apache server identified. Version disclosure enables targeted exploit attempts "
                    "against known server vulnerabilities."
                ))

            # jQuery
            if "jquery" in tech_text:
                findings.append(finding(
                    "Client-Side Library Identified — jQuery",
                    "LOW",
                    "3.5",
                    "jQuery library detected. Older versions are associated with XSS and DOM-based "
                    "manipulation vulnerabilities if not updated."
                ))

            # Version Exposure Risk
            if "(" in tech_text and ")" in tech_text:
                findings.append(finding(
                    "Technology Version Disclosure",
                    "INFO",
                    "0.0",
                    "One or more technologies expose version information. Version leakage "
                    "allows attackers to map known CVEs to the environment."
                ))

    except Exception as e:
        print(f"[Tech Risk Engine Error] {e}")


    # SUMMARY IF NO ISSUES
    if not findings:
        findings.append(finding(
            "Risk Issues Summary",
            "INFO",
            "0.0",
            "No high-confidence IT risk vulnerabilities detected."
        ))

    return findings


# RECON ENGINE
def run_recon(target):

    import socket
    import requests
    import re

    speak("Running reconnaissance and attack surface mapping.")
    findings = []

    target = target.replace("http://", "").replace("https://", "").strip()


    # PASSIVE SUBDOMAIN OSINT SOURCES
    def fetch_subdomains_crtsh(domain):
        subs = set()
        try:
            url = f"https://crt.sh/?q=%25.{domain}&output=json"
            r = requests.get(url, timeout=15)

            if r.status_code == 200:
                data = r.json()
                for entry in data:
                    names = entry.get("name_value", "")
                    for n in names.split("\n"):
                        if domain in n:
                            subs.add(n.strip().lower())
        except:
            pass
        return subs

    def fetch_subdomains_hackertarget(domain):
        subs = set()
        try:
            url = f"https://api.hackertarget.com/hostsearch/?q={domain}"
            r = requests.get(url, timeout=10)

            if r.status_code == 200 and "error" not in r.text.lower():
                for line in r.text.splitlines():
                    sub = line.split(",")[0].strip()
                    if domain in sub:
                        subs.add(sub.lower())
        except:
            pass
        return subs

    def fetch_subdomains_rapiddns(domain):
        subs = set()
        try:
            url = f"https://rapiddns.io/subdomain/{domain}?full=1"
            r = requests.get(url, timeout=10)

            matches = re.findall(rf'([\w\.-]+\.{domain})', r.text)
            for m in matches:
                subs.add(m.lower())
        except:
            pass
        return subs

    
    # SUBDOMAIN ENUMERATION (DNS brute + OSINT)
    found_subs = set()

    # DNS brute
    common_subs = ["www", "mail", "vpn", "dev", "test", "staging", "api", "portal", "admin"]
    for sub in common_subs:
        host = f"{sub}.{target}"
        try:
            socket.gethostbyname(host)
            found_subs.add(host)
        except:
            pass

    # Passive OSINT
    speak("Collecting subdomains from OSINT sources.")
    found_subs.update(fetch_subdomains_crtsh(target))
    found_subs.update(fetch_subdomains_hackertarget(target))
    found_subs.update(fetch_subdomains_rapiddns(target))

    # Save results
    for sub in sorted(found_subs):
        findings.append(finding(
            "Discovered Subdomain",
            "INFO",
            "0.0",
            f"Subdomain resolved: {sub}"
        ))


    # SUBDOMAIN ENUMERATION (DNS brute light)
    common_subs = ["www", "mail", "vpn", "dev", "test", "staging", "api", "portal", "admin"]
    for sub in common_subs:
        host = f"{sub}.{target}"
        try:
            socket.gethostbyname(host)
            findings.append(finding(
                "Discovered Subdomain",
                "INFO",
                "0.0",
                f"Subdomain resolved: {host}"
            ))
        except:
            pass

    # DNS MISCONFIG CHECK (SPF / DMARC)
    try:
        import dns.resolver

        try:
            spf = dns.resolver.resolve(target, 'TXT')
            spf_records = [str(r) for r in spf if "v=spf1" in str(r)]
            if not spf_records:
                findings.append(finding("SPF Record Missing", "LOW", "3.0", "No SPF record found."))
        except:
            findings.append(finding("SPF Record Missing", "LOW", "3.0", "No SPF record found."))

        try:
            dmarc = dns.resolver.resolve(f"_dmarc.{target}", 'TXT')
        except:
            findings.append(finding("DMARC Record Missing", "LOW", "3.0", "No DMARC policy found."))
    except:
        pass


    # ZONE TRANSFER TEST
    
    try:
        import dns.query
        import dns.zone

        ns_records = dns.resolver.resolve(target, 'NS')
        for ns in ns_records:
            try:
                zone = dns.zone.from_xfr(dns.query.xfr(str(ns.target), target, timeout=5))
                if zone:
                    findings.append(finding(
                        "DNS Zone Transfer Enabled",
                        "HIGH",
                        "8.0",
                        f"Zone transfer allowed from nameserver {ns}"
                    ))
            except:
                pass
    except:
        pass

    
    # WAF / CDN DETECTION
    try:
        r = requests.get(f"http://{target}", timeout=6)
        headers = str(r.headers).lower()

        if "cloudflare" in headers:
            findings.append(finding("CDN Detected — Cloudflare", "INFO", "0.0", "Traffic routed via Cloudflare."))
        if "akamai" in headers:
            findings.append(finding("CDN Detected — Akamai", "INFO", "0.0", "Traffic routed via Akamai."))
        if "sucuri" in headers or "x-sucuri" in headers:
            findings.append(finding("WAF Detected — Sucuri", "INFO", "0.0", "Web Application Firewall detected."))
    except:
        pass

    
    # OPEN DIRECTORY DISCOVERY
    
    dirs = ["/uploads/", "/backup/", "/files/", "/images/", "/docs/"]
    for d in dirs:
        try:
            r = requests.get(f"http://{target}{d}", timeout=5)
            if "Index of /" in r.text:
                findings.append(finding(
                    "Open Directory Listing",
                    "MEDIUM",
                    "6.0",
                    f"Directory listing enabled: {d}"
                ))
        except:
            pass


    # 6️⃣ ROBOTS.TXT & SITEMAP LEAKAGE
    
    try:
        r = requests.get(f"http://{target}/robots.txt", timeout=5)
        if r.status_code == 200:
            findings.append(finding(
                "Robots.txt Discovered",
                "INFO",
                "0.0",
                "Robots file may reveal hidden paths:\n" + r.text[:500]
            ))
    except:
        pass

    try:
        r = requests.get(f"http://{target}/sitemap.xml", timeout=5)
        if r.status_code == 200:
            findings.append(finding(
                "Sitemap Exposed",
                "INFO",
                "0.0",
                "Sitemap reveals application structure."
            ))
    except:
        pass

    
    # BACKUP FILE DISCOVERY
    backups = [".zip", ".tar", ".gz", ".bak", ".old"]
    names = ["backup", "site", "db", "wwwroot"]

    for name in names:
        for ext in backups:
            try:
                url = f"http://{target}/{name}{ext}"
                r = requests.get(url, timeout=5)
                if r.status_code == 200 and len(r.content) > 100:
                    findings.append(finding(
                        "Exposed Backup File",
                        "CRITICAL",
                        "9.0",
                        f"Backup file accessible: {url}"
                    ))
            except:
                pass

    
    # API ENDPOINT DISCOVERY (IMPROVED)
    
    api_paths = ["/api", "/api/v1", "/rest", "/graphql", "/swagger"]

    for p in api_paths:
        for scheme in ["http", "https"]:
            try:
                url = f"{scheme}://{target}{p}"
                r = requests.get(url, timeout=6, allow_redirects=True)

                if r.status_code in [200, 401, 403]:
                    findings.append(finding(
                        "API Endpoint Discovered",
                        "INFO",
                        "0.0",
                        f"API endpoint accessible: {r.url} | Status Code: {r.status_code}"
                    ))
                    break
            except:
                pass

    
    # SUMMARY (ONLY ONCE, END OF ENGINE)
    if not findings:
        findings.append(finding(
            "Recon Summary",
            "INFO",
            "0.0",
            "No major recon exposures identified."
        ))

    return findings   # ✅ ONLY RETURN IN THE WHOLE FUNCTION



# NETWORK INTELLIGENCE

import socket
import subprocess
import requests
import ipaddress
import dns.resolver
import platform
import ssl

HEADERS = {"User-Agent": "Mozilla/5.0"}
TIMEOUT = 8



# Helper: Resolve domain → IP

def resolve_target(target):
    try:
        return socket.gethostbyname(target)
    except:
        return target


# Reverse IP Lookup

def reverse_ip_lookup(ip):
    try:
        host, aliases, _ = socket.gethostbyaddr(ip)
        return {"host": host, "aliases": aliases}
    except:
        return {"error": "No PTR record"}



# Cross-platform IP Range Scanner

def ip_range_scan(cidr):
    active = []
    os_name = platform.system()

    for ip in ipaddress.IPv4Network(cidr, strict=False):
        cmd = ["ping", "-n", "1", "-w", "1000", str(ip)] if os_name == "Windows" \
              else ["ping", "-c", "1", "-W", "1", str(ip)]

        if subprocess.call(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) == 0:
            active.append(str(ip))

    return {"active_hosts": active}



# RDAP Lookup (Official registry data)
def rdap_lookup(target):
    try:
        ip = resolve_target(target)
        r = requests.get(f"https://rdap.org/ip/{ip}", headers=HEADERS, timeout=TIMEOUT)
        return r.json()
    except:
        return {"error": "RDAP lookup failed"}



# NTP Exposure Check (no ntpq dependency)
def ntp_info_check(target):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(3)
        sock.sendto(b'\x1b' + 47 * b'\0', (target, 123))
        data, _ = sock.recvfrom(1024)
        return {"ntp_response": bool(data)}
    except:
        return {"ntp_response": False}


# IPv6 Reachability

def ipv6_check(domain):
    try:
        answers = dns.resolver.resolve(domain, 'AAAA')
        return {"ipv6_addresses": [str(a) for a in answers]}
    except:
        return {"ipv6_addresses": []}


# BGP Route Intelligence

def bgp_route_analysis(target):
    try:
        ip = resolve_target(target)
        r = requests.get(f"https://api.bgpview.io/ip/{ip}", headers=HEADERS, timeout=TIMEOUT)
        return r.json()
    except:
        return {"error": "BGP lookup failed"}



# CDN / Hosting Provider Detection

def cdn_detection(domain):
    try:
        ip = resolve_target(domain)
        r = requests.get(f"http://ip-api.com/json/{ip}", headers=HEADERS, timeout=TIMEOUT)
        return {"ip": ip, "org": r.json().get("org")}
    except:
        return {"error": "CDN detection failed"}



# Reverse DNS (Improved & Reliable)

import socket

def reverse_dns_scan(ip):
    result = {
        "ip": ip,
        "reverse_dns": None,
        "aliases": [],
        "resolved_ips": [],
        "status": "unknown"
    }

    try:
        # Set timeout so it never hangs your engine
        socket.setdefaulttimeout(5)

        hostname, aliases, resolved_ips = socket.gethostbyaddr(ip)

        result["reverse_dns"] = hostname
        result["aliases"] = aliases
        result["resolved_ips"] = resolved_ips
        result["status"] = "success"

    except socket.herror:
        result["status"] = "no_ptr_record"
        result["error"] = "No PTR record found"

    except socket.gaierror:
        result["status"] = "invalid_ip"
        result["error"] = "Invalid IP address"

    except socket.timeout:
        result["status"] = "timeout"
        result["error"] = "Reverse DNS lookup timed out"

    except Exception as e:
        result["status"] = "error"
        result["error"] = str(e)

    return result



# Timezone Detection
def timezone_detection(target):
    try:
        ip = resolve_target(target)
        r = requests.get(f"http://ip-api.com/json/{ip}", headers=HEADERS, timeout=TIMEOUT)
        return {"timezone": r.json().get("timezone")}
    except:
        return {"timezone": "Unknown"}



# Geo-DNS Footprint
def geo_dns(domain):
    results = {}
    for server in ["8.8.8.8", "1.1.1.1"]:
        resolver = dns.resolver.Resolver()
        resolver.nameservers = [server]
        try:
            answers = resolver.resolve(domain, 'A')
            results[server] = [str(a) for a in answers]
        except:
            results[server] = []
    return {"geo_dns": results}



# SPF Record Extractor
def spf_networks(domain):
    try:
        answers = dns.resolver.resolve(domain, 'TXT')
        for r in answers:
            txt = str(r)
            if "v=spf1" in txt:
                return {"spf_record": txt}
    except:
        pass
    return {"spf_record": "Not found"}


# WHOIS (Internet-Based, No Local Dependency)
import requests

def whois_lookup(target):
    result = {
        "target": target,
        "ip": None,
        "whois": None,
        "status": "unknown"
    }

    try:
        ip = resolve_target(target)
        if not ip:
            result["status"] = "resolution_failed"
            result["error"] = "Could not resolve target to IP"
            return result

        result["ip"] = ip

        url = f"https://rdap.org/ip/{ip}"

        r = requests.get(
            url,
            headers=HEADERS if "HEADERS" in globals() else {},
            timeout=TIMEOUT if "TIMEOUT" in globals() else 10
        )

        if r.status_code != 200:
            result["status"] = "http_error"
            result["error"] = f"RDAP server returned {r.status_code}"
            return result

        try:
            result["whois"] = r.json()
            result["status"] = "success"
        except ValueError:
            result["status"] = "invalid_response"
            result["error"] = "RDAP returned non-JSON response"

    except requests.Timeout:
        result["status"] = "timeout"
        result["error"] = "RDAP lookup timed out"

    except requests.RequestException as e:
        result["status"] = "request_failed"
        result["error"] = str(e)

    except Exception as e:
        result["status"] = "error"
        result["error"] = str(e)

    return result




# Traceroute (Cross-platform)

def traceroute(target):
    try:
        cmd = ["tracert", target] if platform.system() == "Windows" else ["traceroute", target]
        output = subprocess.getoutput(" ".join(cmd))
        return {"traceroute": output[:4000]}  # avoid huge reports
    except:
        return {"error": "Traceroute failed"}




# 🔥 FIRE SCAN — FULL SIMEONAI ORCHESTRATION ENGINE
# Runs ALL intelligence & security modules

import re
import ipaddress
import sys
import time



# TARGET CLASSIFIER

def classify_target(target):
    target = target.strip()

    try:
        ipaddress.ip_network(target, strict=False)
        return "cidr"
    except:
        pass

    try:
        ipaddress.ip_address(target)
        return "ip"
    except:
        pass

    if re.match(r"^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$", target):
        return "domain"

    return "unknown"


# FIRESCAN PROGRESS BAR
def update_progress(current, total, bar_length=40):
    percent = float(current) / total
    arrow = '█' * int(round(percent * bar_length))
    spaces = ' ' * (bar_length - len(arrow))

    sys.stdout.write(
        f'\r🔥 Firescan Progress: [{arrow}{spaces}] {int(percent*100)}% ({current}/{total})'
    )
    sys.stdout.flush()

    if current == total:
        print("\n")


# 🔥 FIRESCAN ENGINE
def firescan_engine(target):
    speak("🔥 FIRESCAN initiated. Running full-spectrum intelligence...")

    target = target.strip()
    target_type = classify_target(target)
    master_findings = {}

    total_steps = 10
    step = 0

    # ASSOCIATED INFRA
    step += 1; update_progress(step, total_steps)
    try:
        speak("Mapping associated infrastructure...")
        master_findings["associated_infra"] = run_associated_host_discovery(target)
    except Exception as e:
        master_findings["associated_infra"] = f"Failed: {e}"

    # NMAP
    step += 1; update_progress(step, total_steps)
    try:
        speak("Running deep network scan...")
        master_findings["nmap"] = analyze_nmap(target)
    except Exception as e:
        master_findings["nmap"] = f"Failed: {e}"

    # NETWORK & SERVER INTEL
    step += 1; update_progress(step, total_steps)
    try:
        speak("Running network & server intelligence...")
        master_findings["network_server_intel"] = run_network_server_intel(target)
    except Exception as e:
        master_findings["network_server_intel"] = f"Failed: {e}"

    # NETWORK INTEL
    step += 1; update_progress(step, total_steps)
    try:
        speak("Running BGP / RDAP / DNS intelligence...")
        master_findings["rdap"] = rdap_lookup(target)
        master_findings["bgp"] = bgp_route_analysis(target)
        master_findings["reverse_dns"] = reverse_dns_scan(resolve_target(target))
        master_findings["whois"] = whois_lookup(target)
    except Exception as e:
        master_findings["network_intel"] = f"Failed: {e}"

    # DOMAIN MODULES
    if target_type == "domain":
        step += 1; update_progress(step, total_steps)
        try:
            speak("Running reconnaissance...")
            master_findings["recon"] = run_recon(target)
        except Exception as e:
            master_findings["recon"] = f"Failed: {e}"

        step += 1; update_progress(step, total_steps)
        try:
            speak("Running SDN / domain intelligence...")
            master_findings["sdn"] = run_web_infra_checks(target)
        except Exception as e:
            master_findings["sdn"] = f"Failed: {e}"

        step += 1; update_progress(step, total_steps)
        try:
            speak("Running web application security scan...")
            master_findings["web_app"] = analyze_web_apps([f"http://{target}"])
        except Exception as e:
            master_findings["web_app"] = f"Failed: {e}"

    # RISK ENGINE
    step += 1; update_progress(step, total_steps)
    try:
        speak("Running risk issues engine...")
        master_findings["risk"] = run_risk_issues(target)
    except Exception as e:
        master_findings["risk"] = f"Failed: {e}"

    # CLOUD
    step += 1; update_progress(step, total_steps)
    try:
        speak("Running cloud exposure checks...")
        master_findings["cloud"] = analyze_cloud_assets()
    except Exception as e:
        master_findings["cloud"] = f"Failed: {e}"

    # PCI DSS
    step += 1; update_progress(step, total_steps)
    try:
        speak("Running PCI DSS checks...")
        pci_findings, _ = analyze_pcidss()
        master_findings["pcidss"] = pci_findings
    except Exception as e:
        master_findings["pcidss"] = f"Failed: {e}"

    # REPORT
    report = generate_report(target, master_findings, "FIRE_SCAN_FULL")
    speak(f"🔥 FIRESCAN complete. Master report generated: {report}")

    return master_findings



# CONFIGURATION FILE ANALYSIS
def analyze_config_file(config_path):
    speak("Starting configuration security analysis.")
    findings = []

    if not os.path.isfile(config_path):
        findings.append(
            finding(
                "Configuration File Error",
                "LOW",
                "3.0",
                "Provided configuration file path does not exist."
            )
        )
        return findings

    try:
        with open(config_path, errors="ignore") as f:
            data = f.read()
    except Exception as e:
        findings.append(
            finding(
                "Configuration File Read Error",
                "LOW",
                "3.1",
                str(e)
            )
        )
        return findings

    lines = data.splitlines()

    # AUTHENTICATION & AAA
    if not re.search(r"(aaa\s+new-model|tacacs|radius)", data, re.IGNORECASE):
        findings.append(
            finding(
                "Missing Centralized Authentication (AAA)",
                "HIGH",
                "7.8",
                "No AAA (TACACS+/RADIUS) configuration detected.\n"
                "Impact: Weak administrative access control and lack of accountability."
            )
        )

    plaintext_creds = []
    weak_creds = []

    for line in lines:
        m = re.search(
            r"(username\s+(\S+)\s+password\s+(\d+)?\s*(\S+))",
            line,
            re.IGNORECASE
        )
        if m:
            username = m.group(2)
            password = m.group(4)
            enc_type = m.group(3) if m.group(3) else "0"

            if enc_type in ["0", "7"]:
                masked = "*" * max(len(password) - 4, 0) + password[-4:]
                weak_creds.append(
                    f"User: {username}, Encryption Type: {enc_type}, Password: {masked}"
                )

    if weak_creds:
        findings.append(
            finding(
                "Plaintext or Weakly Encrypted Passwords",
                "CRITICAL",
                "9.2",
                "Weak or reversible credentials detected:\n" + "\n".join(weak_creds)
            )
        )

    # INSECURE MANAGEMENT PROTOCOLS
    insecure_mgmt = []

    for line in lines:
        if re.search(r"\btelnet\b", line, re.IGNORECASE):
            insecure_mgmt.append(line.strip())

    if insecure_mgmt:
        findings.append(
            finding(
                "Insecure Management Protocol Enabled",
                "HIGH",
                "7.5",
                "Telnet service detected:\n" + "\n".join(insecure_mgmt) +
                "\nRemediation: Disable Telnet and enforce SSH."
            )
        )

    http_mgmt = []

    for line in lines:
        if re.search(r"\bhttp\s+server\b", line, re.IGNORECASE):
            http_mgmt.append(line.strip())

    if http_mgmt:
        findings.append(
            finding(
                "Insecure Web Management Enabled",
                "MEDIUM",
                "6.4",
                "HTTP management interface enabled:\n" + "\n".join(http_mgmt) +
                "\nRemediation: Enforce HTTPS only."
            )
        )

    # CRYPTOGRAPHY & VPN
    weak_crypto = []

    for line in lines:
        if re.search(r"(md5|sha1|des|3des)", line, re.IGNORECASE):
            weak_crypto.append(line.strip())

    if weak_crypto:
        findings.append(
            finding(
                "Weak Cryptographic Algorithms Detected",
                "HIGH",
                "8.0",
                "Deprecated cryptographic algorithms detected:\n" +
                "\n".join(weak_crypto)
            )
        )

    psk_values = []

    for line in lines:
        m = re.search(r"(pre-shared-key|psk)\s+(\S+)", line, re.IGNORECASE)
        if m:
            key = m.group(2)
            masked = "*" * max(len(key) - 4, 0) + key[-4:]
            psk_values.append(f"PSK: {masked}")

    if psk_values:
        findings.append(
            finding(
                "VPN Pre-Shared Key Usage",
                "MEDIUM",
                "6.7",
                "VPN relies on Pre-Shared Keys:\n" + "\n".join(psk_values)
            )
        )

    # SNMP
    snmp_weak = []

    for line in lines:
        m = re.search(
            r"snmp-server community\s+(\S+)",
            line,
            re.IGNORECASE
        )
        if m:
            community = m.group(1)
            masked = "*" * max(len(community) - 4, 0) + community[-4:]
            snmp_weak.append(f"Community String: {masked}")

    if snmp_weak:
        findings.append(
            finding(
                "Weak SNMP Community String",
                "HIGH",
                "7.9",
                "SNMP community strings detected:\n" + "\n".join(snmp_weak)
            )
        )

    # FIREWALL / ACL ANALYSIS
    permissive_rules = []

    for line in lines:
        if re.search(r"(permit\s+ip\s+any\s+any)", line, re.IGNORECASE):
            permissive_rules.append(line.strip())

    if permissive_rules:
        findings.append(
            finding(
                "Overly Permissive Firewall Rule",
                "CRITICAL",
                "9.0",
                "ANY-ANY firewall rules detected:\n" +
                "\n".join(permissive_rules)
            )
        )

    # DEVICE HARDENING
    if not re.search(r"(banner\s+login|banner\s+motd)", data, re.IGNORECASE):
        findings.append(
            finding(
                "Missing Security Banner",
                "LOW",
                "3.5",
                "No legal warning banner configured."
            )
        )

    if not re.search(r"(exec-timeout|session-timeout)", data, re.IGNORECASE):
        findings.append(
            finding(
                "Missing Session Timeout",
                "MEDIUM",
                "5.9",
                "Administrative sessions do not timeout automatically."
            )
        )

    # LOGGING & MONITORING
    if not re.search(r"(logging\s+host|syslog)", data, re.IGNORECASE):
        findings.append(
            finding(
                "Centralized Logging Not Configured",
                "MEDIUM",
                "6.2",
                "Logs are not forwarded to a centralized logging or SIEM platform."
            )
        )

    if not re.search(r"(logging\s+trap|logging\s+buffered)", data, re.IGNORECASE):
        findings.append(
            finding(
                "Insufficient Logging Level",
                "LOW",
                "4.0",
                "Logging severity levels may be insufficient for security monitoring."
            )
        )

    # COMPLIANCE & BEST PRACTICE
    findings.append(
        finding(
            "Configuration Compliance Summary",
            "INFO",
            "0.0",
            "Configuration deviates from CIS benchmarks and vendor hardening standards."
        )
    )

    return list(set(findings))


# MULTI-CONFIG ANALYSIS
def analyze_config_files(config_files):
    speak(f"Analyzing {len(config_files)} configuration file(s).")
    all_findings = []

    for config_path in config_files:
        speak(f"Processing configuration: {config_path}")
        try:
            file_findings = analyze_config_file(config_path)

            if file_findings:
                all_findings.extend(file_findings)
            else:
                all_findings.append(
                    finding(
                        "Configuration Review",
                        "INFO",
                        "0.0",
                        f"No significant issues detected in {config_path}"
                    )
                )

        except Exception as e:
            all_findings.append(
                finding(
                    "Configuration Analysis Error",
                    "LOW",
                    "3.2",
                    f"File: {config_path}\nError: {str(e)}"
                )
            )

    if not all_findings:
        all_findings.append(
            finding(
                "Configuration Scan Result",
                "INFO",
                "0.0",
                "No security issues detected across provided configuration files."
            )
        )

    return list(set(all_findings))

# MULTI-CONFIG ANALYSIS
def analyze_config_files(config_files):
    speak(f"Analyzing {len(config_files)} configuration file(s).")
    all_findings = []

    for config_path in config_files:
        speak(f"Processing configuration: {config_path}")
        try:
            file_findings = analyze_config_file(config_path)

            if file_findings:
                all_findings.extend(file_findings)
            else:
                all_findings.append(
                    finding(
                        "Configuration Review",
                        "INFO",
                        "0.0",
                        f"No significant issues detected in {config_path}"
                    )
                )

        except Exception as e:
            all_findings.append(
                finding(
                    "Configuration Analysis Error",
                    "LOW",
                    "3.2",
                    f"File: {config_path}\nError: {str(e)}"
                )
            )

    if not all_findings:
        all_findings.append(
            finding(
                "Configuration Scan Result",
                "INFO",
                "0.0",
                "No security issues detected across provided configuration files."
            )
        )

    return list(set(all_findings))


# NMAP FINDING GROUPER
def group_nmap_findings(findings):
    open_ports = []
    other_findings = []

    for item in findings:
        text = str(item)

        if "open network port identified" in text.lower():
            lines = text.splitlines()
            port = ""
            service = ""

            for line in lines:
                if "port identified" in line.lower():
                    port = line.strip()
                if "service" in line.lower():
                    service = line.strip()

            open_ports.append({
                "port": port,
                "service": service
            })
        else:
            other_findings.append(item)

    return open_ports, other_findings


# REPORT GENERATION

def generate_report(target, findings, report_type):
    import re
    import os
    import subprocess
    import datetime
    import json
    from collections import defaultdict

    # 🔥 Preserve FIRESCAN module structure (DO NOT FLATTEN)
    firescan_modules = None
    if report_type == "FIRE_SCAN_FULL" and isinstance(findings, dict):
        firescan_modules = findings
        findings = []  # findings reserved for real vulnerabilities only

    if findings is None:
        findings = []

    ts = datetime.datetime.now(LAGOS_TZ).strftime("%Y%m%d_%H%M%S")
    name = f"{report_type}_Security_Report_{ts}.txt"
    report_path = os.path.join(REPORT_DIR, name)

    processed_findings = []

    if report_type != "NMAP":
        grouped = defaultdict(list)
        admin_urls = []

        for item in findings:
            item_str = str(item)

            if "Exposed Admin Interface" in item_str:
                url_match = re.search(r'(http[s]?://[^\s]+)', item_str)
                if url_match:
                    admin_urls.append(url_match.group(1))
                continue

            title_match = re.search(r'\) (.*?)\n', item_str)
            title = title_match.group(1).strip() if title_match else None

            if title:
                grouped[title].append(item_str)
            else:
                processed_findings.append(item_str)

        if admin_urls:
            processed_findings.append({
                "type": "admin_group",
                "title": "Exposed Administrative Interfaces",
                "severity": "HIGH",
                "cvss": "8.0",
                "urls": sorted(set(admin_urls))
            })

        for title, items in grouped.items():
            if len(items) == 1:
                processed_findings.append(items[0])
            else:
                first = items[0]
                sev_match = re.search(r'\[(.*?)\]', first)
                cvss_match = re.search(r'CVSS ([0-9.]+)', first)

                processed_findings.append({
                    "type": "group",
                    "title": title,
                    "severity": sev_match.group(1) if sev_match else "INFO",
                    "cvss": cvss_match.group(1) if cvss_match else "0.0",
                    "items": items
                })
    else:
        processed_findings = findings

    total_findings = len(processed_findings)

    severity_count = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}

    for item in processed_findings:
        if isinstance(item, dict):
            severity_count[item.get("severity", "INFO")] += 1
        else:
            item_upper = str(item).upper()
            for sev in severity_count:
                if sev in item_upper:
                    severity_count[sev] += 1
                    break

    with open(report_path, "w", encoding="utf-8") as f:
        
        # HEADER
        f.write(f"{report_type} SECURITY ASSESSMENT REPORT\n")
        f.write("=" * 70 + "\n")
        f.write("Assessment Platform: SimeonAI Security Assessment Engine\n")
        f.write("Developed By: Simeon Ayodeji\n")
        f.write("=" * 70 + "\n")
        f.write(f"Target(s): {target}\n")
        f.write(f"Assessment Date: {now_date()} {now_time()}\n")
        f.write(f"Report Type: {report_type}\n\n")

        # EXEC SUMMARY
        f.write("EXECUTIVE SUMMARY\n")
        f.write("-" * 70 + "\n")
        f.write(f"Total Findings: {total_findings}\n\n")

        # FIRESCAN MODULE OUTPUT
        if firescan_modules:
            f.write("FIRESCAN MODULE OUTPUT\n")
            f.write("-" * 70 + "\n\n")

            for module, data in firescan_modules.items():
                f.write(f"MODULE: {module.upper()}\n")
                f.write("-" * 40 + "\n")

                if isinstance(data, (dict, list)):
                    f.write(json.dumps(data, indent=2))
                else:
                    f.write(str(data))

                f.write("\n\n")

        # DETAILED FINDINGS
        f.write("DETAILED FINDINGS\n")
        f.write("-" * 70 + "\n\n")

        for idx, item in enumerate(processed_findings, 1):
            f.write(f"Finding #{idx}\n")
            f.write("-" * 40 + "\n")
            f.write(json.dumps(item, indent=2) if isinstance(item, dict) else str(item))
            f.write("\n\n")

    try:
        if os.path.isfile(report_path):
            subprocess.Popen(["notepad.exe", report_path])
    except Exception as e:
        print(f"[!] Could not open report: {e}")

    return report_path



# COMMAND HANDLER

def handle_command(cmd):
    original_cmd = cmd
    cmd = clean_input(cmd).lower()
    target = None  # ✅ prevent UnboundLocalError


    # 🔥 FIRESCAN COMMAND (PRIMARY)
    if cmd == "firescan":
        speak("Enter domain, IP, or CIDR range for full-spectrum scan.")
        target = clean_input(input("Target > ")).strip()

        if not target:
            speak("No target provided.")
            return

        firescan_engine(target)   # ✅ now actually runs
        return  # ← CRITICAL

    # NATURAL LANGUAGE NORMALIZATION
    if any(k in cmd for k in ["cloud", "aws", "azure", "gcp", "cloud scan"]):
        cmd = "cloud"
    elif any(k in cmd for k in ["it risk", "risk:", "risk assessment", "risk scan", "risk issues"]):
        cmd = "risk"
    elif any(k in cmd for k in ["associated host", "associated hosts", "related hosts","reverse ip", "hosts on same ip", "shared hosting"]):
        cmd = "associated"
    elif any(k in cmd for k in ["recon", "enumerate", "attack surface"]):
        cmd = "recon"
    elif any(k in cmd for k in ["apk", "android", "mobile app"]):
        cmd = "apk"
    elif any(k in cmd for k in ["web", "website", "web app", "webapp", "url"]):
        cmd = "web"
    elif any(k in cmd for k in ["pci", "pcidss", "card", "pan", "payment"]):
        cmd = "pcidss"
    elif any(k in cmd for k in ["infra", "server information", "server intel", "network intel", "server scan"]):
        cmd = "infra"
    elif any(k in cmd for k in ["nmap", "network scan", "scan network", "scan lan", "scan ip", "port scan"]):
        cmd = "nmap"
    elif any(k in cmd for k in ["sdn", "dns intelligence", "domain intelligence"]):
        cmd = "sdn"
    elif any(k in cmd for k in ["config", "configuration", "router config", "firewall config", "device config", "switch config"]):
        cmd = "config"
    elif any(k in cmd for k in ["bgp", "rdap", "reverse dns", "geo dns", "spf check", "cdn detect"]):
        cmd = "netintel"
    elif any(k in cmd for k in ["time"]):
        cmd = "time"
    elif any(k in cmd for k in ["date"]):
        cmd = "date"
    elif any(k in cmd for k in ["exit", "quit", "bye"]):
        cmd = "exit"

    # SYSTEM COMMANDS
    if cmd == "exit":
        speak("Goodbye. Stay secure.")
        exit()

    if cmd == "time":
        speak(f"It is {now_time()}.")
        return

    if cmd == "date":
        speak(f"Today is {now_date()}.")
        return
    
    

    # 🔥 ASSOCIATED INFRASTRUCTURE DISCOVERY (NEW MODULE)
    
    if cmd == "associated":
        speak("Enter domain or IP to discover associated infrastructure.")
        target = clean_input(input("Target > "))

        if not target:
            speak("No target provided.")
            return

        findings = run_associated_host_discovery(target)

        if not findings:
            speak("No associated infrastructure discovered.")
            return

        report = generate_report(target, findings, "ASSOCIATED_INFRASTRUCTURE")
        speak(f"Infrastructure discovery completed. Report generated: {report}")
        return

    # RECON
    if cmd == "recon":
        speak("Enter target domain")
        target = clean_input(input("Target > "))
        findings = run_recon(target)
        report = generate_report(target, findings, "RECON")
        speak(f"Reconnaissance report generated: {report}")
        return

    # RISK ISSUES ASSESSMENT
    if cmd == "risk":
        speak("Starting IT Risk Issues assessment.")
        speak("Enter target domain or IP")
        target = clean_input(input("Target > "))

        if not target:
            speak("No target provided.")
            return

        findings = run_risk_issues(target)
        report = generate_report(target, findings, "RISK_ISSUES")
        speak(f"Risk Issues assessment completed. Report generated: {report}")
        return

    # CLOUD SECURITY SCAN
    if cmd == "cloud":
        findings = analyze_cloud_assets()
        report = generate_report("Cloud Assets", findings, "CLOUD")
        speak(f"Cloud security assessment completed. Report generated: {report}")
        return

    # NMAP NETWORK SCAN
    if cmd == "nmap":
        if not ensure_nmap_installed():
            speak("Nmap not detected.")
            return

        speak("Enter target IPs or domains (comma separated)")
        targets = [t.strip() for t in input("Targets > ").split(",") if t.strip()]
        if not targets:
            speak("No targets provided.")
            return

        speak("Scan depth: quick, deep, or vulnerability")
        depth = clean_input(input("Scan Depth > ")).lower()

        all_findings = []
        for target in targets:
            if depth == "quick":
                findings = analyze_nmap_quick(target)
            elif depth == "vulnerability":
                findings = analyze_nmap_vuln(target)
            else:
                findings = analyze_nmap(target)
            all_findings.extend(findings)

        report = generate_report(", ".join(targets), all_findings, "NMAP")
        speak(f"Nmap security assessment completed. Report generated: {report}")
        return
    

    # PCI DSS SCAN
    if cmd == "pcidss":
        findings, _ = analyze_pcidss()
        report = generate_report("Scoped Systems", findings, "PCI_DSS")
        speak(f"PCI DSS report generated: {report}")
        return

    # APK SCAN
    if cmd == "apk":
        speak("Enter APK path.")
        apk_path = clean_input(input("APK Path > "))

        if not os.path.isfile(apk_path) or not apk_path.lower().endswith(".apk"):
            speak("Invalid APK file.")
            return

        findings = analyze_apk(apk_path)
        report = generate_report(apk_path, findings, "APK")
        speak(f"APK security report generated: {report}")
        return

    # WEB APPLICATION SCAN
    if cmd == "web":
        speak("Enter URLs separated by commas.")
        urls = [u.strip() for u in input("URLs > ").split(",") if u.strip()]
        if not urls:
            speak("No valid URLs provided.")
            return

        findings = analyze_web_apps(urls)
        report = generate_report(", ".join(urls), findings, "WEB")
        speak(f"Web application security report generated: {report}")
        return

    # CONFIGURATION SCAN
    if cmd == "config":
        speak("Enter config file or directory.")
        config_path = clean_input(input("Config Path > "))

        if not os.path.exists(config_path):
            speak("Invalid path.")
            return

        findings = analyze_config_files([config_path])
        report = generate_report(config_path, findings, "CONFIG")
        speak(f"Configuration security report generated: {report}")
        return
    
    
    # ADVANCED NETWORK INTELLIGENCE MODULE
    
    if cmd == "netintel":
        speak("Advanced Network Intelligence Mode Activated.")
        speak("Enter domain or IP.")
        target = clean_input(input("Target > "))

        if not target:
            speak("No target provided.")
            return

        findings = {}

        speak("Running Reverse IP Lookup...")
        findings["reverse_ip"] = reverse_ip_lookup(target)

        if "/" in target:
            speak("Running IP Range Scan...")
            findings["ip_range"] = ip_range_scan(target)

        speak("Running RDAP Lookup...")
        findings["rdap"] = rdap_lookup(target)

        speak("Checking NTP Information Exposure...")
        findings["ntp"] = ntp_info_check(target)

        speak("Checking IPv6 Reachability...")
        findings["ipv6"] = ipv6_check(target)

        speak("Running BGP Route Analysis...")
        findings["bgp"] = bgp_route_analysis(target)

        speak("Detecting CDN...")
        findings["cdn"] = cdn_detection(target)

        speak("Running Reverse DNS...")
        findings["reverse_dns"] = reverse_dns_scan(target)

        speak("Detecting Network Time Zone...")
        findings["timezone"] = timezone_detection(target)

        speak("Mapping Geo-DNS Footprint...")
        findings["geo_dns"] = geo_dns(target)

        speak("Extracting SPF Networks...")
        findings["spf"] = spf_networks(target)

        report = generate_report(target, findings, "NETWORK_INTEL")
        speak(f"Network intelligence report generated: {report}")
        return


    # SDN / DOMAIN INFRASTRUCTURE INTELLIGENCE

    if cmd == "sdn":
        speak("Starting SDN and Domain Infrastructure Intelligence checks.")
        speak("Enter domain name.")
        domain = clean_input(input("Domain > "))

        if not domain:
            speak("No domain provided.")
            return

        findings = run_web_infra_checks(domain)
        report = generate_report(domain, findings, "SDN_INTELLIGENCE")
        speak(f"SDN Intelligence report generated: {report}")
        return


    # NETWORK & SERVER INTELLIGENCE

    if cmd == "infra":
        speak("Running Network and Server Intelligence checks.")
        speak("Enter target domain.")
        domain = clean_input(input("Domain > "))

        if not domain:
            speak("No domain provided.")
            return

        findings = run_network_server_intel(domain)
        report = generate_report(domain, findings, "NETWORK_SERVER_INTEL")
        speak(f"Infrastructure intelligence report generated: {report}")
        return

    # 🔥 FIRESCAN COMMAND (NATURAL LANGUAGE TRIGGER)

    if "firescan" in cmd:
        speak("Enter domain, IP, or CIDR range for full-spectrum scan.")
        target = clean_input(input("Target > ")).strip()

        if not target:
            speak("No target provided.")
            return

        firescan_engine(target)
        return

    # FALLBACK 
    speak("Invalid input. Try: cloud scan, run risk assessment, associated hosts, infra scan, run sdn checks, run nmap, scan web app, scan config, run apk test, do pci dss, or exit.")

# MAIN 
speak("Hello. This is Simeon. How can I assist you?")

while True:
    try:
        command = input("> ")
        if command:
            handle_command(command)
    except KeyboardInterrupt:
        speak("Session terminated.")
        break
