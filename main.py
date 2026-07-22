import re
import json
import urllib.request
import urllib.error

# File Paths
INPUT_FILE = "threat_report.txt"
OUTPUT_FILE = "ioc_export.json"

# Regular Expressions (Regex) for matching IoC patterns
REGEX_PATTERNS = {
    "ipv4": r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b",
    "md5_hash": r"\b[a-fA-F0-9]{32}\b",
    "sha256_hash": r"\b[a-fA-F0-9]{64}\b",
    "email": r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b"
}

def extract_iocs_from_file(filepath):
    """Reads a text file and extracts IoCs using Regex."""
    print(f"📄 Reading {filepath}...")
    try:
        with open(filepath, "r", encoding="utf-8") as file:
            text_data = file.read()
    except FileNotFoundError:
        print(f"❌ Error: {filepath} not found.")
        return None

    extracted_iocs = {
        "ips": list(set(re.findall(REGEX_PATTERNS["ipv4"], text_data))),
        "md5_hashes": list(set(re.findall(REGEX_PATTERNS["md5_hash"], text_data))),
        "sha256_hashes": list(set(re.findall(REGEX_PATTERNS["sha256_hash"], text_data))),
        "emails": list(set(re.findall(REGEX_PATTERNS["email"], text_data)))
    }
    
    return extracted_iocs

def enrich_ip(ip_address):
    """Uses a free public API to get geolocation data for an IP."""
    print(f"🌍 Enriching IP: {ip_address}...")
    api_url = f"http://ip-api.com/json/{ip_address}"
    
    try:
        # Send HTTP GET request to the API
        response = urllib.request.urlopen(api_url, timeout=5)
        data = json.loads(response.read().decode('utf-8'))
        
        if data.get("status") == "success":
            return {
                "ip": ip_address,
                "country": data.get("country"),
                "city": data.get("city"),
                "isp": data.get("isp")
            }
        else:
            return {"ip": ip_address, "error": "Could not resolve IP."}
            
    except urllib.error.URLError:
        return {"ip": ip_address, "error": "API Request Failed (Check internet connection)."}

if __name__ == "__main__":
    print("="*60)
    print(" 🕵️‍♂️ THREAT INTEL IoC EXTRACTOR & ENRICHER")
    print("="*60)

    # 1. Extract raw data
    iocs = extract_iocs_from_file(INPUT_FILE)
    
    if iocs:
        print(f"✅ Found {len(iocs['ips'])} IPs, {len(iocs['md5_hashes'])} MD5s, {len(iocs['sha256_hashes'])} SHA256s.")
        
        # 2. Enrich the extracted IPs
        print("\n--- Starting Data Enrichment ---")
        enriched_ips = []
        for ip in iocs["ips"]:
            enriched_ips.append(enrich_ip(ip))
            
        # 3. Build the final structured report
        final_report = {
            "metadata": {
                "description": "Automated Threat Intel Extraction",
                "source_file": INPUT_FILE
            },
            "indicators": {
                "network": {
                    "enriched_ips": enriched_ips,
                    "malicious_emails": iocs["emails"]
                },
                "host": {
                    "md5_hashes": iocs["md5_hashes"],
                    "sha256_hashes": iocs["sha256_hashes"]
                }
            }
        }

        # 4. Save to JSON
        with open(OUTPUT_FILE, "w") as outfile:
            json.dump(final_report, outfile, indent=4)
            
        print("\n" + "="*60)
        print(f" 🎉 SUCCESS! Intelligence saved to: {OUTPUT_FILE}")
        print("="*60)