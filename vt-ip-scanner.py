import requests
import json
import time

# --- CONFIGURATION ---
# Sign up at https://www.virustotal.com/ to get your free API key
API_KEY = "" 
BASE_URL = "https://www.virustotal.com/api/v3/ip_addresses/"

def scan_ip(ip_address):
    """
    Queries VirusTotal API v3 for the reputation of a given IP address.
    """
    if not API_KEY:
        print("[!] Error: API_KEY is missing. Please add your VirusTotal API key.")
        return
      # After reading API Reference
    headers = {
        "accept": "application/json",
        "x-apikey": API_KEY
    }
    
    print(f"[#] Querying VirusTotal for: {ip_address}...")
    
    try:
        # Constructing the full URL and sending GET request
        response = requests.get(f"{BASE_URL}{ip_address}", headers=headers)
        
        # HTTP 200 means success
        if response.status_code == 200:
            data = response.json() 
            
            # Extracting key security metrics from the nested JSON response
            attributes = data.get('data', {}).get('attributes', {})
            stats = attributes.get('last_analysis_stats', {})
            reputation = attributes.get('reputation', 0)
            
            print(f"\n>>> Results for {ip_address} <<<")
            print(f"Reputation Score: {reputation}")
            print(f"Malicious Flags: {stats.get('malicious', 0)}")
            print(f"Suspicious Flags: {stats.get('suspicious', 0)}")
            print(f"Clean/Undetected: {stats.get('undetected', 0)}")
            
            # Logic for alerting based on findings
            if stats.get('malicious', 0) > 0:
                print(f"[!!!] ALERT: {ip_address} is confirmed MALICIOUS by {stats['malicious']} vendors.")
            elif reputation < 0:
                print(f"[!] Warning: {ip_address} has a negative reputation score.")
            else:
                print(f"[V] Status: {ip_address} appears to be clean.")
                
        elif response.status_code == 401:
            print("[!] Auth Error: Invalid API Key. Check your VirusTotal profile.")
        elif response.status_code == 429:
            print("[!] Rate Limit: Too many requests. Free tier allows 4 requests per minute.")
        elif response.status_code == 404:
            print(f"[-] Info: No analysis found for {ip_address}.")
        else:
            print(f"[!] API Error: Received status code {response.status_code}")
            
    except requests.exceptions.ConnectionError:
        print("[!] Network Error: Could not connect to VirusTotal servers.")
    except Exception as e:
        print(f"[!] An unexpected error occurred: {e}")

def main():
    print("=== Brno SOC Threat Intelligence Scanner ===")
    
    # List of IPs to investigate (Example targets)
    # 8.8.8.8 is Google DNS (Clean), 1.1.1.1 is Cloudflare (Clean)
    # You can add suspicious IPs found in your logs here
    investigation_list = ["8.8.8.8", "1.1.1.1"]
    
    for ip in investigation_list:
        scan_ip(ip)
        
        # Respecting the Free API Limit (4 requests per minute)
        # We wait 15 seconds between checks to stay within the limit
        if ip != investigation_list[-1]:
            print("\n[SYSTEM] Cooling down for 15 seconds to respect API limits...")
            time.sleep(15)

if __name__ == "__main__":
    main()