import os
import sys
from dotenv import load_dotenv
import requests
import rich


def check_ip_reputation(ip, api_key):
    
    #note: a part of this function was taken from the AbuseIPDB API documentation and modified to fit the needs of this project
    # Defining the api-endpoint
    url = 'https://api.abuseipdb.com/api/v2/check'

    querystring = {
    'ipAddress': ip,
    'maxAgeInDays': '90'
    }

    headers = {
    'Accept': 'application/json',
    'Key': api_key
    }

    response = requests.request(method='GET', url=url, headers=headers, params=querystring)
    response.raise_for_status()  # Raise an exception for HTTP errors
    api_reply = response.json()
    inner = api_reply["data"] # handling the nested dictionary returned by the API
    return {
        "score": inner["abuseConfidenceScore"],
        "country": inner["countryCode"],
        "isp": inner["isp"],
        "reports": inner["totalReports"]
    }

def main():

    #load variables from .env file
    load_dotenv()

    #access API keys from environment variables
    abuseip_api_key = os.getenv("ABUSEIPDB_API_KEY")
    gemini_api_key = os.getenv("GEMINI_API_KEY")

    blocked_ips = {}

    #open sample_pfsense.log file and read the contents as well as parsing it into a list
    with open("sample_pfsense.log", "r") as file:
        for line in file:
            #handling \n and turning the line into a list
            fields = line.strip().split(",")
            if len(fields) < 22:
                continue  # Skip lines that don't have enough fields

            #extracting the relevant fields from the list
            action = fields[6]
            source_ip = fields[18]
            dst_port = fields[21]
            if action == "block":
                if source_ip not in blocked_ips: #add the source_ip to the dictionary if it doesn't exist
                    blocked_ips[source_ip] = set()
                blocked_ips[source_ip].add(dst_port)

    #check the reputation of blocked IPs using the AbuseIPDB API and print the results
    for ip, ports in blocked_ips.items():
        check_result = check_ip_reputation(ip, abuseip_api_key)
        print(ip, check_result["score"], check_result["country"], check_result["isp"], check_result["reports"], ports)
        
if __name__ == "__main__":
    main()
    