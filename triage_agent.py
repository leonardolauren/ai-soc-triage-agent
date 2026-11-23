import os
import sys
from dotenv import load_dotenv
import requests
import rich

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

if __name__ == "__main__":
    main()
    