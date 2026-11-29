import os
from dotenv import load_dotenv
import requests
from google import genai
from rich.console import Console
from rich.markdown import Markdown
from rich.panel import Panel


def check_ip_reputation(ip, api_key):
    
    # note: a part of this function was taken from the AbuseIPDB API documentation and modified to fit the needs of this project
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


def analyze_threat(ip, ports, intel, api):

    client = genai.Client(api_key=api)
    interaction = client.interactions.create(
        # model: you can change the model if its taking too long
        model="gemini-3.5-flash-lite",
        # prompt
        input = f"""act as a Tier-1 SOC Analyst and return the severity
        (low/medium/high/critical), return the MITRE ATT&CK Mapping: 
        Likely tactic and technique ID, assessment:
        2-3 sentences on what the attacker is trying to do and remediation:
        2-3 next steps for the firewall/SOC Team. All that given 
        the ip:{ip}, ports:{ports}, intel:{intel}"""

    )
    return interaction.output_text



def main():


    console = Console()

    load_dotenv()

    # access API keys from environment variables
    abuseip_api_key = os.getenv("ABUSEIPDB_API_KEY")
    gemini_api_key = os.getenv("GEMINI_API_KEY")

    blocked_ips = {}

    # open sample_pfsense.log file and read the contents as well as parsing it into a list
    with open("sample_pfsense.log", "r") as file:
        for line in file:
            # handling \n and turning the line into a list
            fields = line.strip().split(",")
            if len(fields) < 22:
                continue  # Skip lines that don't have enough fields

            # extracting the relevant fields from the list
            action = fields[6]
            source_ip = fields[18]
            dst_port = fields[21]
            if action == "block":
                if source_ip not in blocked_ips: # add the source_ip to the dictionary if it doesn't exist
                    blocked_ips[source_ip] = set()
                blocked_ips[source_ip].add(dst_port)

    report_sections = ["# SOC Triage Report"] # heading of the md
    
    # check the reputation of blocked IPs using the AbuseIPDB API and print the results
    for ip, ports in blocked_ips.items():
        check_result = check_ip_reputation(ip, abuseip_api_key)
        ai_analysis = analyze_threat(ip, ports, check_result, gemini_api_key)

        # adding colors given the score
        if check_result["score"] >=75:
            color = "red"
        elif check_result["score"] >= 25 and check_result["score"] < 75:
            color = "yellow"
        elif check_result["score"] < 25:
            color = "green"

        # panel rich terminal
        ports_str = ", ".join(ports) # handling set of brackets on the ports var
        md = Markdown(ai_analysis)
        panel = Panel(md, title = f"IP:{ip} | PORTS:{ports_str} | SCORE:{check_result["score"]}", border_style=color)
        console.print(panel) 

        # appending the data to the report_sections list
        report_sections.append(f"## IP:{ip}\n\nPorts:{ports_str} | Country:{check_result["country"]} | ISP:{check_result["isp"]} | Score: {check_result["score"]}\n\n{ai_analysis}")

    # opening/creating .md and passing report_sections to it.
    with open("triage_report.md", "w", encoding="utf-8") as f:
       f.write("\n\n---\n\n".join(report_sections))
    console.print("triage_report.md created")
    
if __name__ == "__main__":
    main()