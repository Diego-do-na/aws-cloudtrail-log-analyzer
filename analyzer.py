import json
from argparse import ArgumentParser, Namespace

parser = ArgumentParser()
parser.add_argument("--file", help = "Path to the JSON file to analyze", required=True)
args: Namespace = parser.parse_args()

try:
    with open(args.file) as f:
        data = json.load(f)
except FileNotFoundError:
    print(f"Error: File '{args.file}' not found")
    exit(1)
except json.JSONDecodeError:
    print(f"Error: File '{args.file}' is not a valid JSON file")
    exit(1)

findings = []
totalEvents = len(data["Records"])

for record in data["Records"]:
    try:
        reasons = []
        if record["eventName"] == "CreateUser":
            reasons.append("User suspiciously created.")
        if record["eventName"] == "AddUserToGroup" and record["requestParameters"]["groupName"] == "Admin":
            reasons.append("User suspiciously added to Admin group.")
        if "errorCode" in record:
            reasons.append("An error occurred during the event.")
        
        if reasons:
            findings.append({
                "eventTime": record["eventTime"],
                "eventName": record["eventName"],
                "userName": record["userIdentity"]["userName"],
                "sourceIPAddress": record["sourceIPAddress"],
                "reasons": reasons
            })
    except KeyError as e:
        print(f"Warning: Missing expected key {e} in record: {record}")

print("Reporte de Análisis de Eventos:")
print(f"Total de eventos analizados: {totalEvents}")
print(f"Total de eventos sospechosos encontrados: {len(findings)}")
print("\nDetalles de los eventos sospechosos:\n")
for finding in findings:
    print(f"Event Time: {finding['eventTime']}")
    print(f"Event Name: {finding['eventName']}")
    print(f"User Name: {finding['userName']}")
    print(f"Source IP Address: {finding['sourceIPAddress']}")
    print("Reasons:")
    for reason in finding["reasons"]:
        print(f" - {reason}")
    print("\n")