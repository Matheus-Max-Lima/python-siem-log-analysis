import uuid
from collections import defaultdict
from datetime import datetime


SUSPICIOUS_IPS = [
    "45.33.12.10",
    "185.220.101.45",
    "103.27.202.55",
]

DANGEROUS_COMMANDS = [
    "rm -rf /",
    "net user hacker /add",
    "shutdown",
    "format",
    "powershell -enc",
]


def create_alert(rule, severity, description, event):
    return {
        "alert_id": str(uuid.uuid4()),
        "alert_timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "rule": rule,
        "severity": severity,
        "description": description,
        "user": event.get("user", "N/A"),
        "ip": event.get("ip", "N/A"),
        "event_type": event.get("event_type", "N/A"),
        "original_event": event,
    }


def detect_suspicious_ips(events):
    alerts = []

    for event in events:
        ip = event.get("ip")

        if ip in SUSPICIOUS_IPS:
            alerts.append(create_alert(
                rule="IP suspeito",
                severity="medium",
                description=f"Evento vindo de IP suspeito: {ip}",
                event=event
            ))

    return alerts


def detect_dangerous_commands(events):
    alerts = []

    for event in events:
        command = event.get("command", "")

        for dangerous_command in DANGEROUS_COMMANDS:
            if dangerous_command in command:
                alerts.append(create_alert(
                    rule="Comando perigoso",
                    severity="high",
                    description=f"Comando perigoso executado: {command}",
                    event=event
                ))

    return alerts


def detect_after_hours_access(events):
    alerts = []

    for event in events:
        if event.get("event_type") != "LOGIN_SUCCESS":
            continue

        timestamp = event.get("timestamp")
        event_time = datetime.strptime(timestamp, "%Y-%m-%d %H:%M:%S")

        if event_time.hour < 7 or event_time.hour >= 22:
            alerts.append(create_alert(
                rule="Acesso fora do horário",
                severity="medium",
                description=f"Login fora do horário comercial: {timestamp}",
                event=event
            ))

    return alerts


def detect_many_failed_logins(events, threshold=5):
    alerts = []
    failed_logins_by_ip = defaultdict(list)

    for event in events:
        if event.get("event_type") == "LOGIN_FAILED":
            ip = event.get("ip")
            failed_logins_by_ip[ip].append(event)

    for ip, failed_events in failed_logins_by_ip.items():
        if len(failed_events) >= threshold:
            alerts.append(create_alert(
                rule="Muitos logins falhos",
                severity="high",
                description=f"{len(failed_events)} tentativas de login falharam a partir do IP {ip}",
                event=failed_events[-1]
            ))

    return alerts


def detect_brute_force(events, threshold=5):
    alerts = []
    failed_logins_by_user_ip = defaultdict(list)

    for event in events:
        if event.get("event_type") == "LOGIN_FAILED":
            user = event.get("user")
            ip = event.get("ip")
            key = f"{user}-{ip}"
            failed_logins_by_user_ip[key].append(event)

    for key, failed_events in failed_logins_by_user_ip.items():
        if len(failed_events) >= threshold:
            last_event = failed_events[-1]

            alerts.append(create_alert(
                rule="Possível brute force",
                severity="critical",
                description=f"{len(failed_events)} falhas de login para o usuário {last_event.get('user')} pelo IP {last_event.get('ip')}",
                event=last_event
            ))

    return alerts


def run_all_rules(events):
    alerts = []

    alerts.extend(detect_suspicious_ips(events))
    alerts.extend(detect_dangerous_commands(events))
    alerts.extend(detect_after_hours_access(events))
    alerts.extend(detect_many_failed_logins(events))
    alerts.extend(detect_brute_force(events))

    return alerts