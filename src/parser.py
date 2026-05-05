import re


def parse_log_line(line):
    pattern = r'(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) (\w+) (.*)'
    match = re.match(pattern, line)

    if not match:
        return None

    timestamp = match.group(1)
    event_type = match.group(2)
    details = match.group(3)

    event = {
        "timestamp": timestamp,
        "event_type": event_type,
    }

    key_value_pattern = r'(\w+)="([^"]+)"|(\w+)=([^\s]+)'
    for item in re.finditer(key_value_pattern, details):
        if item.group(1):
            key = item.group(1)
            value = item.group(2)
        else:
            key = item.group(3)
            value = item.group(4)

        event[key] = value

    return event


def parse_log_file(file_path):
    events = []

    with open(file_path, "r", encoding="utf-8") as file:
        for line in file:
            line = line.strip()

            if not line:
                continue

            event = parse_log_line(line)

            if event:
                events.append(event)

    return events