from parser import parse_log_file
from rules import run_all_rules
from database import create_tables, insert_alert


log_file = "logs/sample_auth.log"

# 1. Parse
events = parse_log_file(log_file)

# 2. Detecta
alerts = run_all_rules(events)

# 3. Cria tabela
create_tables()

# 4. Salva alertas
for alert in alerts:
    insert_alert(alert)

print("EVENTOS:", len(events))
print("ALERTAS:", len(alerts))
print("SALVOS NO BANCO COM SUCESSO")