# SIEM Caseiro em Python

Projeto de portfólio desenvolvido para simular um mini-SIEM local usando Python, SQLite e Streamlit.

## Objetivo

Criar uma ferramenta simples capaz de:

- Ler logs locais simulados
- Normalizar eventos
- Detectar comportamentos suspeitos
- Gerar alertas
- Armazenar alertas em SQLite
- Exibir os alertas em um dashboard

## Tecnologias utilizadas

- Python
- SQLite
- Streamlit
- Pandas
- Regex
- Git/GitHub

## Arquitetura

```txt
Logs simulados
     ↓
Parser de logs
     ↓
Normalização dos eventos
     ↓
Motor de regras
     ↓
Geração de alertas
     ↓
SQLite
     ↓
Dashboard Streamlit

siem-caseiro-python/
│
├── logs/
│   └── sample_auth.log
│
├── data/
│   └── siem.db
│
├── src/
│   ├── main.py
│   ├── parser.py
│   ├── rules.py
│   └── database.py
│
├── dashboard/
│   └── dashboard.py
│
├── reports/
│   └── relatorio_final.md
│
├── README.md
└── requirements.txt


Regras de detecção

O projeto detecta:

Muitos logins falhos
Possível brute force
IP suspeito
Execução de comando perigoso
Acesso fora do horário comercial
Como executar
1. Clonar o repositório
git clone https://github.com/SEU-USUARIO/siem-caseiro-python.git
cd siem-caseiro-python
2. Criar ambiente virtual
python -m venv venv
3. Ativar ambiente virtual

Windows:

venv\Scripts\activate

Linux/Mac:

source venv/bin/activate
4. Instalar dependências
pip install -r requirements.txt
5. Executar o SIEM
python src/main.py
6. Abrir o dashboard
streamlit run dashboard/dashboard.py
Exemplo de log analisado
2026-04-28 08:15:44 LOGIN_FAILED user=admin ip=45.33.12.10 device=unknown
Exemplo de alerta gerado
Regra: Possível brute force
Severidade: critical
Usuário: admin
IP: 45.33.12.10
Descrição: 5 falhas de login para o usuário admin pelo IP 45.33.12.10



Desenvolvido por Matheus Lima como projeto de portfólio em Cybersecurity, Python e SIEM/SOC.