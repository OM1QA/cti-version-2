# SME Threat Intelligence Platform

A dashboard that helps small and medium-sized businesses see which cyber threats to deal with first.

## Features

- **Priority actions:** the highest-risk threats first
- **Vulnerabilities:** known exploited vulnerabilities from CISA KEV
- **Threat indicators:** suspicious IPs, domains and file hashes from AlienVault OTX and Abuse.ch
- **Risk scoring:** ranks threats by severity, confidence and age
- **News:** security stories from sources such as CISA, Cisco Talos and Microsoft
- **Ransomware:** profiles and recent activity for known groups

## Built with

Python, Streamlit, pandas and Plotly, developed with the help of AI coding tools.

## Run it

1. Install the requirements:

```
pip install -r requirements.txt
```

2. Create a file at `.streamlit/secrets.toml`. Never upload this file.

```
OTX_API_KEY = "your-key"
ABUSE_CH_API_KEY = "your-key"
```

3. Start the app:

```
streamlit run streamlit_app.py
```

## Limitations

- This project is in progress.
- If a key is blank or a feed is unavailable, the app shows a warning and uses sample data.
- The patching and blocking buttons are demos. They don't change any real systems.

## Author

Omair Qazi · [LinkedIn](https://www.linkedin.com/in/omairqazi123)
