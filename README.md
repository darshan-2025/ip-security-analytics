\# IP Security Analytics



A Flask-based web application for passive IP address metadata analysis and security analytics.



\## Overview



IP Security Analytics allows users to enter an IP address and view publicly available metadata such as country, region, city, timezone, ISP, organization, and ASN.



The application also classifies IP addresses and provides a basic informational security assessment based on the retrieved metadata.



\## Features



\* Public IPv4 address lookup

\* Public IPv6 address lookup

\* Private IP detection

\* Loopback IP detection

\* Reserved IP detection

\* IP metadata lookup

\* Basic security risk assessment

\* Search history

\* Search statistics dashboard

\* Risk-level statistics

\* IP type distribution

\* Top countries

\* Recent searches

\* SQLite database storage

\* Responsive web interface



\## Technologies Used



\* Python

\* Flask

\* SQLite

\* HTML5

\* CSS3

\* JavaScript

\* Requests

\* Python `ipaddress` module



\## Project Structure



```text

ip-security-analytics/

│

├── app.py

├── requirements.txt

├── .gitignore

├── README.md

│

├── static/

│   ├── style.css

│   └── script.js

│

├── templates/

│   ├── index.html

│   └── dashboard.html

│

└── utils/

&#x20;   ├── \_\_init\_\_.py

&#x20;   └── risk\_analyzer.py

```



\## How It Works



1\. The user enters an IP address.

2\. The application validates the address.

3\. The IP is classified as public IPv4, public IPv6, private, loopback, or reserved.

4\. For supported public IP addresses, publicly available metadata is retrieved.

5\. The application performs a basic informational risk assessment.

6\. Search information is stored locally in SQLite.

7\. The dashboard displays aggregated search statistics.



\## Installation



Clone the repository:



```bash

git clone https://github.com/darshan-2025/ip-security-analytics.git

```



Enter the project directory:



```bash

cd ip-security-analytics

```



Create a virtual environment:



```bash

python -m venv venv

```



Activate it on Windows:



```bash

venv\\Scripts\\activate

```



Install dependencies:



```bash

pip install -r requirements.txt

```



\## Running the Application



Start the Flask application:



```bash

python app.py

```



Open the application in a browser:



```text

http://127.0.0.1:5000

```



The analytics dashboard is available at:



```text

http://127.0.0.1:5000/dashboard

```



\## Security and Legal Scope



This project is designed for passive analysis of publicly available IP metadata.



It does not perform:



\* Network port scanning

\* Vulnerability exploitation

\* Intrusion attempts

\* Credential attacks

\* Denial-of-service activity

\* Unauthorized access



Only IP addresses and systems that you are authorized to investigate should be used for security testing.



\## Data Storage



Search history is stored locally using SQLite.



The local database file is intentionally excluded from GitHub using `.gitignore`.



\## Future Improvements



Possible future improvements include:



\* Improved risk classification

\* Additional metadata sources

\* Search filtering

\* Interactive analytics

\* Exportable reports

\* Authentication for the dashboard

\* Improved error handling

\* Automated testing



\## Disclaimer



This project is intended for educational, defensive, and authorized security research purposes only.



The information displayed by the application is based on publicly available IP metadata and should not be treated as definitive proof of malicious activity.



\## Author



\*\*Darshan Gowda M G\*\*



GitHub: https://github.com/darshan-2025



