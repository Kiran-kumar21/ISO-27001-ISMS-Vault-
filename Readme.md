# ISMS Vault Project

## Overview
1. The **ISO 27001 ISMS Vault** is a centralized digital web platform designed to streamline and automate organizational compliance with information security standards.
2. It replaces fragmented spreadsheet-based risk management with a unified, interactive dashboard tailored for both standard users and administrators.
3. The core engine conducts quantitative risk assessments, computing normalized Criticality scores based on structured, weighted survey evaluations of Impact and Likelihood.
4. Using an intelligent text-tokenization algorithm, the Vault dynamically maps submitted custom risks directly against the 93 controls listed in the ISO 27001:2022 Annex A standard.
5. The backend is powered by Python and **FastAPI**, ensuring high-performance, asynchronous REST API delivery of modular compliance configurations.
6. A **dual-layer data architecture** optimizes agility by utilizing a relational SQLite database for secure session authentication alongside flexible JSON flat files to persist dynamic risk definitions.
7. Role-Based Access Control (**RBAC**) ensures strict separation of duties, directing administrative auditors to holistic oversight interfaces while guiding employees through intuitive reporting workflows.
8. Administrators are provided with real-time audit dashboards that consolidate organization-wide vulnerabilities, mapping every reported risk to an actionable mitigation roadmap.
9. Built with vanilla JavaScript, HTML5, and Jinja2 templates, the frontend relies on structured JSON payload fetching to present dynamic compliance metrics without heavy client-side frameworks.
10. Ultimately, this system transforms regulatory compliance from a static, labor-intensive documentary task into an automated, proactive component of the organization's overarching cybersecurity culture.

## 1. How to Execute the Project
To run the server locally:
1. Open your terminal or command prompt and navigate to the extracted project directory containing the source code:
   ```bash
   cd path/to/Source_Code
   ```
2. Run the main server file using Python:
   ```bash
   python main.py
   ```
   *Alternatively, you can run it directly via Uvicorn:*
   ```bash
   uvicorn main:app --reload
   ```
3. Open your web browser and navigate to:
   - **General/User Portal**: `http://127.0.0.1:8000/`
   - **Admin Portal**: `http://127.0.0.1:8000/admin/login`

## 2. Default User Credentials
Default sample users are **not seeded automatically** into the database. You must create accounts on the fly:
- **To obtain credentials**, navigate to `http://127.0.0.1:8000/register` and fill out the registration form.
- **For Admin Access**, register a new account and ensure you select or specify your role exactly as `Admin`. You can then log into the Admin portal.
- **For Standard User Access**, register an account with any other standard role (e.g., `Employee`).

## 3. Required Modules to Download
You must install the underlying Python dependencies for the FastAPI framework and database ORM. In your terminal, run:
```bash
pip install fastapi uvicorn sqlalchemy jinja2 python-multipart pydantic
```

### OS-Level Dependencies
- **Python 3.9+** (Must be installed and added to your system environment variables PATH)
- **SQLite3** (Comes pre-installed with standard Python distributions; no dedicated database server installation is required)

## 4. Flow of the Files

### A. Authentication & UI 
- **User Interface Templates**: The entry point UI files are Jinja2 templates (`login.html` & `register.html`). 
- **Session Management**: Session authentication is managed via secure, HTTP-only cookies (`user_session`) issued by `main.py` upon successful login verification against the database. Validated sessions then appropriately route to `User_Side/user.html` or `Admin_Side/admin.html` based on the user's role.

### B. Core Router & Cache Manager
- **Core Router (`main.py`)**: Acts as the centralized web router serving structured API endpoints (like `/dashboard`, `/admin/dashboard`, and `/save_risk`). 
- **Dynamic File Serving**: Preloads necessary compliance structures from `User_Side` JSON configuration files dynamically down to JavaScript modules for the frontend, essentially managing the flow of structured compliance metadata into memory before rendering analytical views.

### C. The Modular Scanning Logic
- **Backend Risk Engine**: Found in `main.py`, this logic (`calculate_risk_scores()` & `analyze_risk_and_map_controls()`) maps detailed interactive survey answers to predefined weighted scores (Impact & Likelihood) using `OPTION_SCORES` dictionaries and `QUESTION_TO_CONTROL_MAPPING`.
- **Frontend Smart Match**: Found inside the `User_Side` JS interfaces, this employs a local tokenizing Javascript algorithm to identify overlaps between a custom risk entered by the user and existing data, acting as a modular scan to intelligently suggest matching Standard ISO Controls. 

### D. Data Storage
The project uses a dual-layer data storage approach to optimize agility without database schema lock-in:
- **Relational SQLite Database (`isms_vault.db`)**: Managed via the SQLAlchemy ORM framework, this strictly holds stateful, relational authentication data (Users table, passkeys, access logs, and employee roles).
- **JSON Document Stores**: Contextual compliance data—like standardized risks (`risks.json`), Annex A controls (`controls.json`), and dynamically submitted user risk assessments (`custom_risks.json`)—are stored as flexible, document-like JSON records within the `User_Side/` directory. These update on the fly when new events are reported via endpoints.

## 5. Technology Stack & Versions

### 🛠️ Tools Used
- **Backend Framework**: FastAPI (High-performance, asynchronous REST API delivery)
- **ASGI Server**: Uvicorn
- **ORM Framework**: SQLAlchemy
- **Frontend Templating**: Jinja2
- **Frontend Core**: Vanilla JavaScript, HTML5 (No heavy frameworks used)
- **Language**: Python 3.14.4

### 📦 Python Modules & Versions
The `requirements.txt` specifies the modules, and based on the current local environment, the installed versions are:
- `fastapi` : 0.135.1
- `uvicorn` : 0.41.0
- `SQLAlchemy` : 2.0.48
- `Jinja2` : 3.1.6
- `python-multipart` : 0.0.22
- `pydantic` : 2.12.5

### 🗄️ Database Used & Version
- **Databases utilized**:
  - **Relational Storage**: SQLite3 (`isms_vault.db`) handles stateful and relational data like user session authentication, passkeys, and employee roles.
  - **JSON Document Stores**: Flexible flat files (e.g., `risks.json`, `controls.json`, `custom_risks.json`) are used to hold the compliance data and user risk assessments dynamically.
- **SQLite Version**: Because SQLite3 comes pre-installed as a standard library, no specific dedicated database server installation is required. It inherently uses whichever SQLite core version is embedded within your installed version of Python (Python 3.9+ is expected based on the documentation).
