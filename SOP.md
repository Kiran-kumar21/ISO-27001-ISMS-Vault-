# Standard Operating Procedure (SOP) - ISMS Vault Project

## Document Control
- **Application**: ISO 27001 ISMS Vault
- **Environment**: Local / Development
- **Target Audience**: Security Administrators, Compliance Analysts, and IT Staff

---

## 1. Purpose and Scope
This Standard Operating Procedure (SOP) outlines the necessary steps for initializing, operating, and managing the **ISMS Vault** framework. It provides a standardized approach for executing the server environment, managing user access, performing compliance risk assessments, and overseeing data lifecycle processes.

## 2. System Prerequisites
Before operating the application, verify that the host machine meets the following prerequisites:
1. **Python Installation**: Python 3.9 or higher must be installed and active in the system's PATH.
2. **Framework Dependencies**: FastAPI, Uvicorn, SQLAlchemy, Jinja2, python-multipart, and pydantic. 
   *(Install via: `pip install fastapi uvicorn sqlalchemy jinja2 python-multipart pydantic`)*
3. **Database**: SQLite3 (automatically handled internally by Python).

## 3. Server Execution and Initialization
The platform must be hosted via its built-in ASGI server (Uvicorn).
1. Open a terminal (Command Prompt or PowerShell) with standard privileges.
2. Navigate to the extracted project directory containing the source code:
   ```bash
   cd path/to/Source_Code
   ```
3. Boot the application server using one of the following commands:
   - Development Mode (Live-Reload): `uvicorn main:app --reload`
   - Standard Execution: `python main.py`
4. Confirm successful startup by looking for the terminal message: `Application startup complete` or `Uvicorn running on http://127.0.0.1:8000`.

## 4. Operational Workflows

### 4.1 User Access and Registration
**Scope**: Creating operational accounts for staff and administrators.
1. Instruct new personnel to navigate to `http://127.0.0.1:8000/register`.
2. Personnel must fill out their credentials (Employee ID, Name, Mail, Role, and Password).
3. **Admin Provisioning**: For a user to gain access to the Admin Dashboard, ensure the "Role" field is submitted explicitly as `Admin` (case insensitive). Any other role will default to standard user dashboard capabilities.
4. After successful registration, log in using the Employee ID and Password at the root URL (`http://127.0.0.1:8000/`).

### 4.2 Standard User Operations (Risk Reporting)
**Scope**: Routine risk recording and mapping performed by security analysts.
1. Ensure the user is logged into the standard portal (`/dashboard`).
2. Navigate to the **Report Custom Risk** section if the observed vulnerability does not perfectly match a predefined template.
3. Fill out the interactive Risk Survey intelligently:
   - Provide the Risk Title and details.
   - Answer the structured multiple-choice questions accurately, as these dictate the quantitative **Impact** and **Likelihood** metrics.
4. Review the "Smart Mapped Controls" populated by the tokenization engine. If satisfactory, click **Save Risk**. 
5. Confirm the system flashes a success prompt, indicating the data has persisted to `custom_risks.json`.

### 4.3 Administrator Operations (Audit Oversight)
**Scope**: High-level review and monitoring of organizational compliance data.
1. Administrators must log in via the dedicated portal: `http://127.0.0.1:8000/admin/login`.
2. Once logged in, review the unified dashboard (`/admin/dashboard`) which automatically aggregates:
   - Relational data from the SQLite database (Total user counts/profiles).
   - Global risk definitions and customized risk entries submitted dynamically by analysts.
3. Review specific high-criticality entries. Ensure that the mapped **Annex A** mitigation controls provided by the system are being implemented structurally across the organization.

## 5. System Maintenance and Data Backups
Given the dual-layer storage approach, routine backups must include both relational data and flat configurations.
1. **Relational Database Backup**: Periodically copy `isms_vault.db` to a secure archival location. This preserves all user credentials, employee IDs, and roles.
2. **JSON Compliance Store Backup**: Periodically copy the `User_Side/custom_risks.json` file. This is crucial as it contains a living history of all custom risk assessment surveys and their respective criticalities.
3. **Configuration Safekeeping**: Avoid manually modifying `User_Side/controls.json` unless ISO 27001 standard frameworks undergo an official revision by the authoritative standard body.

## 6. Troubleshooting and Emergency Protocols
- **Port 8000 In Use**: If Uvicorn fails to start due to port binding issues, terminate the conflicting process or run the server on an alternate port: `uvicorn main:app --port 8080`.
- **Missing Module Errors**: If `ModuleNotFoundError` is raised upon execution, re-verify step 2 inside the *System Prerequisites*, ensuring pip dependencies were installed under the correct Python environment.
- **Login Rejections (Admin)**: A user attempting to use `/admin/login` will be blocked if their role does not exactly evaluate to `admin`. The user must register a new account or the database must be edited via a standard SQLite viewing tool to elevate their privileges.
