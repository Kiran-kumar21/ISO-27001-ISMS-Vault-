from fastapi import FastAPI, Depends, HTTPException, Form, status, Request, Response
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy import create_engine, Column, Integer, String, DateTime
# from sqlalchemy.ext.declarative import declarative_base # Deprecated
from sqlalchemy.orm import declarative_base
from sqlalchemy.orm import sessionmaker, Session
from datetime import datetime
import os
import json
from pydantic import BaseModel

# --- Database Configuration ---
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATABASE_URL = f"sqlite:///{os.path.join(BASE_DIR, 'isms_vault.db')}"

engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

# --- Models ---
class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    employee_id = Column(String, unique=True, nullable=False)
    name = Column(String, nullable=False)
    mail_id = Column(String, unique=True, nullable=False)
    role = Column(String, nullable=False)
    password = Column(String, nullable=False) # Plain text password
    last_login = Column(DateTime, nullable=True)

    def __repr__(self):
        return f"<User(employee_id={self.employee_id}, role={self.role})>"

# Create tables
Base.metadata.create_all(bind=engine)

# --- Dependency ---
def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

app = FastAPI()

# Mount static files if needed
# app.mount("/static", StaticFiles(directory="static"), name="static")

templates = Jinja2Templates(directory=BASE_DIR)

# --- Routes ---

@app.get("/", response_class=HTMLResponse)
async def login_page(request: Request, success: str = None):
    return templates.TemplateResponse("login.html", {"request": request, "success": success})

@app.post("/login", response_class=HTMLResponse)
async def login(request: Request, employee_id: str = Form(...), password: str = Form(...), db: Session = Depends(get_db)):
    user = db.query(User).filter(User.employee_id == employee_id).first()
    
    # Check credentials (PLAIN TEXT COMPARISON)
    if not user or user.password != password:
        return templates.TemplateResponse("login.html", {"request": request, "error": "Invalid credentials. Please try again."})
        
    if user.role.lower() == "admin":
        return templates.TemplateResponse("login.html", {"request": request, "error": "Administrators must login via the Admin Portal."})
    
    # Update last login if possible
    user.last_login = datetime.utcnow()
    db.commit()
    
    # Create session
    response = RedirectResponse(url="/dashboard", status_code=status.HTTP_303_SEE_OTHER)
    response.set_cookie(key="user_session", value=employee_id, httponly=True)
    return response

@app.get("/register", response_class=HTMLResponse)
async def register_page(request: Request):
    return templates.TemplateResponse("register.html", {"request": request})

@app.post("/register", response_class=HTMLResponse)
async def register(request: Request, employee_id: str = Form(...), name: str = Form(...), mail_id: str = Form(...), role: str = Form(...), password: str = Form(...), db: Session = Depends(get_db)):
    # Check if user already exists
    existing_user = db.query(User).filter(User.employee_id == employee_id).first()
    if existing_user:
        return templates.TemplateResponse("register.html", {"request": request, "error": "Employee ID already taken."})
    
    # Store plain text password
    new_user = User(employee_id=employee_id, name=name, mail_id=mail_id, password=password, role=role)
    db.add(new_user)
    db.commit()
    
    return RedirectResponse(url="/?success=Registration successful! Please login.", status_code=status.HTTP_303_SEE_OTHER)

@app.get("/logout")
async def logout():
    response = RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)
    response.delete_cookie(key="user_session")
    return response

# --- Risk Analysis Helper ---
OPTION_SCORES = {
    "Policy Update: We need better written rules for this situation.": {"L": 3, "I": 4},
    "Roles & Responsibilities: It wasn't clear who was supposed to handle this.": {"L": 3, "I": 4},
    "Segregation of Duties: One person had too much control, leading to this risk.": {"L": 4, "I": 5},
    "Project Management: This risk should have been caught during the planning phase.": {"L": 3, "I": 4},
    "Management Support: We need leadership to prioritize or fund the solution.": {"L": 4, "I": 5},
    "Contact with Authorities: We need to report this or get guidance from regulators/police.": {"L": 2, "I": 5},
    "Special Interest Groups: We need to consult industry experts to see how others fix this.": {"L": 2, "I": 3},
    "Threat Intelligence: We should have seen this coming based on external attack trends.": {"L": 3, "I": 4},
    "Asset Inventory: Did we not know this asset existed or who owned it?": {"L": 4, "I": 5},
    "Classification: Did we fail to determine how sensitive the data was?": {"L": 3, "I": 4},
    "Labelling: Was the data/device not marked (e.g., \"Confidential\")?": {"L": 2, "I": 3},
    "Acceptable Use: Was the asset used in a way that violates company rules?": {"L": 3, "I": 4},
    "Return of Assets: Was the asset not returned after a departure/project end?": {"L": 2, "I": 3},
    "Information Transfer: Was data put at risk while being moved (Email/USB/Cloud)?": {"L": 4, "I": 5},
    "Access Control & Rights: Did a user have access they didn't need or shouldn't have?": {"L": 5, "I": 5},
    "Identity & Authentication: Were there issues with user accounts, passwords, or proving identity?": {"L": 4, "I": 5},
    "Supplier Strategy & Agreements: Were there issues with vendor contracts or hardware sources?": {"L": 3, "I": 4},
    "Monitoring & Review: Did we fail to check whether the vendor was fulfilling security obligations?": {"L": 4, "I": 5},
    "Cloud Services: Does the risk specifically involve our cloud provider (AWS/Azure/Google)?": {"L": 3, "I": 5},
    "Continuity & Readiness: Did our \"Plan B\" fail or were we unprepared for this disruption?": {"L": 3, "I": 5},
    "Incident Management: Did we fail to detect, report, or learn from the breach correctly?": {"L": 4, "I": 5},
    "Legal & Compliance: Did we violate a law, privacy regulation, or fail an audit?": {"L": 2, "I": 5},
    "Screening: Did the background check miss a red flag?": {"L": 2, "I": 4},
    "Terms & Conditions: Did the employee's contract fail to clearly state their security duties?": {"L": 3, "I": 3},
    "Awareness & Training: Was the person not trained to spot this specific risk?": {"L": 4, "I": 4},
    "Disciplinary Process: Was a known rule broken and does this require a formal HR response?": {"L": 2, "I": 3},
    "Termination/Change: Was access not revoked when the person left or changed roles?": {"L": 3, "I": 5},
    "Remote Working: Did the risk occur because of home-working or public Wi‑Fi habits?": {"L": 3, "I": 3},
    "Event Reporting: Did the employee see something suspicious but fail to report it?": {"L": 3, "I": 4},
    "NDAs/Confidentiality: Did the person share secrets they were legally bound to protect?": {"L": 2, "I": 5},
    "Perimeter & Monitoring: Were fences breached or CCTV/alarms unable to detect an intruder?": {"L": 2, "I": 4},
    "Entry & Internal Rooms: Was a lock/badge reader bypassed or a secure door left propped open?": {"L": 3, "I": 4},
    "Physical/Environmental Threats: Did an incident involve fire, flood, or extreme weather?": {"L": 2, "I": 5},
    "Secure Area Procedures: Were sign-in or safety rules inside a restricted zone not followed?": {"L": 3, "I": 4},
    "Clear Desk & Clear Screen: Were sensitive documents or unlocked screens left visible to passersby?": {"L": 4, "I": 3},
    "Siting & Utilities: Did a server overheat due to AC failure or was equipment placed where unauthorized people could see it?": {"L": 2, "I": 4},
    "Off-Premises & Media: Was a laptop stolen off-site or did a USB drive containing sensitive data go missing?": {"L": 3, "I": 4},
    "Equipment Maintenance: Did a security failure occur because a device wasn't serviced or repaired in time?": {"L": 2, "I": 3},
    "Secure Disposal: Was a computer discarded or sold without properly wiping data?": {"L": 2, "I": 4},
    "Unattended Equipment: Did a user leave their desk without locking their computer or securing their mobile device?": {"L": 4, "I": 3},
    "Access Foundation: Did a user have excessive privileges, a weak password, or missing MFA?": {"L": 5, "I": 5},
    "System Hardening: Was a device unsecured, using default weak settings, or running unapproved software?": {"L": 4, "I": 5},
    "Data & Encryption: Was sensitive data unencrypted, a backup failed, or data not properly wiped/masked?": {"L": 4, "I": 5},
    "Network & Connectivity: Did a firewall fail, malicious site go unblocked, or Guest Wi‑Fi remain unsegregated from Corporate?": {"L": 4, "I": 5},
    "Safe Construction: Was there a coding flaw, missed security test, or insecure outsourced code?": {"L": 3, "I": 5},
    "Safe Environment: Was live customer data used in testing, or was a change pushed to production without approval?": {"L": 3, "I": 4},
    "Resource Hygiene: Did a system run out of space, malware get through, or were patches not applied timely?": {"L": 4, "I": 4},
    "Active Surveillance: Were logs missing, server clocks incorrect, or alerts not monitored?": {"L": 4, "I": 5}
}

def calculate_risk_scores(answers: dict):
    """
    Calculates Impact and Likelihood scores (1-5) based on survey answers.
    Returns: { 'impact': int, 'likelihood': int, 'criticality': str }
    """
    i_score = 0
    l_score = 0
    count_valid = 0
    
    for q, ans in answers.items():
        if ans in OPTION_SCORES:
            l_score += OPTION_SCORES[ans]["L"]
            i_score += OPTION_SCORES[ans]["I"]
            count_valid += 1

    # Normalize to 1-5 scale
    final_i = round(i_score / count_valid) if count_valid > 0 else 3
    final_l = round(l_score / count_valid) if count_valid > 0 else 3
    
    # Limit to 1-5 range
    final_i = max(1, min(5, final_i))
    final_l = max(1, min(5, final_l))
    
    # Determine Criticality
    prod = final_i * final_l
    if prod >= 20: crit = "CRITICAL"
    elif prod >= 12: crit = "HIGH"
    elif prod >= 6: crit = "MEDIUM"
    else: crit = "LOW"
    
    return {"impact": final_i, "likelihood": final_l, "criticality": crit}

QUESTION_TO_CONTROL_MAPPING = {
    "Which specific internal rule or design is lacking?": {
        "Policy Update: We need better written rules for this situation.": ["A.5.1"],
        "Roles & Responsibilities: It wasn't clear who was supposed to handle this.": ["A.5.2"],
        "Segregation of Duties: One person had too much control, leading to this risk.": ["A.5.3"],
        "Project Management: This risk should have been caught during the planning phase.": ["A.5.8"]
    },
    "Which external oversight and interaction is needed?": {
        "Management Support: We need leadership to prioritize or fund the solution.": ["A.5.4"],
        "Contact with Authorities: We need to report this or get guidance from regulators/police.": ["A.5.5"],
        "Special Interest Groups: We need to consult industry experts to see how others fix this.": ["A.5.6"],
        "Threat Intelligence: We should have seen this coming based on external attack trends.": ["A.5.7"]
    },
    "Identification & Classification (The Foundation)": {
        "Asset Inventory: Did we not know this asset existed or who owned it?": ["A.5.9"],
        "Classification: Did we fail to determine how sensitive the data was?": ["A.5.12"],
        "Labelling: Was the data/device not marked (e.g., \"Confidential\")?": ["A.5.13"]
    },
    "Lifecycle & Flow (The Movement)": {
        "Acceptable Use: Was the asset used in a way that violates company rules?": ["A.5.10"],
        "Return of Assets: Was the asset not returned after a departure/project end?": ["A.5.11"],
        "Information Transfer: Was data put at risk while being moved (Email/USB/Cloud)?": ["A.5.14"]
    },
    "Access & Identity Oversight (The \"Who\" and \"How\")": {
        "Access Control & Rights: Did a user have access they didn't need or shouldn't have?": ["A.5.15", "A.5.18"],
        "Identity & Authentication: Were there issues with user accounts, passwords, or proving identity?": ["A.5.16", "A.5.17"]
    },
    "Supply Chain Governance (Managing Partners)": {
        "Supplier Strategy & Agreements: Were there issues with vendor contracts or hardware sources?": ["A.5.19", "A.5.20", "A.5.21"],
        "Monitoring & Review: Did we fail to check whether the vendor was fulfilling security obligations?": ["A.5.22"],
        "Cloud Services: Does the risk specifically involve our cloud provider (AWS/Azure/Google)?": ["A.5.23"]
    },
    "Resilience & Response (Managing Disruption)": {
        "Continuity & Readiness: Did our \"Plan B\" fail or were we unprepared for this disruption?": ["A.5.24", "A.5.29", "A.5.30"],
        "Incident Management: Did we fail to detect, report, or learn from the breach correctly?": ["A.5.25", "A.5.26", "A.5.27", "A.5.28"],
        "Legal & Compliance: Did we violate a law, privacy regulation, or fail an audit?": ["A.5.31", "A.5.32", "A.5.33", "A.5.34", "A.5.35", "A.5.36", "A.5.37"]
    },
    "Pre-Employment (Trust & Verification)": {
        "Screening: Did the background check miss a red flag?": ["A.6.1"],
        "Terms & Conditions: Did the employee's contract fail to clearly state their security duties?": ["A.6.2"]
    },
    "During Employment (Awareness & Accountability)": {
        "Awareness & Training: Was the person not trained to spot this specific risk?": ["A.6.3"],
        "Disciplinary Process: Was a known rule broken and does this require a formal HR response?": ["A.6.4"],
        "Termination/Change: Was access not revoked when the person left or changed roles?": ["A.6.5"]
    },
    "Remote & Flexible Work (Environment)": {
        "Remote Working: Did the risk occur because of home-working or public Wi‑Fi habits?": ["A.6.7"],
        "Event Reporting: Did the employee see something suspicious but fail to report it?": ["A.6.8"]
    },
    "Compliance & Confidentiality (Legal)": {
        "NDAs/Confidentiality: Did the person share secrets they were legally bound to protect?": ["A.6.6"]
    },
    "Site Perimeter & Entry (The Outer Shell)": {
        "Perimeter & Monitoring: Were fences breached or CCTV/alarms unable to detect an intruder?": ["A.7.1", "A.7.4"],
        "Entry & Internal Rooms: Was a lock/badge reader bypassed or a secure door left propped open?": ["A.7.2", "A.7.3"]
    },
    "Environmental Protection (Internal Safety)": {
        "Physical/Environmental Threats: Did an incident involve fire, flood, or extreme weather?": ["A.7.5"],
        "Secure Area Procedures: Were sign-in or safety rules inside a restricted zone not followed?": ["A.7.6"],
        "Clear Desk & Clear Screen: Were sensitive documents or unlocked screens left visible to passersby?": ["A.7.7"]
    },
    "Asset Placement & Maintenance (The Hardware)": {
        "Siting & Utilities: Did a server overheat due to AC failure or was equipment placed where unauthorized people could see it?": ["A.7.8", "A.7.11"],
        "Off-Premises & Media: Was a laptop stolen off-site or did a USB drive containing sensitive data go missing?": ["A.7.9", "A.7.10"],
        "Equipment Maintenance: Did a security failure occur because a device wasn't serviced or repaired in time?": ["A.7.12"]
    },
    "Disposal & Movement (The Exit Path)": {
        "Secure Disposal: Was a computer discarded or sold without properly wiping data?": ["A.7.13"],
        "Unattended Equipment: Did a user leave their desk without locking their computer or securing their mobile device?": ["A.7.14"]
    },
    "Access & Hardening (The \"Who\" and \"How\")": {
        "Access Foundation: Did a user have excessive privileges, a weak password, or missing MFA?": ["A.8.2", "A.8.3", "A.8.4", "A.8.5"],
        "System Hardening: Was a device unsecured, using default weak settings, or running unapproved software?": ["A.8.1", "A.8.9", "A.8.19"]
    },
    "Data Protection & Network (The Core & the Pipe)": {
        "Data & Encryption: Was sensitive data unencrypted, a backup failed, or data not properly wiped/masked?": ["A.8.10", "A.8.11", "A.8.12", "A.8.13", "A.8.24"],
        "Network & Connectivity: Did a firewall fail, malicious site go unblocked, or Guest Wi‑Fi remain unsegregated from Corporate?": ["A.8.20", "A.8.21", "A.8.22", "A.8.23"]
    },
    "Development & Change (The Build & the Environment)": {
        "Safe Construction: Was there a coding flaw, missed security test, or insecure outsourced code?": ["A.8.25", "A.8.26", "A.8.27", "A.8.28", "A.8.29", "A.8.30"],
        "Safe Environment: Was live customer data used in testing, or was a change pushed to production without approval?": ["A.8.31", "A.8.32", "A.8.33", "A.8.34"]
    },
    "Hygiene & Surveillance (The Health & the Eyes)": {
        "Resource Hygiene: Did a system run out of space, malware get through, or were patches not applied timely?": ["A.8.6", "A.8.7", "A.8.8", "A.8.14"],
        "Active Surveillance: Were logs missing, server clocks incorrect, or alerts not monitored?": ["A.8.15", "A.8.16", "A.8.17"]
    }
}

def analyze_risk_and_map_controls(answers: dict):
    """
    Calculates Impact and Likelihood scores (1-5) based on 20-question survey answers.
    Also maps answers to relevant Annex A controls.
    Returns: { 'impact': int, 'likelihood': int, 'criticality': str, 'controls': list }
    """
    scores = calculate_risk_scores(answers)
    
    mapped_controls = set()
    for question, answer in answers.items():
        if question in QUESTION_TO_CONTROL_MAPPING:
            if answer in QUESTION_TO_CONTROL_MAPPING[question]:
                for ctrl in QUESTION_TO_CONTROL_MAPPING[question][answer]:
                    mapped_controls.add(ctrl)
    
    scores['controls'] = sorted(list(mapped_controls))
    return scores


@app.get("/admin/dashboard", response_class=HTMLResponse)
async def admin_dashboard(request: Request, db: Session = Depends(get_db)):
    employee_id = request.cookies.get("user_session")
    if not employee_id:
        return RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)
    
    current_user = db.query(User).filter(User.employee_id == employee_id).first()
    
    if not current_user or current_user.role.lower() != "admin":
         # If not admin, maybe redirect to user dashboard or show error
         return HTMLResponse(content="Access Denied: Admins Only", status_code=403)

    users = db.query(User).all()
    
    # Load risks and controls
    custom_risks = []
    predefined_risks = []
    custom_risks_file = os.path.join(BASE_DIR, "User_Side", "custom_risks.json")
    predefined_risks_file = os.path.join(BASE_DIR, "User_Side", "risks.json")
    controls_file = os.path.join(BASE_DIR, "User_Side", "controls.json")
    
    # Pre-load controls definitions
    control_definitions = {}
    if os.path.exists(controls_file):
        try:
            with open(controls_file, 'r') as f:
                controls_data = json.load(f)
                # Flatten the "details" dictionary which has keys like "0", "1", etc.
                if "details" in controls_data:
                    for category in controls_data["details"].values():
                        for control in category:
                            control_definitions[control.get("id")] = control
        except Exception as e:
            print(f"Error loading controls file: {e}")

    # Pre-load risks definitions to get controls and solutions
    risk_definitions = {}
    if os.path.exists(predefined_risks_file):
        try:
            with open(predefined_risks_file, 'r') as f:
                risks_data = json.load(f)
                for r in risks_data:
                    risk_definitions[r.get('name')] = r
        except Exception as e:
            print(f"Error loading predefined risks file: {e}")

    if os.path.exists(custom_risks_file):
        try:
            with open(custom_risks_file, 'r') as f:
                all_risks = json.load(f)
                # Sort descending by timestamp if available
                all_risks.sort(key=lambda x: x.get('timestamp', ''), reverse=True)
                
                custom_raw = [r for r in all_risks if r.get('type', 'custom') == 'custom']
                for r in custom_raw:
                    # Perform dynamic Risk Analysis and Control Mapping
                    if r.get('answers'):
                        analysis = analyze_risk_and_map_controls(r['answers'])
                        r['calculated_impact'] = analysis['impact']
                        r['calculated_likelihood'] = analysis['likelihood']
                        r['criticality'] = analysis['criticality']
                        # Only update controls if not already set (e.g. from smart match)
                        if not r.get('controls'):
                             r['controls'] = analysis['controls']
                custom_risks = custom_raw

                
                # Attach controls and solutions to predefined risks
                p_risks = [r for r in all_risks if r.get('type') == 'predefined']
                for pr in p_risks:
                    pr_def = risk_definitions.get(pr.get('riskTitle'), {})
                    pr['controls'] = pr_def.get('controls', [])
                    pr['solutions'] = pr_def.get('solutions', [])
                    
                    # Attach Likelihood and Impact from definition
                    l_val = pr_def.get('l', 3)
                    i_val = pr_def.get('i', 3)
                    pr['calculated_likelihood'] = l_val
                    pr['calculated_impact'] = i_val
                    
                    prod = l_val * i_val
                    if prod >= 20: crit = "CRITICAL"
                    elif prod >= 12: crit = "HIGH"
                    elif prod >= 6: crit = "MEDIUM"
                    else: crit = "LOW"
                    pr['criticality'] = crit

                predefined_risks = p_risks
        except Exception as e:
            print(f"Error loading custom risks: {e}")
    
    response = templates.TemplateResponse("Admin_Side/admin.html", {
        "request": request, 
        "users": users, 
        "user": current_user,
        "custom_risks": custom_risks,
        "predefined_risks": predefined_risks,
        "control_definitions": control_definitions
    })
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    response.headers["Pragma"] = "no-cache"
    return response

@app.get("/admin/login", response_class=HTMLResponse)
async def admin_login_page(request: Request):
    return templates.TemplateResponse("Admin_Side/admin_login.html", {"request": request})

@app.post("/admin/login", response_class=HTMLResponse)
async def admin_login(request: Request, employee_id: str = Form(...), password: str = Form(...), db: Session = Depends(get_db)):
    user = db.query(User).filter(User.employee_id == employee_id).first()
    
    # Check credentials and role
    if not user or user.password != password or user.role.lower() != "admin":
        return templates.TemplateResponse("Admin_Side/admin_login.html", {"request": request, "error": "Invalid admin credentials or access denied."})
    
    # Update last login if possible
    user.last_login = datetime.utcnow()
    db.commit()
    
    # Create session
    response = RedirectResponse(url="/admin/dashboard", status_code=status.HTTP_303_SEE_OTHER)
    response.set_cookie(key="user_session", value=employee_id, httponly=True)
    return response

@app.get("/dashboard", response_class=HTMLResponse)
async def user_dashboard(request: Request, db: Session = Depends(get_db)):
    employee_id = request.cookies.get("user_session")
    if not employee_id:
        return RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)
    
    user = db.query(User).filter(User.employee_id == employee_id).first()
    
    response = templates.TemplateResponse("User_Side/user.html", {"request": request})
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    response.headers["Pragma"] = "no-cache"
    return response

class RiskModel(BaseModel):
    name: str
    empId: str
    riskTitle: str
    description: str
    impact: int = 0
    likelihood: int = 0
    timestamp: str
    type: str = "custom"
    matchedRisk: str = ""
    controls: list = []
    solutions: list = []
    answers: dict = {}

@app.get("/{filename}.json")
async def get_json_file(filename: str, request: Request):
    employee_id = request.cookies.get("user_session")
    if not employee_id:
        raise HTTPException(status_code=401, detail="Authentication required")
        
    file_path = os.path.join(BASE_DIR, "User_Side", f"{filename}.json")
    if os.path.exists(file_path):
        from fastapi.responses import FileResponse
        return FileResponse(file_path)
    raise HTTPException(status_code=404, detail="File not found")

@app.post("/save_risk")
async def save_risk(risk: RiskModel):
    try:
        custom_risks_file = os.path.join(BASE_DIR, "User_Side", "custom_risks.json")
        
        # Load existing data or initialize empty list
        if os.path.exists(custom_risks_file):
            with open(custom_risks_file, 'r') as f:
                try:
                    data = json.load(f)
                except json.JSONDecodeError:
                    data = []
        else:
            data = []
        
        # Automate Annex Control mapping for custom risks
        if risk.type == "custom" and risk.answers:
            analysis = analyze_risk_and_map_controls(risk.answers)
            risk_dict = risk.dict()
            # If front-end didn't send controls (e.g. user dismissed smart match), populate from survey
            if not risk_dict.get('controls'):
                risk_dict['controls'] = analysis['controls']
            data.append(risk_dict)
        else:
            data.append(risk.dict())

        with open(custom_risks_file, 'w') as f:
            json.dump(data, f, indent=4)

            
        return {"status": "success", "message": "Risk saved successfully"}
    except Exception as e:
        return {"status": "error", "message": str(e)}

# --- Startup Event to Seed Data ---
# Removed default user seeding as per request.


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=8000)