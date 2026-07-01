from fastapi import FastAPI, Depends, UploadFile, File, HTTPException, BackgroundTasks, Request
from fastapi.responses import PlainTextResponse
from sqlalchemy.orm import Session
from sqlalchemy import text
from typing import List
import database
import models
import enrichment
from datetime import datetime, timedelta
import os
import secrets
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded

# Initialize Rate Limiter
limiter = Limiter(key_func=get_remote_address)

# Initialize the db tables 
models.Base.metadata.create_all(bind=database.engine)

app = FastAPI(title="Phish_ETL API")
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

# Setup Authentication Secrets
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "supersecret")
ACTIVE_TOKEN = secrets.token_urlsafe(32)

def verify_admin(request: Request):
    """Dependency to lock down administrative API routes."""
    auth = request.headers.get("Authorization")
    # SECURITY: Using secrets.compare_digest to prevent timing attacks. Type checking is necessary before string comparison.
    expected_auth = f"Bearer {ACTIVE_TOKEN}"
    if not auth or not isinstance(auth, str) or not secrets.compare_digest(auth, expected_auth):
        raise HTTPException(status_code=401, detail="Unauthorized")
    return True

@app.post("/api/login")
@limiter.limit("5/minute")
def login(data: dict, request: Request, db: Session = Depends(database.get_db)):
    success = False
    password = data.get("password")
    # SECURITY: Using secrets.compare_digest to prevent timing attacks. Type checking is necessary before string comparison.
    if isinstance(password, str) and secrets.compare_digest(password, ADMIN_PASSWORD):
        success = True
    
    # Audit Logging
    # SECURITY: Using get_remote_address instead of request.client.host to prevent IP spoofing when behind a reverse proxy and avoid AttributeError.
    log = models.AdminLoginLog(ip_address=get_remote_address(request), success=success)
    db.add(log)
    db.commit()

    if success:
        return {"token": ACTIVE_TOKEN}
    raise HTTPException(status_code=401, detail="Invalid password")

@app.get("/health")
def health_check():
    return {"status": "ok", "timestamp": datetime.utcnow()}

@app.post("/api/ingest")
async def ingest_email(
    background_tasks: BackgroundTasks,
    file: UploadFile = File(None), 
    db: Session = Depends(database.get_db)
):
    """Ingests files, extracts IOCs, creates DB entries, and triggers ASGI OSINT tasks."""
    if not file:
        raise HTTPException(status_code=400, detail="No file uploaded")
    
    filename = file.filename.lower()
    
    import parsers
    content = await file.read()
    try:
        parsed_data = parsers.parse_eml(content)
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Failed to parse email: {str(e)}")
    
    message_id = parsed_data["message_id"]

    # Prevent duplicate by Message-ID
    existing = db.query(models.EmailSubmission).filter(models.EmailSubmission.message_id == message_id).first()
    if existing:
        return {"status": "duplicate", "message": "Email already ingested", "id": existing.id}

    # Save to database
    submission = models.EmailSubmission(
        message_id=message_id,
        subject=parsed_data["subject"],
        sender=parsed_data["sender"]
    )
    db.add(submission)
    db.commit()
    db.refresh(submission)

    for ind in parsed_data["indicators"]:
        new_ind = models.Indicator(
            submission_id=submission.id,
            indicator_type=ind["type"],
            value=ind["value"],
            status="PENDING"
        )
        db.add(new_ind)
    db.commit()
    
    # Asynchronous Enrichment Launch
    inds = db.query(models.Indicator).filter(models.Indicator.submission_id == submission.id).all()
    
    # Global Trusted Domains
    GLOBAL_TRUSTED = ["google.com", "microsoft.com", "fortinet.com", "paloaltonetworks.com", "google.co.uk", "office.com"]
    CUSTOM_TRUSTED = [d.pattern.lower() for d in db.query(models.AllowedDomain).all() if d.pattern]
    SUSPECT_PROVIDERS = ["github.com", "dropbox.com", "onedrive.live.com", "sharepoint.com", "s3.amazonaws.com", "storage.googleapis.com", "web.app", "firebaseapp.com", "vercel.app"]

    for ind in inds:
        # Check if allowlisted or suspect
        val = ind.value.lower()
        if any(trusted in val for trusted in GLOBAL_TRUSTED):
            ind.is_allowlisted = True
            ind.allowlist_reason = "Global Trusted Provider"
        elif any(trusted in val for trusted in CUSTOM_TRUSTED):
            ind.is_allowlisted = True
            ind.allowlist_reason = "Admin Defined Allowlist"
        elif any(suspect in val for suspect in SUSPECT_PROVIDERS):
            ind.is_allowlisted = False # Still suspect, but we tag it in reason for UI alert
            ind.allowlist_reason = "Suspect Provider (Commonly Abused)"
        
        db.add(ind) # Mark dirty for save
        background_tasks.add_task(enrichment.enrich_indicator, ind.id)
    
    db.commit() # Save all allowlist/flagging changes once
    
    return {"status": "success", "message": f"Ingested {filename}", "id": submission.id, "indicators": len(parsed_data["indicators"])}

@app.get("/api/queue", dependencies=[Depends(verify_admin)])
def get_review_queue(db: Session = Depends(database.get_db)):
    """Returns indicators waiting for approval."""
    from sqlalchemy.orm import joinedload
    indicators = db.query(models.Indicator).options(joinedload(models.Indicator.submission)).filter(models.Indicator.status == "PENDING").all()
    queue = []
    for ind in indicators:
        queue.append({
            "id": ind.id,
            "type": ind.indicator_type,
            "value": ind.value,
            "score": ind.vt_score,
            "enrichment_details": ind.enrichment_details,
            "status": ind.status,
            "is_allowlisted": ind.is_allowlisted,
            "allowlist_reason": ind.allowlist_reason,
            "sender": ind.submission.sender if ind.submission else "Unknown",
            "subject": ind.submission.subject if ind.submission else "Unknown",
            "submitted_at": ind.submission.submitted_at.isoformat() if ind.submission and ind.submission.submitted_at else datetime.utcnow().isoformat()
        })
    return {"queue": queue}

@app.get("/api/history", dependencies=[Depends(verify_admin)])
def get_history_queue(db: Session = Depends(database.get_db)):
    """Returns indicators that were APPROVED or DENIED."""
    from sqlalchemy.orm import joinedload
    indicators = db.query(models.Indicator).options(joinedload(models.Indicator.submission)).filter(models.Indicator.status.in_(["APPROVED", "DENIED"])).order_by(models.Indicator.id.desc()).all()
    history = []
    for ind in indicators:
        history.append({
            "id": ind.id,
            "type": ind.indicator_type,
            "value": ind.value,
            "score": ind.vt_score,
            "enrichment_details": ind.enrichment_details,
            "status": ind.status,
            "is_allowlisted": ind.is_allowlisted,
            "allowlist_reason": ind.allowlist_reason,
            "sender": ind.submission.sender if ind.submission else "Unknown",
            "subject": ind.submission.subject if ind.submission else "Unknown",
            "submitted_at": ind.submission.submitted_at.isoformat() if ind.submission and ind.submission.submitted_at else datetime.utcnow().isoformat()
        })
    return {"history": history}

@app.post("/api/verdict/{indicator_id}", dependencies=[Depends(verify_admin)])
def update_verdict(indicator_id: int, status: str, db: Session = Depends(database.get_db)):
    """Update verdict to APPROVED or DENIED."""
    ind = db.query(models.Indicator).filter(models.Indicator.id == indicator_id).first()
    if not ind:
        raise HTTPException(status_code=404, detail="Indicator not found")
    if status not in ["APPROVED", "DENIED", "PENDING"]:
        raise HTTPException(status_code=400, detail="Invalid status")
        
    ind.status = status
    db.commit()
    return {"status": "success", "new_status": ind.status}

@app.get("/api/feeds/edl/{feed_type}", response_class=PlainTextResponse)
def export_edl(feed_type: str, request: Request, db: Session = Depends(database.get_db)):
    """Exports deduplicated APPROVED indicators (ip or url) for firewall ingestion, mapped with TTL logs."""
    feed_type_upper = feed_type.upper()
    if feed_type_upper not in ["IP", "URL"]:
        raise HTTPException(status_code=400, detail="Feed type must be 'ip' or 'url'")

    # Firewall Auditing
    # SECURITY: Using get_remote_address instead of request.client.host to prevent IP spoofing when behind a reverse proxy and avoid AttributeError.
    log = models.FeedAccessLog(endpoint=feed_type_upper, ip_address=get_remote_address(request))
    db.add(log)
    db.commit()

    # TTL Logic
    ttl_days = int(os.getenv("INDICATOR_TTL_DAYS", 30))
    expiration_date = datetime.utcnow() - timedelta(days=ttl_days)
    
    indicators = (db.query(models.Indicator)
        .join(models.Indicator.submission)
        .filter(models.Indicator.status == "APPROVED")
        .filter(models.Indicator.indicator_type == feed_type_upper)
        .filter(models.EmailSubmission.submitted_at >= expiration_date)
        .all())
    
    # Deduplicate arrays explicitly via set()
    edl_lines = list(set([ind.value for ind in indicators]))
    return "\n".join(edl_lines)

@app.delete("/api/indicator/{indicator_id}", dependencies=[Depends(verify_admin)])
def delete_indicator(indicator_id: int, db: Session = Depends(database.get_db)):
    """Permanently drops an indicator."""
    ind = db.query(models.Indicator).filter(models.Indicator.id == indicator_id).first()
    if not ind:
        raise HTTPException(status_code=404, detail="Indicator not found")
    db.delete(ind)
    db.commit()
    return {"status": "success"}

@app.delete("/api/clear", dependencies=[Depends(verify_admin)])
def clear_database(db: Session = Depends(database.get_db)):
    """DANGEROUS: Wipes entire testing database."""
    db.query(models.Indicator).delete()
    db.query(models.EmailSubmission).delete()
    db.commit()
    return {"status": "success"}

@app.get("/api/status", dependencies=[Depends(verify_admin)])
def system_status(db: Session = Depends(database.get_db)):
    """Backend operations health check dashboard API."""
    try:
        db.execute(text("SELECT 1"))
        db_status = "Online"
    except:
        db_status = "Offline"
        
    # Check for keys in DB as well
    urlhaus_key = db.query(models.Setting).filter(models.Setting.key == "urlhaus_api_key").first()
    threatfox_key = db.query(models.Setting).filter(models.Setting.key == "threatfox_api_key").first()
    vt_key = db.query(models.Setting).filter(models.Setting.key == "vt_api_key").first()
    
    return {
        "internal": {
            "postgres": db_status,
            "emails_parsed": db.query(models.EmailSubmission).count(),
            "indicators_tracked": db.query(models.Indicator).count(),
            "indicator_ttl_days": int(os.getenv("INDICATOR_TTL_DAYS", 30))
        },
        "external": {
            "urlhaus_api": "Authenticated" if urlhaus_key and urlhaus_key.value else "Public Mapping",
            "threatfox_api": "Authenticated" if threatfox_key and threatfox_key.value else "Public Mapping",
            "virustotal_api": "Configured (DB)" if vt_key and vt_key.value else ("Configured (Env)" if os.getenv("VT_API_KEY") else "Missing Key")
        }
    }

@app.get("/api/settings", dependencies=[Depends(verify_admin)])
def get_settings(db: Session = Depends(database.get_db)):
    """Retrieves current setting keys (values masked)."""
    settings = db.query(models.Setting).all()
    return {s.key: (s.value[:4] + "********" if s.value and len(s.value) > 8 else "********" if s.value else "") for s in settings}

@app.post("/api/settings", dependencies=[Depends(verify_admin)])
def update_settings(data: dict, db: Session = Depends(database.get_db)):
    """Updates or creates settings."""
    for key, value in data.items():
        if not value: continue # Skip empty updates
        setting = db.query(models.Setting).filter(models.Setting.key == key).first()
        if setting:
            setting.value = value
        else:
            db.add(models.Setting(key=key, value=value))
    db.commit()
    return {"status": "success"}

@app.get("/api/logs/edl", dependencies=[Depends(verify_admin)])
def get_edl_logs(db: Session = Depends(database.get_db)):
    """Returns the scrolling access logs for Palo Alto fetching blocks."""
    logs = db.query(models.FeedAccessLog).order_by(models.FeedAccessLog.id.desc()).limit(50).all()
    return [{"id": l.id, "endpoint": l.endpoint, "ip": l.ip_address, "time": l.accessed_at.isoformat()} for l in logs]

@app.get("/api/logs/admin", dependencies=[Depends(verify_admin)])
def get_admin_logs(db: Session = Depends(database.get_db)):
    """Returns recent admin login logs for security auditing."""
    logs = db.query(models.AdminLoginLog).order_by(models.AdminLoginLog.id.desc()).limit(50).all()
    return [{"id": l.id, "ip": l.ip_address, "success": l.success, "time": l.attempted_at.isoformat()} for l in logs]

@app.get("/api/allowlist", dependencies=[Depends(verify_admin)])
def get_allowlist(db: Session = Depends(database.get_db)):
    """Returns custom allowlisted patterns."""
    domains = db.query(models.AllowedDomain).all()
    return [{"id": d.id, "pattern": d.pattern, "note": d.note, "added_at": d.added_at.isoformat()} for d in domains]

@app.post("/api/allowlist", dependencies=[Depends(verify_admin)])
def add_allowlist(data: dict, db: Session = Depends(database.get_db)):
    """Adds a new pattern to custom allowlist."""
    pattern = data.get("pattern", "").lower().strip()
    if not pattern:
        raise HTTPException(status_code=400, detail="Pattern required")
    existing = db.query(models.AllowedDomain).filter(models.AllowedDomain.pattern == pattern).first()
    if existing:
         raise HTTPException(status_code=400, detail="Pattern already exists")
    
    new_d = models.AllowedDomain(pattern=pattern, note=data.get("note"))
    db.add(new_d)
    db.commit()
    return {"status": "success"}

@app.delete("/api/allowlist/{item_id}", dependencies=[Depends(verify_admin)])
def delete_allowlist(item_id: int, db: Session = Depends(database.get_db)):
    """Removes a pattern from allowlist."""
    d = db.query(models.AllowedDomain).filter(models.AllowedDomain.id == item_id).first()
    if not d:
        raise HTTPException(status_code=404, detail="Not found")
    db.delete(d)
    db.commit()
    return {"status": "success"}
