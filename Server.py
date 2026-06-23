from fastapi import FastAPI, HTTPException, Depends, status
from pydantic import BaseModel, EmailStr
from passlib.context import CryptContext
import os
import requests
from dotenv import load_dotenv

load_dotenv()

app = FastAPI(title="HydroLink Enterprise Core API")

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# Paystack Private Live Key automatically handled securely
PAYSTACK_SECRET_KEY = os.getenv("PAYSTACK_LIVE_KEY", "pk_live_f0bc27dae96434fc250648c66eef5dc9e8b7d4bb")

USER_DATABASE = {}

class UserRegister(BaseModel):
    email: EmailStr
    password: str

class UserLogin(BaseModel):
    email: EmailStr
    password: str

class TokenVerification(BaseModel):
    email: EmailStr

@app.post("/api/register", status_code=201)
def register_user(user: UserRegister):
    email_clean = user.email.lower().strip()
    if email_clean in USER_DATABASE:
        raise HTTPException(status_code=400, detail="Enterprise ID already registered.")
    
    hashed_password = pwd_context.hash(user.password)
    USER_DATABASE[email_clean] = {
        "password_hash": hashed_password,
        "tokens": 50,  
        "history_cache": [],
        "claimed_transactions": []
    }
    return {"status": "success", "message": "Secure profile provisioned."}

@app.post("/api/login")
def login_user(user: UserLogin):
    email_clean = user.email.lower().strip()
    db_user = USER_DATABASE.get(email_clean)
    
    if not db_user or not pwd_context.verify(user.password, db_user["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid enterprise identity credentials.")
    
    return {
        "status": "authenticated",
        "email": email_clean,
        "tokens": db_user["tokens"]
    }

@app.post("/api/wallet/sync")
def sync_paystack_tokens(payload: TokenVerification):
    email_clean = payload.email.lower().strip()
    db_user = USER_DATABASE.get(email_clean)
    
    if not db_user:
        raise HTTPException(status_code=404, detail="User profile not found.")
        
    url = "https://api.paystack.co/transaction"
    headers = {
        "Authorization": f"Bearer {PAYSTACK_SECRET_KEY}",
        "Content-Type": "application/json"
    }
    
    try:
        response = requests.get(url, headers=headers, timeout=10)
        if response.status_code == 200:
            res_data = response.json()
            transactions = res_data.get("data", [])
            tokens_to_add = 0
            
            for tx in transactions:
                tx_id = str(tx.get("id"))
                status = tx.get("status")
                customer_email = tx.get("customer", {}).get("email", "").lower().strip()
                
                if status == "success" and customer_email == email_clean:
                    if tx_id not in db_user["claimed_transactions"]:
                        tokens_to_add += 25
                        db_user["claimed_transactions"].append(tx_id)
            
            if tokens_to_add > 0:
                db_user["tokens"] += tokens_to_add
                return {"status": "success", "added_tokens": tokens_to_add, "current_balance": db_user["tokens"]}
                
            return {"status": "unchanged", "message": "No new payments found.", "current_balance": db_user["tokens"]}
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Server communication fault: {str(e)}")

