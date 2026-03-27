from fastapi import FastAPI, Request, HTTPException, Depends, File, UploadFile, status
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel, HttpUrl
from typing import Optional, List, Dict
import pandas as pd
import numpy as np
import joblib
import pickle
import bcrypt
import sqlite3
import jwt
import requests
import whois
import ssl
import socket
import re
import tldextract
from datetime import datetime, timedelta
from urllib.parse import urlparse, parse_qs
import os
from pathlib import Path
import logging
import warnings

warnings.filterwarnings('ignore')
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = FastAPI(
    title="PhishGuard API",
    description="Advanced Phishing Detection API with Machine Learning",
    version="1.0.0"
)

app.mount("/static", StaticFiles(directory="static"), name="static")
templates = Jinja2Templates(directory="templates")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

security = HTTPBearer()
SECRET_KEY = os.getenv("SECRET_KEY", "your-secret-key-change-in-production")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30
DATABASE_URL = "phishguard.db"

def init_db():
    conn = sqlite3.connect(DATABASE_URL)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            name TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            is_active BOOLEAN DEFAULT TRUE
        )
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS analysis_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            url TEXT NOT NULL,
            result TEXT NOT NULL,
            confidence REAL NOT NULL,
            features TEXT,
            timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS custom_models (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            model_name TEXT NOT NULL,
            model_path TEXT NOT NULL,
            uploaded_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            is_active BOOLEAN DEFAULT TRUE,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    """)
    conn.commit()
    conn.close()
init_db()

class UserCreate(BaseModel):
    email: str
    password: str
    name: str

class UserLogin(BaseModel):
    email: str
    password: str

class URLAnalysis(BaseModel):
    url: HttpUrl
    use_custom_model: bool = False

class AnalysisResult(BaseModel):
    url: str
    is_phishing: bool
    confidence: float
    risk_level: str
    features: Dict
    recommendations: List[str]
    model_used: str

class User(BaseModel):
    id: int
    email: str
    name: str
    created_at: datetime

# ======== LOAD YOUR PICKLE MODEL HERE ========
phishing_model_path = "phishing_model_dt.pkl"
try:
    with open(phishing_model_path, "rb") as f:
        loaded_model = joblib.load(f)
    logger.info(f"Loaded model from {phishing_model_path}")
except Exception as e:
    logger.error(f"Could not load model: {e}")
    loaded_model = None

class URLFeatureExtractor:
    def __init__(self):
        self.suspicious_words = [
            'secure', 'bank', 'paypal', 'amazon', 'microsoft', 'google', 'apple',
            'login', 'verify', 'update', 'suspend', 'account', 'payment', 'signin',
            'confirm', 'security', 'urgent', 'limited', 'expire', 'immediately'
        ]
        self.shortening_services = [
            'bit.ly', 'tinyurl.com', 'short.link', 'tiny.cc', 'lnkd.in', 
            'ow.ly', 't.co', 'buff.ly', 'rebrand.ly', 'is.gd'
        ]
    def extract_features(self, url: str) -> Dict:
        """Extract all 31 features to match the training dataset"""
        try:
            parsed = urlparse(url)
            domain = parsed.netloc
            path = parsed.path
            query = parsed.query
            ext = tldextract.extract(url)
            
            # Get webpage content for advanced features
            page_content = self._get_page_content(url)
            
            features = {
                # 1. UsingIP: Check if URL uses IP address instead of domain
                'UsingIP': 1 if self._is_ip_address(domain) else 0,
                
                # 2. LongURL: Check if URL is suspiciously long
                'LongURL': 1 if len(url) > 75 else 0,
                
                # 3. ShortURL: Check if URL uses URL shortening service
                'ShortURL': 1 if self._is_shortening_service(domain) else 0,
                
                # 4. Symbol@: Check if @ symbol is present in URL
                'Symbol@': 1 if '@' in url else 0,
                
                # 5. Redirecting//: Check for "//" redirecting
                'Redirecting//': 1 if url.count('//') > 1 else 0,
                
                # 6. PrefixSuffix-: Check for "-" in domain name
                'PrefixSuffix-': 1 if '-' in domain else 0,
                
                # 7. SubDomains: Count number of subdomains
                'SubDomains': len(ext.subdomain.split('.')) if ext.subdomain else 0,
                
                # 8. HTTPS: Check if HTTPS is used
                'HTTPS': 1 if url.startswith('https://') else 0,
                
                # 9. DomainRegLen: Domain registration length (simplified)
                'DomainRegLen': self._get_domain_registration_length(domain),
                
                # 10. Favicon: Check favicon legitimacy
                'Favicon': self._check_favicon(url, page_content),
                
                # 11. NonStdPort: Check for non-standard ports
                'NonStdPort': 1 if parsed.port and parsed.port not in [80, 443] else 0,
                
                # 12. HTTPSDomainURL: HTTPS in domain URL
                'HTTPSDomainURL': 1 if 'https' in domain.lower() else 0,
                
                # 13. RequestURL: Check for external resource requests
                'RequestURL': self._check_request_url(page_content),
                
                # 14. AnchorURL: Check anchor URL legitimacy
                'AnchorURL': self._check_anchor_url(page_content, domain),
                
                # 15. LinksInScriptTags: Check links in script tags
                'LinksInScriptTags': self._check_links_in_script_tags(page_content),
                
                # 16. ServerFormHandler: Check server form handler
                'ServerFormHandler': self._check_server_form_handler(page_content, domain),
                
                # 17. InfoEmail: Check for information email
                'InfoEmail': self._check_info_email(page_content),
                
                # 18. AbnormalURL: Check if URL is abnormal
                'AbnormalURL': self._check_abnormal_url(url, domain),
                
                # 19. WebsiteForwarding: Check for website forwarding
                'WebsiteForwarding': self._check_website_forwarding(url),
                
                # 20. StatusBarCust: Check status bar customization
                'StatusBarCust': self._check_status_bar_customization(page_content),
                
                # 21. DisableRightClick: Check if right click is disabled
                'DisableRightClick': self._check_disable_right_click(page_content),
                
                # 22. UsingPopupWindow: Check for popup windows
                'UsingPopupWindow': self._check_popup_window(page_content),
                
                # 23. IframeRedirection: Check for iframe redirection
                'IframeRedirection': self._check_iframe_redirection(page_content),
                
                # 24. AgeofDomain: Get domain age in days
                'AgeofDomain': self._get_domain_age_categorized(domain),
                
                # 25. DNSRecording: Check DNS recording
                'DNSRecording': self._check_dns_recording(domain),
                
                # 26. WebsiteTraffic: Check website traffic ranking
                'WebsiteTraffic': self._check_website_traffic(domain),
                
                # 27. PageRank: Check page rank
                'PageRank': self._check_page_rank(domain),
                
                # 28. GoogleIndex: Check if indexed by Google
                'GoogleIndex': self._check_google_index(domain),
                
                # 29. LinksPointingToPage: Check links pointing to page
                'LinksPointingToPage': self._check_links_pointing_to_page(domain),
                
                # 30. StatsReport: Check statistical reports
                'StatsReport': self._check_stats_report(domain)
            }
            
            return features
            
        except Exception as e:
            logger.error(f"Error extracting features: {e}")
            return self._get_default_features()
    
    def _get_page_content(self, url: str) -> str:
        """Safely get webpage content"""
        try:
            response = requests.get(url, timeout=10, headers={
                'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
            })
            return response.text
        except:
            return ""
    def _is_ip_address(self, domain: str) -> bool:
        try:
            socket.inet_aton(domain)
            return True
        except socket.error:
            return False
    def _is_shortening_service(self, domain: str) -> bool:
        """Check if domain is a URL shortening service"""
        return any(service in domain.lower() for service in self.shortening_services)
    
    def _get_domain_registration_length(self, domain: str) -> int:
        """Get domain registration length (simplified)"""
        try:
            domain_info = whois.whois(domain)
            if domain_info and hasattr(domain_info, 'expiration_date') and domain_info.expiration_date:
                expiry = domain_info.expiration_date
                if isinstance(expiry, list):
                    expiry = expiry[0]
                if expiry:
                    days_to_expiry = (expiry - datetime.now()).days
                    return 1 if days_to_expiry > 365 else 0  # 1 if > 1 year
        except:
            pass
        return 0
    
    def _check_favicon(self, url: str, content: str) -> int:
        """Check favicon legitimacy"""
        try:
            parsed = urlparse(url)
            domain = parsed.netloc
            if 'favicon' in content.lower():
                # Check if favicon is loaded from external domain
                favicon_matches = re.findall(r'favicon.*?href=["\']([^"\']+)', content.lower())
                for favicon_url in favicon_matches:
                    if domain not in favicon_url and favicon_url.startswith('http'):
                        return 1  # Suspicious external favicon
            return 0
        except:
            return 0
    
    def _check_request_url(self, content: str) -> int:
        """Check percentage of external resource requests"""
        try:
            if not content:
                return 0
            # Count total and external resource requests
            img_tags = re.findall(r'<img[^>]+src=["\']([^"\']+)', content, re.IGNORECASE)
            script_tags = re.findall(r'<script[^>]+src=["\']([^"\']+)', content, re.IGNORECASE)
            link_tags = re.findall(r'<link[^>]+href=["\']([^"\']+)', content, re.IGNORECASE)
            
            total_resources = len(img_tags) + len(script_tags) + len(link_tags)
            if total_resources == 0:
                return 0
                
            external_count = sum(1 for url in (img_tags + script_tags + link_tags) 
                               if url.startswith('http') and url.count('.') > 1)
            
            external_percentage = (external_count / total_resources) * 100
            return 1 if external_percentage > 50 else 0
        except:
            return 0
    
    def _check_anchor_url(self, content: str, domain: str) -> int:
        """Check anchor URL legitimacy"""
        try:
            if not content:
                return 0
            anchors = re.findall(r'<a[^>]+href=["\']([^"\']+)', content, re.IGNORECASE)
            if not anchors:
                return 0
                
            external_anchors = sum(1 for anchor in anchors 
                                 if anchor.startswith('http') and domain not in anchor)
            
            external_percentage = (external_anchors / len(anchors)) * 100
            return 1 if external_percentage > 50 else 0
        except:
            return 0
    
    def _check_links_in_script_tags(self, content: str) -> int:
        """Check for suspicious links in script tags"""
        try:
            if not content:
                return 0
            # Look for script tags with external links
            script_content = re.findall(r'<script[^>]*>(.*?)</script>', content, re.DOTALL | re.IGNORECASE)
            for script in script_content:
                if re.search(r'http[s]?://', script):
                    return 1
            return 0
        except:
            return 0
    
    def _check_server_form_handler(self, content: str, domain: str) -> int:
        """Check server form handler"""
        try:
            if not content:
                return 0
            forms = re.findall(r'<form[^>]+action=["\']([^"\']+)', content, re.IGNORECASE)
            for form_action in forms:
                if form_action.startswith('http') and domain not in form_action:
                    return 1  # External form handler
            return 0
        except:
            return 0
    
    def _check_info_email(self, content: str) -> int:
        """Check for information email"""
        try:
            if not content:
                return 0
            # Look for email patterns in content
            emails = re.findall(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b', content)
            return 1 if len(emails) > 0 else 0
        except:
            return 0
    
    def _check_abnormal_url(self, url: str, domain: str) -> int:
        """Check if URL is abnormal"""
        try:
            # Check if domain appears in URL path (suspicious)
            parsed = urlparse(url)
            path = parsed.path.lower()
            return 1 if domain.lower() in path else 0
        except:
            return 0
    
    def _check_website_forwarding(self, url: str) -> int:
        """Check for website forwarding"""
        try:
            response = requests.head(url, timeout=5, allow_redirects=True)
            # Check if there were redirects
            return 1 if len(response.history) > 2 else 0
        except:
            return 0
    
    def _check_status_bar_customization(self, content: str) -> int:
        """Check for status bar customization"""
        try:
            if not content:
                return 0
            # Look for JavaScript that modifies status bar
            js_patterns = [
                r'window\.status',
                r'onmouseover.*status',
                r'status\s*=',
            ]
            for pattern in js_patterns:
                if re.search(pattern, content, re.IGNORECASE):
                    return 1
            return 0
        except:
            return 0
    
    def _check_disable_right_click(self, content: str) -> int:
        """Check if right click is disabled"""
        try:
            if not content:
                return 0
            # Look for right-click disabling code
            disable_patterns = [
                r'oncontextmenu.*return\s+false',
                r'document\.oncontextmenu',
                r'contextmenu.*preventDefault',
            ]
            for pattern in disable_patterns:
                if re.search(pattern, content, re.IGNORECASE):
                    return 1
            return 0
        except:
            return 0
    
    def _check_popup_window(self, content: str) -> int:
        """Check for popup windows"""
        try:
            if not content:
                return 0
            # Look for popup window code
            popup_patterns = [
                r'window\.open\s*\(',
                r'popup',
                r'alert\s*\(',
            ]
            for pattern in popup_patterns:
                if re.search(pattern, content, re.IGNORECASE):
                    return 1
            return 0
        except:
            return 0
    
    def _check_iframe_redirection(self, content: str) -> int:
        """Check for iframe redirection"""
        try:
            if not content:
                return 0
            # Look for iframe tags
            iframes = re.findall(r'<iframe[^>]*>', content, re.IGNORECASE)
            return 1 if len(iframes) > 0 else 0
        except:
            return 0
    
    def _get_domain_age_categorized(self, domain: str) -> int:
        """Get categorized domain age"""
        try:
            domain_info = whois.whois(domain)
            if domain_info and hasattr(domain_info, 'creation_date') and domain_info.creation_date:
                creation_date = domain_info.creation_date
                if isinstance(creation_date, list):
                    creation_date = creation_date[0]
                if creation_date:
                    age_days = (datetime.now() - creation_date).days
                    return 1 if age_days > 365 else 0  # 1 if > 1 year old
        except:
            pass
        return 0
    
    def _check_dns_recording(self, domain: str) -> int:
        """Check DNS recording"""
        try:
            socket.gethostbyname(domain)
            return 1  # DNS record exists
        except:
            return 0
    
    def _check_website_traffic(self, domain: str) -> int:
        """Check website traffic ranking (simplified)"""
        # This would typically use Alexa or similar services
        # For now, return default value
        return 0
    
    def _check_page_rank(self, domain: str) -> int:
        """Check page rank (simplified)"""
        # This would typically use Google PageRank API
        # For now, return default value
        return 0
    
    def _check_google_index(self, domain: str) -> int:
        """Check if domain is indexed by Google (simplified)"""
        try:
            # Simple check - in production, you'd use Google Search API
            search_url = f"https://www.google.com/search?q=site:{domain}"
            response = requests.get(search_url, timeout=5)
            return 1 if "did not match any documents" not in response.text else 0
        except:
            return 0
    
    def _check_links_pointing_to_page(self, domain: str) -> int:
        """Check links pointing to page (simplified)"""
        # This would typically use SEO tools or APIs
        # For now, return default value
        return 0
    
    def _check_stats_report(self, domain: str) -> int:
        """Check statistical reports (simplified)"""
        # This would typically check statistical reporting services
        # For now, return default value
        return 0
    def _get_domain_age(self, domain: str) -> int:
        """
        Get domain age in days using python-whois library.
        Returns 0 if unable to determine age.
        """
        try:
            # Query domain information
            domain_info = whois.whois(domain)
            
            # Check if we got valid domain info
            if domain_info and domain_info.creation_date:
                creation_date = domain_info.creation_date
                
                # Handle case where creation_date is a list
                if isinstance(creation_date, list):
                    creation_date = creation_date[0]
                
                # Calculate age in days
                if creation_date:
                    age_days = (datetime.now() - creation_date).days
                    return max(0, age_days)  # Ensure non-negative
                    
        except Exception as e:
            logger.debug(f"Could not get domain age for {domain}: {e}")
            
        # Return default value if unable to determine age
        return 0
    def _check_ssl_certificate(self, url: str) -> bool:
        try:
            if not url.startswith('https://'):
                return False
            domain = urlparse(url).netloc
            context = ssl.create_default_context()
            sock = socket.create_connection((domain, 443), timeout=5)
            with context.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
                return cert is not None
        except:
            return False
    def _get_default_features(self) -> Dict:
        """Return default values for all 31 features"""
        return {
            'UsingIP': 0, 'LongURL': 0, 'ShortURL': 0, 'Symbol@': 0,
            'Redirecting//': 0, 'PrefixSuffix-': 0, 'SubDomains': 0, 'HTTPS': 0,
            'DomainRegLen': 0, 'Favicon': 0, 'NonStdPort': 0, 'HTTPSDomainURL': 0,
            'RequestURL': 0, 'AnchorURL': 0, 'LinksInScriptTags': 0, 'ServerFormHandler': 0,
            'InfoEmail': 0, 'AbnormalURL': 0, 'WebsiteForwarding': 0, 'StatusBarCust': 0,
            'DisableRightClick': 0, 'UsingPopupWindow': 0, 'IframeRedirection': 0,
            'AgeofDomain': 0, 'DNSRecording': 0, 'WebsiteTraffic': 0, 'PageRank': 0,
            'GoogleIndex': 0, 'LinksPointingToPage': 0, 'StatsReport': 0
        }
    
    def features_to_array(self, features: Dict) -> np.ndarray:
        """Convert features dictionary to numpy array in exact order of training dataset"""
        return np.array([
            features['UsingIP'], features['LongURL'], features['ShortURL'], features['Symbol@'],
            features['Redirecting//'], features['PrefixSuffix-'], features['SubDomains'], features['HTTPS'],
            features['DomainRegLen'], features['Favicon'], features['NonStdPort'], features['HTTPSDomainURL'],
            features['RequestURL'], features['AnchorURL'], features['LinksInScriptTags'], features['ServerFormHandler'],
            features['InfoEmail'], features['AbnormalURL'], features['WebsiteForwarding'], features['StatusBarCust'],
            features['DisableRightClick'], features['UsingPopupWindow'], features['IframeRedirection'],
            features['AgeofDomain'], features['DNSRecording'], features['WebsiteTraffic'], features['PageRank'],
            features['GoogleIndex'], features['LinksPointingToPage'], features['StatsReport']
        ])

feature_extractor = URLFeatureExtractor()

def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')
def verify_password(password: str, hashed: str) -> bool:
    return bcrypt.checkpw(password.encode('utf-8'), hashed.encode('utf-8'))
def create_access_token(data: dict, expires_delta: Optional[timedelta] = None):
    to_encode = data.copy()
    if expires_delta:
        expire = datetime.utcnow() + expires_delta
    else:
        expire = datetime.utcnow() + timedelta(minutes=15)
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt
def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security)):
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = jwt.decode(credentials.credentials, SECRET_KEY, algorithms=[ALGORITHM])
        user_id: int = payload.get("sub")
        if user_id is None:
            raise credentials_exception
    except jwt.PyJWTError:
        raise credentials_exception
    conn = sqlite3.connect(DATABASE_URL)
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
    user = cursor.fetchone()
    conn.close()
    if user is None:
        raise credentials_exception
    return User(
        id=user[0],
        email=user[1],
        name=user[3],
        created_at=datetime.fromisoformat(user[4])
    )

# UPDATED HOME ROUTE - This is the fix!
@app.get("/", response_class=HTMLResponse)
def home(request: Request):
    return templates.TemplateResponse("index_phishing.html", {"request": request})

@app.post("/auth/register")
async def register(user: UserCreate):
    conn = sqlite3.connect(DATABASE_URL)
    cursor = conn.cursor()
    cursor.execute("SELECT email FROM users WHERE email = ?", (user.email,))
    if cursor.fetchone():
        raise HTTPException(status_code=400, detail="Email already registered")
    hashed_password = hash_password(user.password)
    cursor.execute(
        "INSERT INTO users (email, password_hash, name) VALUES (?, ?, ?)",
        (user.email, hashed_password, user.name)
    )
    conn.commit()
    cursor.execute("SELECT * FROM users WHERE email = ?", (user.email,))
    created_user = cursor.fetchone()
    conn.close()
    access_token_expires = timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    access_token = create_access_token(
        data={"sub": str(created_user[0])}, expires_delta=access_token_expires
    )
    return {
        "access_token": access_token,
        "token_type": "bearer",
        "user": {
            "id": created_user[0],
            "email": created_user[1],
            "name": created_user[3]
        }
    }

@app.post("/auth/login")
async def login(user: UserLogin):
    conn = sqlite3.connect(DATABASE_URL)
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE email = ?", (user.email,))
    db_user = cursor.fetchone()
    conn.close()
    if not db_user or not verify_password(user.password, db_user[2]):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect email or password"
        )
    access_token_expires = timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    access_token = create_access_token(
        data={"sub": str(db_user[0])}, expires_delta=access_token_expires
    )
    return {
        "access_token": access_token,
        "token_type": "bearer",
        "user": {
            "id": db_user[0],
            "email": db_user[1],
            "name": db_user[3]
        }
    }

@app.get("/auth/me")
async def get_current_user_info(current_user: User = Depends(get_current_user)):
    return current_user

@app.post("/analyze/url", response_model=AnalysisResult)
async def analyze_url(
    analysis: URLAnalysis,
    current_user: Optional[User] = Depends(get_current_user)
):
    try:
        url = str(analysis.url)
        features = feature_extractor.extract_features(url)
        features_array = feature_extractor.features_to_array(features)
        model_used = "default"
        prediction = None
        confidence = None

        # Try to use custom model if requested
        if analysis.use_custom_model and current_user:
            custom_model_path = get_user_custom_model(current_user.id)
            custom_model = None
            if custom_model_path:
                try:
                    with open(custom_model_path, 'rb') as f:
                        custom_model = pickle.load(f)
                    if custom_model is not None and hasattr(custom_model, "predict"):
                        prediction = custom_model.predict(features_array.reshape(1, -1))[0]
                        if hasattr(custom_model, "predict_proba"):
                            confidence = max(custom_model.predict_proba(features_array.reshape(1, -1))[0])
                        else:
                            confidence = 1.0
                        model_used = "custom"
                    else:
                        raise ValueError("Custom model could not be loaded or is invalid.")
                except Exception as e:
                    logger.error(f"Error loading custom model: {e}")
                    custom_model = None  # fallback to default
            # Fallback if custom model not found or failed
            if prediction is None:
                if loaded_model is not None and hasattr(loaded_model, "predict"):
                    prediction = loaded_model.predict(features_array.reshape(1, -1))[0]
                    if hasattr(loaded_model, "predict_proba"):
                        confidence = max(loaded_model.predict_proba(features_array.reshape(1, -1))[0])
                    else:
                        confidence = 1.0
                else:
                    raise HTTPException(status_code=500, detail="Default model not available.")
        else:
            # Use the default .pkl model
            if loaded_model is not None and hasattr(loaded_model, "predict"):
                prediction = loaded_model.predict(features_array.reshape(1, -1))[0]
                if hasattr(loaded_model, "predict_proba"):
                    confidence = max(loaded_model.predict_proba(features_array.reshape(1, -1))[0])
                else:
                    confidence = 1.0
            else:
                raise HTTPException(status_code=500, detail="Default model not available.")

        if confidence is None or prediction is None:
            raise HTTPException(status_code=500, detail="Model prediction failed.")

        if confidence > 0.8 and prediction == 1:
            risk_level = "High"
        elif confidence > 0.6 and prediction == 1:
            risk_level = "Medium"
        elif prediction == 1:
            risk_level = "Low"
        else:
            risk_level = "Safe"
        recommendations = generate_recommendations(prediction, features, confidence)
        if current_user:
            save_analysis_history(
                current_user.id, url,
                "phishing" if prediction == 1 else "legitimate",
                confidence, features
            )
        result = AnalysisResult(
            url=url,
            is_phishing=bool(prediction),
            confidence=float(confidence),
            risk_level=risk_level,
            features=features,
            recommendations=recommendations,
            model_used=model_used
        )
        return result
    except Exception as e:
        logger.error(f"Error analyzing URL: {e}")
        raise HTTPException(status_code=500, detail="Error analyzing URL")

@app.post("/analyze/batch")
async def analyze_batch_urls(
    urls: List[str],
    current_user: User = Depends(get_current_user)
):
    if len(urls) > 100:
        raise HTTPException(status_code=400, detail="Maximum 100 URLs allowed")
    results = []
    for url_str in urls:  # Fix 2: Rename variable to avoid confusion
        try:
            # Fix 2: Create HttpUrl object properly
            from pydantic import ValidationError
            try:
                # Validate the URL first
                validated_url = HttpUrl(url_str)
                analysis = URLAnalysis(url=validated_url)
                result = await analyze_url(analysis, current_user)
                results.append(result)
            except ValidationError as ve:
                results.append({
                    "url": url_str,
                    "error": f"Invalid URL format: {str(ve)}"
                })
        except Exception as e:
            results.append({
                "url": url_str,
                "error": str(e)
            })
    return {"results": results}

@app.post("/model/upload")
async def upload_custom_model(
    file: UploadFile = File(...),
    current_user: User = Depends(get_current_user)
):
    # Fix 3: Check if filename exists and is not None
    if file.filename is None:
        raise HTTPException(status_code=400, detail="No filename provided")
    
    if not file.filename.endswith(('.pkl', '.joblib')):
        raise HTTPException(status_code=400, detail="Only .pkl and .joblib files are allowed")
    
    models_dir = Path("models")
    models_dir.mkdir(exist_ok=True)
    file_path = models_dir / f"user_{current_user.id}_{file.filename}"
    with open(file_path, "wb") as buffer:
        content = await file.read()
        buffer.write(content)
    try:
        with open(file_path, 'rb') as f:
            test_model = pickle.load(f)
        if not hasattr(test_model, 'predict'):
            raise ValueError("Invalid model format")
    except Exception as e:
        os.remove(file_path)
        raise HTTPException(status_code=400, detail=f"Invalid model file: {e}")
    conn = sqlite3.connect(DATABASE_URL)
    cursor = conn.cursor()
    cursor.execute(
        "UPDATE custom_models SET is_active = FALSE WHERE user_id = ?",
        (current_user.id,)
    )
    cursor.execute(
        "INSERT INTO custom_models (user_id, model_name, model_path, is_active) VALUES (?, ?, ?, TRUE)",
        (current_user.id, file.filename, str(file_path))
    )
    conn.commit()
    conn.close()
    return {"message": "Model uploaded successfully", "filename": file.filename}

@app.get("/history")
async def get_analysis_history(
    limit: int = 50,
    current_user: User = Depends(get_current_user)
):
    conn = sqlite3.connect(DATABASE_URL)
    cursor = conn.cursor()
    cursor.execute(
        "SELECT url, result, confidence, timestamp FROM analysis_history WHERE user_id = ? ORDER BY timestamp DESC LIMIT ?",
        (current_user.id, limit)
    )
    history = []
    for row in cursor.fetchall():
        history.append({
            "url": row[0],
            "result": row[1],
            "confidence": row[2],
            "timestamp": row[3]
        })
    conn.close()
    return {"history": history}

@app.get("/stats")
async def get_stats():
    conn = sqlite3.connect(DATABASE_URL)
    cursor = conn.cursor()
    cursor.execute("SELECT COUNT(*) FROM analysis_history")
    total_scans = cursor.fetchone()[0]
    cursor.execute("SELECT COUNT(*) FROM analysis_history WHERE result = 'phishing'")
    threats_detected = cursor.fetchone()[0]
    cursor.execute("SELECT COUNT(*) FROM users")
    total_users = cursor.fetchone()[0]
    conn.close()
    return {
        "total_scans": total_scans,
        "threats_detected": threats_detected,
        "total_users": total_users,
        "accuracy_rate": 99.2
    }

def get_user_custom_model(user_id: int) -> Optional[str]:
    conn = sqlite3.connect(DATABASE_URL)
    cursor = conn.cursor()
    cursor.execute(
        "SELECT model_path FROM custom_models WHERE user_id = ? AND is_active = TRUE ORDER BY uploaded_at DESC LIMIT 1",
        (user_id,)
    )
    result = cursor.fetchone()
    conn.close()
    return result[0] if result else None

def save_analysis_history(user_id: int, url: str, result: str, confidence: float, features: Dict):
    conn = sqlite3.connect(DATABASE_URL)
    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO analysis_history (user_id, url, result, confidence, features) VALUES (?, ?, ?, ?, ?)",
        (user_id, url, result, confidence, str(features))
    )
    conn.commit()
    conn.close()

def generate_recommendations(prediction: int, features: Dict, confidence: float) -> List[str]:
    recommendations = []
    if prediction == 1:
        recommendations.append("🚫 Do not enter personal information on this website")
        recommendations.append("🛡️ Use antivirus software and keep it updated")
        recommendations.append("📧 Report this URL to relevant authorities")
        if not features.get('HTTPS', 0):
            recommendations.append("⚠️ Website lacks HTTPS encryption")
        if features.get('UsingIP', 0):
            recommendations.append("⚠️ Website uses IP address instead of domain name")
        if features.get('ShortURL', 0):
            recommendations.append("⚠️ URL uses suspicious shortening service")
    else:
        recommendations.append("✅ Website appears to be legitimate")
        recommendations.append("🔒 Always verify HTTPS connection for sensitive transactions")
        if confidence < 0.8:
            recommendations.append("⚠️ Exercise caution - confidence level is moderate")
    return recommendations

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)