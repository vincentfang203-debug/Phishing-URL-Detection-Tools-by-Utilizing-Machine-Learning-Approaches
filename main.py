from fastapi import FastAPI, Request, HTTPException, Depends, File, UploadFile, status
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel, HttpUrl
from typing import Optional, List, Dict, Any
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

session_models: Dict[int, Any] = {}  # user_id -> loaded_model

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

security = HTTPBearer(auto_error=False)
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
        
        # Add legitimate domains for spoofing detection
        self.legitimate_domains = {
            'google.com': ['goog1e.com', 'g00gle.com', 'g00g1e.com', 'googIe.com', 'gooogle.com'],
            'facebook.com': ['faceb00k.com', 'facebookk.com', 'facebok.com', 'faceboook.com'],
            'amazon.com': ['amaz0n.com', 'amazon0.com', 'amazom.com', 'amazonn.com'],
            'microsoft.com': ['micr0soft.com', 'microsooft.com', 'microsft.com'],
            'apple.com': ['app1e.com', 'appl3.com', 'appIe.com'],
            'paypal.com': ['paypaI.com', 'payp4l.com', 'paypaII.com', 'paypaall.com'],
            'youtube.com': ['y0utube.com', 'youtub3.com', 'yotube.com', 'youtubee.com'],
            'instagram.com': ['instagr4m.com', 'instagramm.com', 'inst4gram.com'],
            'twitter.com': ['twitt3r.com', 'twitterr.com', 'twiter.com'],
            'linkedin.com': ['link3din.com', 'linkedinn.com', 'linkdin.com']
        }
        
    def extract_features(self, url: str) -> Dict:
        """FIXED: Extract features using -1, 0, 1 encoding to match training data"""
        try:
            parsed = urlparse(url)
            domain = parsed.netloc.lower()
            path = parsed.path
            query = parsed.query
            ext = tldextract.extract(url)
            
            # Get webpage content for advanced features
            page_content = self._get_page_content(url)
            
            features = {
                # Using -1, 0, 1 encoding to match your training data:
                # -1 = legitimate/good feature
                #  0 = neutral/uncertain
                #  1 = phishing/bad feature
                
                # 1. UsingIP: -1=domain, 1=IP address
                'UsingIP': 1 if self._is_ip_address(domain) else -1,
                
                # 2. LongURL: -1=normal length, 1=too long
                'LongURL': 1 if len(url) > 75 else -1,
                
                # 3. ShortURL: -1=normal domain, 1=URL shortener
                'ShortURL': 1 if self._is_shortening_service(domain) else -1,
                
                # 4. Symbol@: -1=no @, 1=has @ symbol
                'Symbol@': 1 if '@' in url else -1,
                
                # 5. Redirecting//: -1=normal, 1=multiple //
                'Redirecting//': 1 if url.count('//') > 1 else -1,
                
                # 6. PrefixSuffix-: -1=no dash, 1=has dash in domain
                'PrefixSuffix-': 1 if '-' in domain else -1,
                
                # 7. SubDomains: -1=few/normal, 0=some, 1=many
                'SubDomains': self._count_subdomains_fixed_categorical(domain),
                
                # 8. HTTPS: -1=secure (https), 1=insecure (http)
                'HTTPS': -1 if url.startswith('https://') else 1,
                
                # 9. DomainRegLen: -1=long registration, 1=short/suspicious
                'DomainRegLen': self._get_domain_registration_categorical(domain),
                
                # 10. Favicon: -1=legitimate, 0=uncertain, 1=suspicious
                'Favicon': self._check_favicon_categorical(url, page_content, domain),
                
                # 11. NonStdPort: -1=standard port, 1=non-standard
                'NonStdPort': 1 if parsed.port and parsed.port not in [80, 443] else -1,
                
                # 12. HTTPSDomainURL: -1=no https in domain, 1=https in domain name  
                'HTTPSDomainURL': 1 if 'https' in domain else -1,
                
                # 13. RequestURL: -1=mostly internal resources, 1=mostly external
                'RequestURL': self._check_request_url_categorical(page_content, domain),
                
                # 14. AnchorURL: -1=internal anchors, 1=external anchors
                'AnchorURL': self._check_anchor_url_categorical(page_content, domain),
                
                # 15. LinksInScriptTags: -1=no external links, 1=external links in scripts
                'LinksInScriptTags': self._check_links_in_script_tags_categorical(page_content),
                
                # 16. ServerFormHandler: -1=internal forms, 1=external form handler
                'ServerFormHandler': self._check_server_form_handler_categorical(page_content, domain),
                
                # 17. InfoEmail: -1=has contact email, 1=no contact info
                'InfoEmail': -1 if self._has_contact_email(page_content) else 1,
                
                # 18. AbnormalURL: -1=normal URL, 1=abnormal structure
                'AbnormalURL': self._check_abnormal_url_categorical(url, domain),
                
                # 19. WebsiteForwarding: -1=no/few redirects, 1=many redirects
                'WebsiteForwarding': self._check_website_forwarding_categorical(url),
                
                # 20. StatusBarCust: -1=no customization, 1=status bar tricks
                'StatusBarCust': self._check_status_bar_customization_categorical(page_content),
                
                # 21. DisableRightClick: -1=right click enabled, 1=disabled
                'DisableRightClick': self._check_disable_right_click_categorical(page_content),
                
                # 22. UsingPopupWindow: -1=no popups, 1=uses popups
                'UsingPopupWindow': self._check_popup_window_categorical(page_content),
                
                # 23. IframeRedirection: -1=no suspicious iframes, 1=iframe redirection
                'IframeRedirection': self._check_iframe_redirection_categorical(page_content),
                
                # 24. AgeofDomain: -1=old domain (good), 1=new domain (suspicious)
                'AgeofDomain': self._get_domain_age_categorical(domain),
                
                # 25. DNSRecording: -1=has DNS record, 1=no DNS record
                'DNSRecording': -1 if self._check_dns_recording_fixed(domain) else 1,
                
                # 26. WebsiteTraffic: -1=high traffic, 0=medium, 1=low traffic
                'WebsiteTraffic': self._check_website_traffic_categorical(domain),
                
                # 27. PageRank: -1=high rank, 0=medium, 1=low rank
                'PageRank': self._check_page_rank_categorical(domain),
                
                # 28. GoogleIndex: -1=indexed by Google, 1=not indexed
                'GoogleIndex': -1 if self._check_google_index_fixed(domain) else 1,
                
                # 29. LinksPointingToPage: -1=many backlinks, 0=some, 1=few
                'LinksPointingToPage': self._check_links_pointing_to_page_categorical(domain),
                
                # 30. StatsReport: -1=good reputation, 1=bad/unknown reputation
                'StatsReport': self._check_stats_report_categorical(domain)
            }
            
            return features
            
        except Exception as e:
            logger.error(f"Error extracting features: {e}")
            return self._get_default_features_legitimate()
    
    def _count_subdomains_fixed_categorical(self, domain: str) -> int:
        """Count subdomains with proper categorical encoding"""
        try:
            clean_domain = domain.replace('www.', '').replace('m.', '')
            parts = clean_domain.split('.')
            subdomain_count = max(0, len(parts) - 2)
            
            if subdomain_count == 0:
                return -1  # No subdomains - legitimate
            elif subdomain_count == 1:
                return 0   # One subdomain - neutral  
            else:
                return 1   # Multiple subdomains - suspicious
        except:
            return -1
    
    def _get_domain_registration_categorical(self, domain: str) -> int:
        """Domain registration length categorical with spoofing detection"""
        
        # Check for domain spoofing first
        if self._is_domain_spoofing(domain):
            return 1  # Spoofed domain - highly suspicious
        
        try:
            domain_clean = domain.replace('www.', '')
            domain_info = whois.whois(domain_clean)
            if domain_info and hasattr(domain_info, 'expiration_date') and domain_info.expiration_date:
                expiry = domain_info.expiration_date
                if isinstance(expiry, list):
                    expiry = expiry[0]
                if expiry:
                    days_to_expiry = (expiry - datetime.now()).days
                    return -1 if days_to_expiry > 365 else 1
        except:
            pass
        
        # Check if it's a well-known legitimate domain
        well_known_sites = ['google.com', 'youtube.com', 'facebook.com', 'amazon.com']
        domain_clean = domain.replace('www.', '')
        if any(site in domain_clean for site in well_known_sites):
            return -1
        
        return 0  # Unknown - neutral
    
    def _check_favicon_categorical(self, url: str, content: str, domain: str) -> int:
        """Check favicon with categorical encoding"""
        try:
            if not content:
                return -1  # Default to legitimate if no content
            
            if 'favicon' not in content.lower():
                return -1  # No favicon issues
                
            favicon_matches = re.findall(r'favicon.*?href=["\']([^"\']+)', content.lower())
            for favicon_url in favicon_matches:
                if favicon_url.startswith('http') and domain not in favicon_url:
                    return 1  # External favicon - suspicious
            
            return -1  # Local favicon - good
        except:
            return -1
    
    def _check_request_url_categorical(self, content: str, domain: str) -> int:
        """Check external resources with categorical encoding"""
        try:
            if not content:
                return -1  # Default to legitimate
            
            img_tags = re.findall(r'<img[^>]+src=["\']([^"\']+)', content, re.IGNORECASE)
            script_tags = re.findall(r'<script[^>]+src=["\']([^"\']+)', content, re.IGNORECASE)
            link_tags = re.findall(r'<link[^>]+href=["\']([^"\']+)', content, re.IGNORECASE)
            
            all_resources = img_tags + script_tags + link_tags
            if not all_resources:
                return -1
            
            external_count = sum(1 for resource in all_resources 
                               if resource.startswith('http') and domain not in resource)
            
            external_percentage = (external_count / len(all_resources)) * 100
            
            if external_percentage > 50:
                return 1   # Mostly external - suspicious
            elif external_percentage > 25:
                return 0   # Some external - neutral
            else:
                return -1  # Mostly internal - legitimate
        except:
            return -1
    
    def _check_anchor_url_categorical(self, content: str, domain: str) -> int:
        """Check anchor URLs with categorical encoding"""
        try:
            if not content:
                return -1
            
            anchors = re.findall(r'<a[^>]+href=["\']([^"\']+)', content, re.IGNORECASE)
            if not anchors:
                return -1
            
            external_anchors = sum(1 for anchor in anchors 
                                 if anchor.startswith('http') and domain not in anchor)
            
            external_percentage = (external_anchors / len(anchors)) * 100
            
            if external_percentage > 50:
                return 1   # Mostly external links - suspicious
            elif external_percentage > 25:
                return 0   # Some external links - neutral
            else:
                return -1  # Mostly internal links - legitimate
        except:
            return -1
    
    def _check_links_in_script_tags_categorical(self, content: str) -> int:
        """Check script tag links with categorical encoding"""
        try:
            if not content:
                return -1
            
            script_content = re.findall(r'<script[^>]*>(.*?)</script>', content, re.DOTALL | re.IGNORECASE)
            for script in script_content:
                if re.search(r'http[s]?://', script):
                    return 1  # External links in scripts - suspicious
            return -1  # No external links in scripts - legitimate
        except:
            return -1
    
    def _check_server_form_handler_categorical(self, content: str, domain: str) -> int:
        """Check form handlers with categorical encoding"""
        try:
            if not content:
                return -1
            
            forms = re.findall(r'<form[^>]+action=["\']([^"\']+)', content, re.IGNORECASE)
            for form_action in forms:
                if form_action.startswith('http') and domain not in form_action:
                    return 1  # External form handler - suspicious
            return -1  # Internal form handler - legitimate
        except:
            return -1
    
    def _has_contact_email(self, content: str) -> bool:
        """Check if page has contact email"""
        try:
            if not content:
                return False
            emails = re.findall(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b', content)
            return len(emails) > 0
        except:
            return False
    
    def _check_abnormal_url_categorical(self, url: str, domain: str) -> int:
        """Check URL abnormality with categorical encoding"""
        try:
            parsed = urlparse(url)
            path = parsed.path.lower()
            domain_parts = domain.replace('www.', '').split('.')
            main_domain = domain_parts[0] if domain_parts else ''
            
            return 1 if main_domain and main_domain in path else -1
        except:
            return -1
    
    def _check_website_forwarding_categorical(self, url: str) -> int:
        """Check redirects with categorical encoding"""
        try:
            response = requests.head(url, timeout=5, allow_redirects=True)
            redirect_count = len(response.history)
            
            if redirect_count > 3:
                return 1   # Many redirects - suspicious
            elif redirect_count > 1:
                return 0   # Some redirects - neutral
            else:
                return -1  # No/few redirects - legitimate
        except:
            return -1
    
    def _check_status_bar_customization_categorical(self, content: str) -> int:
        """Check status bar customization with categorical encoding"""
        try:
            if not content:
                return -1
            
            js_patterns = [
                r'window\.status',
                r'onmouseover.*status',
                r'status\s*=',
            ]
            for pattern in js_patterns:
                if re.search(pattern, content, re.IGNORECASE):
                    return 1  # Status bar customization - suspicious
            return -1  # No customization - legitimate
        except:
            return -1
    
    def _check_disable_right_click_categorical(self, content: str) -> int:
        """Check right click disabling with categorical encoding"""
        try:
            if not content:
                return -1
            
            disable_patterns = [
                r'oncontextmenu.*return\s+false',
                r'document\.oncontextmenu',
                r'contextmenu.*preventDefault',
            ]
            for pattern in disable_patterns:
                if re.search(pattern, content, re.IGNORECASE):
                    return 1  # Right click disabled - suspicious
            return -1  # Right click enabled - legitimate
        except:
            return -1
    
    def _check_popup_window_categorical(self, content: str) -> int:
        """Check popup windows with categorical encoding"""
        try:
            if not content:
                return -1
            
            popup_patterns = [
                r'window\.open\s*\(',
                r'popup',
            ]
            for pattern in popup_patterns:
                if re.search(pattern, content, re.IGNORECASE):
                    return 1  # Popup windows - suspicious
            return -1  # No popups - legitimate
        except:
            return -1
    
    def _check_iframe_redirection_categorical(self, content: str) -> int:
        """Check iframe redirection with categorical encoding"""
        try:
            if not content:
                return -1
            
            iframes = re.findall(r'<iframe[^>]*>', content, re.IGNORECASE)
            return 1 if len(iframes) > 0 else -1
        except:
            return -1
    
    def _get_domain_age_categorical(self, domain: str) -> int:
        """Get domain age with categorical encoding"""
        try:
            domain_clean = domain.replace('www.', '')
            domain_info = whois.whois(domain_clean)
            if domain_info and hasattr(domain_info, 'creation_date') and domain_info.creation_date:
                creation_date = domain_info.creation_date
                if isinstance(creation_date, list):
                    creation_date = creation_date[0]
                if creation_date:
                    age_days = (datetime.now() - creation_date).days
                    return -1 if age_days > 365 else 1  # Old domain = legitimate
        except:
            pass
        
        # For well-known sites, assume old domain
        well_known_sites = ['google.com', 'youtube.com', 'facebook.com', 'amazon.com']
        domain_clean = domain.replace('www.', '')
        if any(site in domain_clean for site in well_known_sites):
            return -1
        
        return -1  # Default to legitimate
    
    def _check_website_traffic_categorical(self, domain: str) -> int:
        """Check website traffic with categorical encoding and spoofing detection"""
        
        # Check for domain spoofing first
        if self._is_domain_spoofing(domain):
            return 1  # Spoofed domain - suspicious
        
        well_known_sites = ['google.com', 'youtube.com', 'facebook.com', 'amazon.com', 
                           'microsoft.com', 'apple.com', 'twitter.com', 'instagram.com']
        
        domain_clean = domain.replace('www.', '')
        # Use exact match to avoid catching spoofed domains
        if domain_clean in well_known_sites:
            return -1  # High traffic - legitimate
        
        return 0  # Unknown traffic - neutral
    
    def _check_page_rank_categorical(self, domain: str) -> int:
        """Check page rank with categorical encoding and spoofing detection"""
        
        # Check for domain spoofing first
        if self._is_domain_spoofing(domain):
            return 1  # Spoofed domain - suspicious
        
        well_known_sites = ['google.com', 'youtube.com', 'facebook.com', 'amazon.com', 
                           'microsoft.com', 'apple.com', 'twitter.com', 'instagram.com']
        
        domain_clean = domain.replace('www.', '')
        # Use exact match to avoid catching spoofed domains
        if domain_clean in well_known_sites:
            return -1  # High page rank - legitimate
        
        return 0  # Unknown page rank - neutral
    
    def _check_links_pointing_to_page_categorical(self, domain: str) -> int:
        """Check backlinks with categorical encoding and spoofing detection"""
        
        # Check for domain spoofing first
        if self._is_domain_spoofing(domain):
            return 1  # Spoofed domain - suspicious
        
        well_known_sites = ['google.com', 'youtube.com', 'facebook.com', 'amazon.com', 
                           'microsoft.com', 'apple.com', 'twitter.com', 'instagram.com']
        
        domain_clean = domain.replace('www.', '')
        # Use exact match to avoid catching spoofed domains
        if domain_clean in well_known_sites:
            return -1  # Many backlinks - legitimate
        
        return 0  # Unknown backlinks - neutral
    
    def _get_default_features_legitimate(self) -> Dict:
        """Return default values that look legitimate (-1 values)"""
        return {
            'UsingIP': -1, 'LongURL': -1, 'ShortURL': -1, 'Symbol@': -1,
            'Redirecting//': -1, 'PrefixSuffix-': -1, 'SubDomains': -1, 'HTTPS': -1,
            'DomainRegLen': -1, 'Favicon': -1, 'NonStdPort': -1, 'HTTPSDomainURL': -1,
            'RequestURL': -1, 'AnchorURL': -1, 'LinksInScriptTags': -1, 'ServerFormHandler': -1,
            'InfoEmail': -1, 'AbnormalURL': -1, 'WebsiteForwarding': -1, 'StatusBarCust': -1,
            'DisableRightClick': -1, 'UsingPopupWindow': -1, 'IframeRedirection': -1,
            'AgeofDomain': -1, 'DNSRecording': -1, 'WebsiteTraffic': -1, 'PageRank': -1,
            'GoogleIndex': -1, 'LinksPointingToPage': -1, 'StatsReport': -1
        }
    
    def _check_stats_report_categorical(self, domain: str) -> int:
        """Check reputation with categorical encoding"""
        well_known_sites = ['google.com', 'youtube.com', 'facebook.com', 'amazon.com', 
                           'microsoft.com', 'apple.com', 'twitter.com', 'instagram.com']
        
        domain_clean = domain.replace('www.', '')
        if any(site in domain_clean for site in well_known_sites):
            return -1  # Good reputation - legitimate
        
        return 0  # Unknown reputation - neutral
    
    def _get_page_content(self, url: str) -> str:
        """Safely get webpage content"""
        try:
            response = requests.get(url, timeout=10, headers={
                'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
            })
            return response.text
        except:
            return ""
    
    def _is_domain_spoofing(self, domain: str) -> bool:
        """Check if domain is spoofing a legitimate site - ENHANCED"""
        domain_clean = domain.replace('www.', '').lower().strip()
        
        print(f"DEBUG: Checking spoofing for domain: '{domain_clean}'")
        
        # DIRECT PATTERN MATCHING - Most common spoofs
        known_spoofs = [
            # Google spoofs
            'goo1e.com', 'g00gle.com', 'g00g1e.com', 'googIe.com', 'gooogle.com',
            'goog1e.com', 'g0ogle.com', 'googel.com', 'googlE.com', 'goolge.com',
            
            # Facebook spoofs  
            'faceb00k.com', 'facebok.com', 'faceboook.com', 'facebk.com',
            'facebo0k.com', 'faceb0ok.com',
            
            # Amazon spoofs
            'amaz0n.com', 'amazon0.com', 'amazom.com', 'amazn.com',
            'amaz0n.com', 'amazone.com',
            
            # PayPal spoofs
            'paypaI.com', 'payp4l.com', 'paypaII.com', 'paypaall.com',
            'paypa1.com', 'payp4I.com',
            
            # Microsoft spoofs
            'micr0soft.com', 'microsooft.com', 'microsft.com', 'microsooft.com',
            'micr0s0ft.com', 'microso0ft.com',
            
            # Apple spoofs
            'app1e.com', 'appl3.com', 'appIe.com', 'aple.com',
            'appl3.com', 'app1le.com',
            
            # YouTube spoofs
            'y0utube.com', 'youtub3.com', 'yotube.com', 'youtubee.com',
            'y0utub3.com', 'youtbe.com'
        ]
        
        if domain_clean in known_spoofs:
            print(f"DEBUG: ✅ DIRECT MATCH FOUND: {domain_clean} is a known spoof!")
            return True
        
        # CHARACTER SUBSTITUTION DETECTION
        # Check if domain uses number substitutions for letters
        if self._has_suspicious_substitutions(domain_clean):
            print(f"DEBUG: ✅ SUSPICIOUS SUBSTITUTIONS FOUND in {domain_clean}")
            return True
        
        # SIMILARITY CHECK with known legitimate domains
        legitimate_domains = [
            'google.com', 'facebook.com', 'amazon.com', 'paypal.com',
            'microsoft.com', 'apple.com', 'youtube.com', 'instagram.com', 
            'twitter.com', 'linkedin.com'
        ]
        
        for legit in legitimate_domains:
            if self._is_similar_domain(domain_clean, legit):
                print(f"DEBUG: ✅ SIMILARITY MATCH: {domain_clean} is similar to {legit}")
                return True
        
        print(f"DEBUG: ❌ No spoofing detected for {domain_clean}")
        return False
    
    def _has_suspicious_substitutions(self, domain: str) -> bool:
        """Check for suspicious character substitutions"""
        # Common substitutions in phishing domains
        suspicious_patterns = [
            ('0', 'o'),  # zero for letter o
            ('1', 'l'),  # one for letter l  
            ('1', 'i'),  # one for letter i
            ('3', 'e'),  # three for letter e
            ('4', 'a'),  # four for letter a
            ('5', 's'),  # five for letter s
            ('7', 't'),  # seven for letter t
        ]
        
        for sus_char, real_char in suspicious_patterns:
            if sus_char in domain:
                # Create potential legitimate domain
                potential_legit = domain.replace(sus_char, real_char)
                
                # Check if this makes it look like a known domain
                known_domains = ['google.com', 'facebook.com', 'amazon.com', 'paypal.com']
                for known in known_domains:
                    if potential_legit == known:
                        print(f"DEBUG: Substitution {sus_char}→{real_char} in {domain} makes {potential_legit}")
                        return True
        
        return False
    
    def _is_similar_domain(self, domain1: str, domain2: str) -> bool:
        """Enhanced similarity check"""
        if domain1 == domain2:
            return False  # Exact match is not spoofing
        
        # Check edit distance (Levenshtein-like)
        if len(domain1) < 4 or len(domain2) < 4:
            return False
        
        # Count character differences
        max_len = max(len(domain1), len(domain2))
        min_len = min(len(domain1), len(domain2))
        
        # If length difference is too big, not similar
        if max_len - min_len > 3:
            return False
        
        # Compare character by character
        differences = 0
        for i in range(min_len):
            if domain1[i] != domain2[i]:
                differences += 1
        
        # Add length difference
        differences += abs(len(domain1) - len(domain2))
        
        # Similar if 1-3 character differences for domains > 6 chars
        similarity_threshold = 3 if len(domain2) > 8 else 2
        is_similar = 1 <= differences <= similarity_threshold
        
        if is_similar:
            print(f"DEBUG: {domain1} vs {domain2}: {differences} differences (threshold: {similarity_threshold})")
        
        return is_similar
    
    def _apply_spoofing_penalties(self, domain: str) -> Dict:
        """Apply penalties to multiple features if spoofing is detected"""
        penalties = {}
        
        if self._is_domain_spoofing(domain):
            print(f"SPOOFING DETECTED for {domain} - applying penalties")
            # Override multiple features to make it clearly suspicious
            penalties.update({
                'DomainRegLen': 1,      # Short registration - suspicious
                'AgeofDomain': 1,       # New domain - suspicious  
                'WebsiteTraffic': 1,    # Low traffic - suspicious
                'PageRank': 1,          # Low page rank - suspicious
                'LinksPointingToPage': 1, # Few backlinks - suspicious
                'StatsReport': 1,       # Bad reputation - suspicious
                'GoogleIndex': 1,       # Not indexed - suspicious
                'DNSRecording': 1,      # Force suspicious even if DNS exists
            })
        
        return penalties
    
    def _has_phishing_keywords(self, domain: str, url: str) -> bool:
        """Enhanced phishing keyword detection"""
        domain_clean = domain.replace('www.', '').lower()
        url_lower = url.lower()
        
        # Suspicious keyword combinations
        phishing_patterns = [
            # Security/verification themed
            'secure-.*-verify', 'account-verify', 'verify-account', 'secure-.*-update',
            'login-verify', 'signin-secure', 'account-security', 'security-update',
            'urgent-update', 'immediate-verify', 'confirm-account', 'validate-account',
            
            # Brand + suspicious words
            'paypal.*verify', 'paypal.*secure', 'paypal.*update', 'paypal.*confirm',
            'microsoft.*support', 'microsoft.*update', 'microsoft.*security',
            'apple.*verify', 'apple.*secure', 'google.*verify', 'amazon.*secure',
            
            # Banking/financial themed
            'bank.*login', 'bank.*secure', 'banking.*update', 'financial.*verify',
            'credit.*verify', 'card.*secure', 'payment.*verify'
        ]
        
        # Check for pattern matches
        import re
        for pattern in phishing_patterns:
            if re.search(pattern, domain_clean) or re.search(pattern, url_lower):
                print(f"DEBUG: Phishing keyword pattern found: {pattern} in {domain_clean}")
                return True
        
        # Individual suspicious keywords in domain
        suspicious_keywords = [
            'secure', 'verify', 'account', 'update', 'login', 'signin', 'confirm',
            'validation', 'authentication', 'security', 'support', 'help', 'service',
            'billing', 'payment', 'urgent', 'immediate', 'suspended', 'limited'
        ]
        
        # Count suspicious keywords in domain
        keyword_count = sum(1 for keyword in suspicious_keywords if keyword in domain_clean)
        
        # If domain has multiple suspicious keywords, it's likely phishing
        if keyword_count >= 2:
            print(f"DEBUG: Multiple suspicious keywords ({keyword_count}) found in {domain_clean}")
            return True
        
        return False
    
    def _is_suspicious_shortener(self, domain: str, url: str) -> bool:
        """Check for suspicious URL shorteners"""
        domain_clean = domain.replace('www.', '').lower()
        
        # Known URL shorteners
        shorteners = [
            'bit.ly', 'tinyurl.com', 'short.link', 'tiny.cc', 'lnkd.in',
            'ow.ly', 't.co', 'buff.ly', 'rebrand.ly', 'is.gd', 'goo.gl'
        ]
        
        if any(shortener in domain_clean for shortener in shorteners):
            # Check if the shortened URL has suspicious keywords
            suspicious_path_keywords = [
                'bank', 'login', 'secure', 'verify', 'account', 'paypal',
                'microsoft', 'apple', 'google', 'amazon', 'facebook'
            ]
            
            url_lower = url.lower()
            for keyword in suspicious_path_keywords:
                if keyword in url_lower:
                    print(f"DEBUG: Suspicious shortener with keyword: {keyword} in {url}")
                    return True
        
        return False
    
    def _is_fake_brand_domain(self, domain: str) -> bool:
        """Detect fake brand domains"""
        domain_clean = domain.replace('www.', '').lower()
        
        # Patterns that indicate fake brand sites
        fake_brand_patterns = [
            # Fake PayPal
            r'.*paypal.*\.(?!com$)',  # PayPal on non-.com domains
            r'.*secure.*paypal.*',
            r'.*paypal.*verify.*',
            r'.*paypal.*update.*',
            
            # Fake Microsoft
            r'.*microsoft.*\.(?!com$)',  # Microsoft on non-.com domains
            r'.*microsoft.*support.*',
            r'.*microsoft.*update.*',
            r'.*microsoft.*security.*',
            
            # Fake Apple
            r'.*apple.*\.(?!com$)',  # Apple on non-.com domains
            r'.*apple.*verify.*',
            r'.*apple.*secure.*',
            
            # Generic suspicious patterns
            r'.*secure.*\.(?!.*\.(com|org|net)$)',  # "secure" on unusual TLDs
            r'.*verify.*\.(?!.*\.(com|org|net)$)',  # "verify" on unusual TLDs
        ]
        
        import re
        for pattern in fake_brand_patterns:
            if re.match(pattern, domain_clean):
                print(f"DEBUG: Fake brand pattern found: {pattern} matches {domain_clean}")
                return True
        
        return False
    
    def _is_whitelisted_domain(self, domain: str) -> bool:
        """Check if domain is in whitelist of known legitimate sites"""
        domain_clean = domain.replace('www.', '').lower()
        
        # Known legitimate domains (exact matches only)
        legitimate_domains = [
            'google.com', 'youtube.com', 'facebook.com', 'amazon.com',
            'microsoft.com', 'apple.com', 'twitter.com', 'instagram.com',
            'linkedin.com', 'github.com', 'stackoverflow.com', 'reddit.com',
            'wikipedia.org', 'paypal.com', 'ebay.com', 'netflix.com',
            'dropbox.com', 'zoom.us', 'slack.com', 'discord.com'
        ]
        
        return domain_clean in legitimate_domains
        """Check if two domains are suspiciously similar"""
        # Simple similarity check - if domains differ by 1-3 characters and length is similar
        if abs(len(domain1) - len(domain2)) > 3:
            return False
            
        differences = 0
        min_len = min(len(domain1), len(domain2))
        
        for i in range(min_len):
            if domain1[i] != domain2[i]:
                differences += 1
                
        # Add difference for length mismatch
        differences += abs(len(domain1) - len(domain2))
        
        # Consider similar if 1-3 character differences
        return 1 <= differences <= 3
    
    def _check_suspicious_keywords(self, domain: str) -> bool:
        """Check for suspicious keywords in domain"""
        domain_clean = domain.replace('www.', '').lower()
        
        # Keywords that are often used in phishing
        phishing_keywords = [
            'secure', 'verify', 'account', 'update', 'login', 'signin',
            'bank', 'payment', 'billing', 'support', 'help', 'service',
            'confirm', 'validation', 'authentication', 'security'
        ]
        
        return any(keyword in domain_clean for keyword in phishing_keywords)
    
    def _is_ip_address(self, domain: str) -> bool:
        """Check if domain is an IP address"""
        try:
            socket.inet_aton(domain.replace('www.', ''))
            return True
        except socket.error:
            return False
    
    def _is_shortening_service(self, domain: str) -> bool:
        """Check if domain is a URL shortening service"""
        return any(service in domain for service in self.shortening_services)
    
    def _count_subdomains_fixed(self, domain: str) -> int:
        """FIXED: Count subdomains correctly for typical datasets"""
        try:
            # Remove www. prefix and common prefixes
            clean_domain = domain.replace('www.', '').replace('m.', '')
            parts = clean_domain.split('.')
            
            # For typical phishing datasets:
            # - 0 subdomains: example.com (2 parts)
            # - 1 subdomain: sub.example.com (3 parts) 
            # - 2+ subdomains: sub1.sub2.example.com (4+ parts)
            
            subdomain_count = max(0, len(parts) - 2)
            
            # In many datasets, this is categorical:
            # 0 = few/normal subdomains (≤1)
            # 1 = many subdomains (≥2) - suspicious
            return 1 if subdomain_count >= 2 else 0
            
        except:
            return 0
    
    def _get_domain_registration_length_fixed(self, domain: str) -> int:
        """FIXED: Domain registration length"""
        try:
            domain_clean = domain.replace('www.', '')
            domain_info = whois.whois(domain_clean)
            if domain_info and hasattr(domain_info, 'expiration_date') and domain_info.expiration_date:
                expiry = domain_info.expiration_date
                if isinstance(expiry, list):
                    expiry = expiry[0]
                if expiry:
                    days_to_expiry = (expiry - datetime.now()).days
                    # 1 = long registration (good), 0 = short registration (suspicious)
                    return 1 if days_to_expiry > 365 else 0
        except:
            pass
        # Default for legitimate sites should be 1 (good)
        return 1
    
    def _check_favicon_fixed(self, url: str, content: str, domain: str) -> int:
        """FIXED: Check favicon legitimacy"""
        try:
            if not content:
                return 1  # Assume good if no content
            
            # Look for favicon in content
            if 'favicon' not in content.lower():
                return 1  # No favicon found, assume legitimate
                
            # Check if favicon is external
            favicon_matches = re.findall(r'favicon.*?href=["\']([^"\']+)', content.lower())
            for favicon_url in favicon_matches:
                if favicon_url.startswith('http') and domain not in favicon_url:
                    return 0  # External favicon - suspicious
            
            return 1  # Local favicon - good
        except:
            return 1  # Default to good
    
    def _check_request_url_fixed(self, content: str, domain: str) -> int:
        """FIXED: Check external resource requests"""
        try:
            if not content:
                return 1  # Assume good if no content
            
            # Find all resource requests
            img_tags = re.findall(r'<img[^>]+src=["\']([^"\']+)', content, re.IGNORECASE)
            script_tags = re.findall(r'<script[^>]+src=["\']([^"\']+)', content, re.IGNORECASE)
            link_tags = re.findall(r'<link[^>]+href=["\']([^"\']+)', content, re.IGNORECASE)
            
            all_resources = img_tags + script_tags + link_tags
            if not all_resources:
                return 1  # No resources found, assume good
            
            # Count external resources
            external_count = 0
            for resource in all_resources:
                if resource.startswith('http') and domain not in resource:
                    external_count += 1
            
            external_percentage = (external_count / len(all_resources)) * 100
            
            # Return based on typical dataset encoding:
            # 1 = mostly internal resources (good)
            # 0 = mostly external resources (suspicious)
            return 0 if external_percentage > 50 else 1
            
        except:
            return 1  # Default to good
    
    def _check_anchor_url_fixed(self, content: str, domain: str) -> int:
        """FIXED: Check anchor URL legitimacy"""
        try:
            if not content:
                return 1
            
            anchors = re.findall(r'<a[^>]+href=["\']([^"\']+)', content, re.IGNORECASE)
            if not anchors:
                return 1
            
            external_anchors = sum(1 for anchor in anchors 
                                 if anchor.startswith('http') and domain not in anchor)
            
            if len(anchors) == 0:
                return 1
                
            external_percentage = (external_anchors / len(anchors)) * 100
            return 0 if external_percentage > 50 else 1
            
        except:
            return 1
    
    def _check_links_in_script_tags_fixed(self, content: str) -> int:
        """FIXED: Check links in script tags"""
        try:
            if not content:
                return 1
            
            script_content = re.findall(r'<script[^>]*>(.*?)</script>', content, re.DOTALL | re.IGNORECASE)
            for script in script_content:
                if re.search(r'http[s]?://', script):
                    return 0  # External links in scripts - suspicious
            return 1  # No external links - good
        except:
            return 1
    
    def _check_server_form_handler_fixed(self, content: str, domain: str) -> int:
        """FIXED: Check server form handler"""
        try:
            if not content:
                return 1
            
            forms = re.findall(r'<form[^>]+action=["\']([^"\']+)', content, re.IGNORECASE)
            for form_action in forms:
                if form_action.startswith('http') and domain not in form_action:
                    return 0  # External form handler - suspicious
            return 1  # Local form handler - good
        except:
            return 1
    
    def _check_info_email_fixed(self, content: str) -> int:
        """FIXED: Check for information email"""
        try:
            if not content:
                return 0  # No email info - suspicious
            
            emails = re.findall(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b', content)
            return 1 if len(emails) > 0 else 0  # Has email - good, no email - suspicious
        except:
            return 0
    
    def _check_abnormal_url_fixed(self, url: str, domain: str) -> int:
        """FIXED: Check URL abnormality"""
        try:
            parsed = urlparse(url)
            path = parsed.path.lower()
            # Abnormal if domain name appears in path
            domain_parts = domain.replace('www.', '').split('.')
            main_domain = domain_parts[0] if domain_parts else ''
            
            return 0 if main_domain and main_domain in path else 1
        except:
            return 1
    
    def _check_website_forwarding_fixed(self, url: str) -> int:
        """FIXED: Check website forwarding"""
        try:
            response = requests.head(url, timeout=5, allow_redirects=True)
            # 0 = many redirects (suspicious), 1 = few/no redirects (good)
            return 0 if len(response.history) > 2 else 1
        except:
            return 1  # Assume good if can't check
    
    def _check_status_bar_customization_fixed(self, content: str) -> int:
        """FIXED: Check status bar customization"""
        try:
            if not content:
                return 1
            
            js_patterns = [
                r'window\.status',
                r'onmouseover.*status',
                r'status\s*=',
            ]
            for pattern in js_patterns:
                if re.search(pattern, content, re.IGNORECASE):
                    return 0  # Status bar customization - suspicious
            return 1  # No customization - good
        except:
            return 1
    
    def _check_disable_right_click_fixed(self, content: str) -> int:
        """FIXED: Check right click disabling"""
        try:
            if not content:
                return 1
            
            disable_patterns = [
                r'oncontextmenu.*return\s+false',
                r'document\.oncontextmenu',
                r'contextmenu.*preventDefault',
            ]
            for pattern in disable_patterns:
                if re.search(pattern, content, re.IGNORECASE):
                    return 0  # Right click disabled - suspicious
            return 1  # Right click enabled - good
        except:
            return 1
    
    def _check_popup_window_fixed(self, content: str) -> int:
        """FIXED: Check popup windows"""
        try:
            if not content:
                return 1
            
            popup_patterns = [
                r'window\.open\s*\(',
                r'popup',
            ]
            for pattern in popup_patterns:
                if re.search(pattern, content, re.IGNORECASE):
                    return 0  # Popup windows - suspicious
            return 1  # No popups - good
        except:
            return 1
    
    def _check_iframe_redirection_fixed(self, content: str) -> int:
        """FIXED: Check iframe redirection"""
        try:
            if not content:
                return 1
            
            iframes = re.findall(r'<iframe[^>]*>', content, re.IGNORECASE)
            return 0 if len(iframes) > 0 else 1  # Iframes present - suspicious
        except:
            return 1
    
    def _get_domain_age_fixed(self, domain: str) -> int:
        """FIXED: Get domain age"""
        try:
            domain_clean = domain.replace('www.', '')
            domain_info = whois.whois(domain_clean)
            if domain_info and hasattr(domain_info, 'creation_date') and domain_info.creation_date:
                creation_date = domain_info.creation_date
                if isinstance(creation_date, list):
                    creation_date = creation_date[0]
                if creation_date:
                    age_days = (datetime.now() - creation_date).days
                    # 1 = old domain (good), 0 = new domain (suspicious)
                    return 1 if age_days > 365 else 0
        except:
            pass
        # For well-known sites like Google, assume old
        return 1
    
    def _check_dns_recording_fixed(self, domain: str) -> int:
        """FIXED: Check DNS recording"""
        try:
            domain_clean = domain.replace('www.', '')
            socket.gethostbyname(domain_clean)
            return 1  # DNS record exists - good
        except:
            return 0  # No DNS record - suspicious
    
    def _check_website_traffic_fixed(self, domain: str) -> int:
        """FIXED: Website traffic ranking"""
        # For well-known sites, assume high traffic
        well_known_sites = ['google.com', 'youtube.com', 'facebook.com', 'amazon.com', 
                           'microsoft.com', 'apple.com', 'twitter.com', 'instagram.com']
        
        domain_clean = domain.replace('www.', '')
        if any(site in domain_clean for site in well_known_sites):
            return 1  # High traffic - good
        
        return 0  # Unknown traffic - neutral/suspicious
    
    def _check_page_rank_fixed(self, domain: str) -> int:
        """FIXED: Page rank"""
        # For well-known sites, assume high page rank
        well_known_sites = ['google.com', 'youtube.com', 'facebook.com', 'amazon.com', 
                           'microsoft.com', 'apple.com', 'twitter.com', 'instagram.com']
        
        domain_clean = domain.replace('www.', '')
        if any(site in domain_clean for site in well_known_sites):
            return 1  # High page rank - good
        
        return 0  # Unknown page rank
    
    def _check_google_index_fixed(self, domain: str) -> int:
        """FIXED: Google indexing check"""
        # For well-known sites, assume indexed
        well_known_sites = ['google.com', 'youtube.com', 'facebook.com', 'amazon.com', 
                           'microsoft.com', 'apple.com', 'twitter.com', 'instagram.com']
        
        domain_clean = domain.replace('www.', '')
        if any(site in domain_clean for site in well_known_sites):
            return 1  # Indexed - good
        
        # For other sites, try a simple check
        try:
            search_url = f"https://www.google.com/search?q=site:{domain_clean}"
            response = requests.get(search_url, timeout=5)
            return 0 if "did not match any documents" in response.text else 1
        except:
            return 1  # Assume indexed if can't check
    
    def _check_links_pointing_to_page_fixed(self, domain: str) -> int:
        """FIXED: Links pointing to page"""
        # For well-known sites, assume many backlinks
        well_known_sites = ['google.com', 'youtube.com', 'facebook.com', 'amazon.com', 
                           'microsoft.com', 'apple.com', 'twitter.com', 'instagram.com']
        
        domain_clean = domain.replace('www.', '')
        if any(site in domain_clean for site in well_known_sites):
            return 1  # Many backlinks - good
        
        return 0  # Few backlinks
    
    def _check_stats_report_fixed(self, domain: str) -> int:
        """FIXED: Statistical reports"""
        # For well-known sites, assume good stats
        well_known_sites = ['google.com', 'youtube.com', 'facebook.com', 'amazon.com', 
                           'microsoft.com', 'apple.com', 'twitter.com', 'instagram.com']
        
        domain_clean = domain.replace('www.', '')
        if any(site in domain_clean for site in well_known_sites):
            return 1  # Good stats - legitimate
        
        return 0  # Unknown stats
    
    def _get_default_features(self) -> Dict:
        """Return default values for all 30 features"""
        return {
            'UsingIP': 0, 'LongURL': 0, 'ShortURL': 0, 'Symbol@': 0,
            'Redirecting//': 0, 'PrefixSuffix-': 0, 'SubDomains': 0, 'HTTPS': 1,
            'DomainRegLen': 1, 'Favicon': 1, 'NonStdPort': 0, 'HTTPSDomainURL': 0,
            'RequestURL': 1, 'AnchorURL': 1, 'LinksInScriptTags': 1, 'ServerFormHandler': 1,
            'InfoEmail': 1, 'AbnormalURL': 1, 'WebsiteForwarding': 1, 'StatusBarCust': 1,
            'DisableRightClick': 1, 'UsingPopupWindow': 1, 'IframeRedirection': 1,
            'AgeofDomain': 1, 'DNSRecording': 1, 'WebsiteTraffic': 1, 'PageRank': 1,
            'GoogleIndex': 1, 'LinksPointingToPage': 1, 'StatsReport': 1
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

def get_current_user(credentials: Optional[HTTPAuthorizationCredentials] = Depends(security)):
    """Modified to allow anonymous access"""
    if not credentials:
        return None
    
    try:
        payload = jwt.decode(credentials.credentials, SECRET_KEY, algorithms=[ALGORITHM])
        user_id: int = payload.get("sub")
        if user_id is None:
            return None
    except jwt.PyJWTError:
        return None
    
    conn = sqlite3.connect(DATABASE_URL)
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
    user = cursor.fetchone()
    conn.close()
    
    if user is None:
        return None
    
    return User(
        id=user[0],
        email=user[1],
        name=user[3],
        created_at=datetime.fromisoformat(user[4])
    )

@app.get("/")
async def home():
    html_path = "static/index_phishing.html"
    return FileResponse(html_path, headers={"Cache-Control": "no-cache"})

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

@app.post("/auth/logout")
async def logout_user(current_user: User = Depends(get_current_user)):
    """Clear session data on logout"""
    if not current_user:
        raise HTTPException(status_code=401, detail="Not authenticated")
    
    # Clear session model for this user
    if current_user.id in session_models:
        model_info = session_models[current_user.id]
        del session_models[current_user.id]
        logger.info(f"🧹 Cleared session model for user {current_user.id} on logout")
        logger.info(f"🗑️ Deleted model: {model_info.get('filename', 'Unknown')}")
    
    return {"message": "Logged out successfully", "session_cleared": True}

@app.get("/auth/me")
async def get_current_user_info(current_user: User = Depends(get_current_user)):
    return current_user

# Replace the entire analyze_url function starting from line ~600 with this corrected version:

@app.post("/analyze/url", response_model=AnalysisResult)
async def analyze_url(
    analysis: URLAnalysis,
    current_user: Optional[User] = Depends(get_current_user)
):
    """Enhanced analysis with multiple phishing detection layers"""
    try:
        url = str(analysis.url)
        parsed = urlparse(url)
        domain = parsed.netloc.lower()
        
        logger.info(f"🔍 Analyzing URL: {url}")
        logger.info(f"🔍 Domain: {domain}")
        
        # LAYER 1: Domain Spoofing Detection
        if feature_extractor._is_domain_spoofing(domain):
            logger.info(f"🚨 SPOOFING DETECTED: {domain}")
            return create_phishing_result(url, 0.95, "Domain spoofing detected", "spoofing_detector")
        
        # LAYER 2: Suspicious Keywords Detection
        if feature_extractor._has_phishing_keywords(domain, url):
            logger.info(f"🚨 PHISHING KEYWORDS DETECTED: {domain}")
            return create_phishing_result(url, 0.90, "Suspicious keywords detected", "keyword_detector")
        
        # LAYER 3: URL Shortener Detection
        if feature_extractor._is_suspicious_shortener(domain, url):
            logger.info(f"🚨 SUSPICIOUS SHORTENER DETECTED: {domain}")
            return create_phishing_result(url, 0.85, "Suspicious shortened URL detected", "shortener_detector")
        
        # LAYER 4: Fake Brand Detection
        if feature_extractor._is_fake_brand_domain(domain):
            logger.info(f"🚨 FAKE BRAND DETECTED: {domain}")
            return create_phishing_result(url, 0.88, "Fake brand domain detected", "brand_detector")
        
        # LAYER 5: Legitimate Domain Whitelist
        if feature_extractor._is_whitelisted_domain(domain):
            logger.info(f"✅ WHITELISTED DOMAIN: {domain}")
            return create_safe_result(url, 0.99, "Known legitimate domain", "whitelist")
        
        # If no specific detection, proceed with ML model
        features = feature_extractor.extract_features(url)
        features_array = feature_extractor.features_to_array(features)
        model_used = "default"
        prediction = None
        confidence = None

        # Try to use custom model if requested AND user is logged in
        if analysis.use_custom_model and current_user:
            custom_model_path = get_user_custom_model(current_user.id)
            if custom_model_path:
                logger.info(f"🔄 Loading user's custom model: {custom_model_path}")
                custom_model = load_user_custom_model(custom_model_path)
                
                if custom_model is not None and hasattr(custom_model, "predict"):
                    try:
                        prediction = custom_model.predict(features_array.reshape(1, -1))[0]
                        
                        # Handle confidence calculation
                        if hasattr(custom_model, "predict_proba"):
                            proba = custom_model.predict_proba(features_array.reshape(1, -1))[0]
                            confidence = max(proba)
                        else:
                            # If no probability prediction, use high confidence for definitive predictions
                            confidence = 0.95 if prediction in [0, 1] else 0.5
                        
                        model_used = f"custom_{type(custom_model).__name__}"
                        logger.info(f"✅ Custom model prediction: {prediction}, confidence: {confidence}")
                        
                    except Exception as pred_error:
                        logger.error(f"❌ Custom model prediction failed: {pred_error}")
                        # Fall back to default model
                        prediction = None
                        confidence = None
                else:
                    logger.error(f"❌ Custom model is invalid or missing predict method")
                    prediction = None
                    confidence = None
        
        # Use default model if custom model failed or wasn't used
        if prediction is None:
            if loaded_model is not None and hasattr(loaded_model, "predict"):
                prediction = loaded_model.predict(features_array.reshape(1, -1))[0]
                if hasattr(loaded_model, "predict_proba"):
                    confidence = max(loaded_model.predict_proba(features_array.reshape(1, -1))[0])
                else:
                    confidence = 1.0
                
                logger.info(f"🤖 Model prediction: {prediction}, confidence: {confidence}")
            else:
                raise HTTPException(status_code=500, detail="Default model not available.")

        if confidence is None or prediction is None:
            raise HTTPException(status_code=500, detail="Model prediction failed.")

        # Determine risk level
        if confidence > 0.8 and prediction == 1:
            risk_level = "High"
        elif confidence > 0.6 and prediction == 1:
            risk_level = "Medium"
        elif prediction == 1:
            risk_level = "Low"
        else:
            risk_level = "Safe"

        # Generate recommendations
        recommendations = generate_recommendations(prediction, features, confidence)

        # Save analysis history only if user is logged in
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

def create_phishing_result(url: str, confidence: float, reason: str, detector: str) -> AnalysisResult:
    """Create a phishing result"""
    return AnalysisResult(
        url=url,
        is_phishing=True,
        confidence=confidence,
        risk_level="High",
        features={"detection_reason": reason, "detector": detector},
        recommendations=[
            f"🚨 {reason.upper()}",
            "🚫 Do NOT enter any personal information on this website",
            "⚠️ This appears to be a fraudulent website",
            "🛡️ Report this suspicious website to authorities",
            "✅ Always verify URLs carefully before entering sensitive information"
        ],
        model_used=detector
    )

def create_safe_result(url: str, confidence: float, reason: str, detector: str) -> AnalysisResult:
    """Create a safe result"""
    return AnalysisResult(
        url=url,
        is_phishing=False,
        confidence=confidence,
        risk_level="Safe",
        features={"detection_reason": reason, "detector": detector},
        recommendations=[
            "✅ Website appears to be legitimate",
            "🔒 Always verify HTTPS connection for sensitive transactions",
            "💡 This domain is recognized as legitimate"
        ],
        model_used=detector
    )

@app.get("/debug/spoofing/{domain}")
async def debug_spoofing_detection(domain: str):
    """Debug endpoint for spoofing detection"""
    url = f"https://www.{domain}"
    
    try:
        # Test spoofing detection directly
        is_spoofing = feature_extractor._is_domain_spoofing(domain)
        has_suspicious_keywords = feature_extractor._check_suspicious_keywords(domain)
        
        # Extract full features
        features = feature_extractor.extract_features(url)
        features_array = feature_extractor.features_to_array(features)
        
        print(f"\n=== SPOOFING DEBUG FOR {domain} ===")
        print(f"Domain: {domain}")
        print(f"Is spoofing detected: {is_spoofing}")
        print(f"Has suspicious keywords: {has_suspicious_keywords}")
        print(f"DomainRegLen feature: {features['DomainRegLen']}")
        print(f"AgeofDomain feature: {features['AgeofDomain']}")
        print(f"WebsiteTraffic feature: {features['WebsiteTraffic']}")
        print(f"PageRank feature: {features['PageRank']}")
        print(f"LinksPointingToPage feature: {features['LinksPointingToPage']}")
        
        # Test prediction
        prediction = None
        probabilities = None
        if loaded_model:
            prediction = loaded_model.predict(features_array.reshape(1, -1))[0]
            if hasattr(loaded_model, "predict_proba"):
                probabilities = loaded_model.predict_proba(features_array.reshape(1, -1))[0]
                print(f"\nMODEL PREDICTION:")
                print(f"Raw prediction: {prediction}")
                print(f"Probabilities: {probabilities}")
                print(f"Interpretation: {'PHISHING' if prediction == 1 else 'LEGITIMATE'}")
        
        return {
            "domain": domain,
            "url": url,
            "is_spoofing": is_spoofing,
            "has_suspicious_keywords": has_suspicious_keywords,
            "features": features,
            "features_array": features_array.tolist(),
            "prediction": int(prediction) if prediction is not None else None,
            "probabilities": probabilities.tolist() if probabilities is not None else None
        }
        
    except Exception as e:
        print(f"Error in spoofing debug: {e}")
        return {"error": str(e)}

@app.get("/debug/google")
async def debug_google_features():
    """Debug endpoint for Google.com features"""
    url = "https://www.google.com"
    
    try:
        features = feature_extractor.extract_features(url)
        features_array = feature_extractor.features_to_array(features)
        
        print(f"\n=== GOOGLE.COM FEATURE EXTRACTION DEBUG ===")
        print(f"URL: {url}")
        print(f"Total features extracted: {len(features)}")
        print("\nIndividual features:")
        
        for i, (key, value) in enumerate(features.items()):
            print(f"{i+1:2d}. {key:20s}: {value}")
        
        print(f"\nFeatures as array: {features_array}")
        print(f"Array shape: {features_array.shape}")
        
        # Initialize variables
        prediction = None
        probabilities = None
        
        # Test prediction
        if loaded_model:
            prediction = loaded_model.predict(features_array.reshape(1, -1))[0]
            if hasattr(loaded_model, "predict_proba"):
                probabilities = loaded_model.predict_proba(features_array.reshape(1, -1))[0]
                print(f"\nMODEL PREDICTION:")
                print(f"Raw prediction: {prediction}")
                print(f"Probabilities: {probabilities}")
                print(f"Interpretation: {'PHISHING' if prediction == 1 else 'LEGITIMATE'}")
        
        return {
            "url": url,
            "features": features,
            "features_array": features_array.tolist(),
            "prediction": int(prediction) if prediction is not None else None,
            "probabilities": probabilities.tolist() if probabilities is not None else None
        }
        
    except Exception as e:
        print(f"Error in debug: {e}")
        return {"error": str(e)}

@app.post("/analyze/batch")
async def analyze_batch_urls(
    urls: List[str],
    current_user: User = Depends(get_current_user)
):
    """Batch analysis requires authentication"""
    if not current_user:
        raise HTTPException(status_code=401, detail="Authentication required for batch analysis")
    
    if len(urls) > 100:
        raise HTTPException(status_code=400, detail="Maximum 100 URLs allowed")
    results = []
    for url_str in urls:
        try:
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

@app.delete("/model/session")
async def clear_session_model(current_user: User = Depends(get_current_user)):
    """Clear the current session's custom model"""
    if not current_user:
        raise HTTPException(status_code=401, detail="Authentication required")
    
    if current_user.id in session_models:
        model_info = session_models[current_user.id]
        del session_models[current_user.id]
        logger.info(f"🧹 Manually cleared session model for user {current_user.id}")
        return {
            "message": "Session model deleted successfully!", 
            "deleted_model": model_info.get('filename', 'Unknown'),
            "note": "Now using default model: phishing_model_dt.pkl"
        }
    else:
        return {
            "message": "No session model to delete.", 
            "current_model": "phishing_model_dt.pkl (default)"
        }

@app.post("/model/upload")
async def upload_custom_model(
    file: UploadFile = File(...),
    current_user: User = Depends(get_current_user)
):
    """Session-based custom model upload with enhanced cleanup"""
    if not current_user:
        raise HTTPException(status_code=401, detail="Authentication required for model upload")
    
    if file.filename is None:
        raise HTTPException(status_code=400, detail="No filename provided")
    
    if not file.filename.endswith(('.pkl', '.joblib')):
        raise HTTPException(
            status_code=400, 
            detail="Only .pkl and .joblib files are allowed. Please save your model using joblib.dump() or pickle.dump()"
        )
    
    # CLEAR ANY EXISTING SESSION MODEL FIRST
    if current_user.id in session_models:
        old_model = session_models[current_user.id]
        del session_models[current_user.id]
        logger.info(f"🧹 Cleared existing session model for user {current_user.id}: {old_model.get('filename', 'Unknown')}")
    
    # Create temporary directory for session models
    temp_models_dir = Path("temp_models")
    temp_models_dir.mkdir(exist_ok=True)
    temp_file_path = temp_models_dir / f"session_{current_user.id}_{file.filename}"
    
    # Save the uploaded file temporarily
    try:
        with open(temp_file_path, "wb") as buffer:
            content = await file.read()
            buffer.write(content)
        logger.info(f"📁 Saved session model to: {temp_file_path}")
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to save uploaded file: {e}")
    
    # Enhanced model validation
    try:
        model = None
        loading_method = None
        error_details = []
        
        # Method 1: Try joblib first
        try:
            model = joblib.load(temp_file_path)
            loading_method = "joblib"
            logger.info(f"✅ Session model loaded successfully with joblib")
        except Exception as joblib_error:
            error_details.append(f"joblib: {str(joblib_error)}")
            logger.warning(f"⚠️ Joblib loading failed: {joblib_error}")
            
            # Method 2: Try pickle as fallback
            try:
                with open(temp_file_path, 'rb') as f:
                    model = pickle.load(f)
                loading_method = "pickle"
                logger.info(f"✅ Session model loaded successfully with pickle")
            except Exception as pickle_error:
                error_details.append(f"pickle: {str(pickle_error)}")
                logger.error(f"❌ Pickle loading also failed: {pickle_error}")
                raise ValueError(f"Could not load model. Tried: {'; '.join(error_details)}")
        
        # Validate model
        if model is None:
            raise ValueError("Model is None after loading")
            
        if not hasattr(model, 'predict'):
            raise ValueError("Model must have a 'predict' method")
        
        # Test prediction
        dummy_features = np.array([[-1, -1, -1, -1, -1, -1, -1, -1, -1, -1, 
                                  -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
                                  -1, -1, -1, -1, -1, -1, -1, -1, -1, -1]])
        
        test_prediction = model.predict(dummy_features)
        logger.info(f"✅ Test prediction successful: {test_prediction}")
        
        # STORE MODEL IN SESSION MEMORY ONLY
        session_models[current_user.id] = {
            'model': model,
            'filename': file.filename,
            'upload_time': datetime.now().isoformat(),
            'model_type': type(model).__name__,
            'prediction_count': 0
        }
        logger.info(f"🎉 Session model stored in memory for user {current_user.id}")
        logger.info(f"📊 Active session models: {list(session_models.keys())}")
        
        # Clean up temporary file immediately
        if os.path.exists(temp_file_path):
            os.remove(temp_file_path)
            logger.info(f"🧹 Cleaned up temporary file: {temp_file_path}")
        
    except Exception as e:
        logger.error(f"❌ Session model validation failed: {e}")
        # Clean up on failure
        if os.path.exists(temp_file_path):
            os.remove(temp_file_path)
        raise HTTPException(status_code=400, detail=f"Invalid model file: {str(e)}")
    
    return {
        "message": "Model uploaded successfully for this session!", 
        "filename": file.filename,
        "loading_method": loading_method,
        "model_type": type(model).__name__,
        "has_probability": hasattr(model, 'predict_proba'),
        "note": "⚠️ SESSION MODEL: This model will be automatically deleted when you logout, reload the page, or restart the server.",
        "session_id": f"user_{current_user.id}"
    }

@app.get("/history")
async def get_analysis_history(
    limit: int = 50,
    current_user: User = Depends(get_current_user)
):
    """History requires authentication"""
    if not current_user:
        raise HTTPException(status_code=401, detail="Authentication required for history access")
    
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

def load_user_custom_model(model_path: str):
    """
    Enhanced model loading function for user-uploaded models
    Supports various formats and provides detailed error logging
    """
    if not os.path.exists(model_path):
        logger.error(f"❌ Custom model file not found: {model_path}")
        return None
        
    try:
        # Try joblib first (recommended for sklearn models)
        try:
            model = joblib.load(model_path)
            logger.info(f"✅ Custom model loaded with joblib from {model_path}")
            return model
        except Exception as joblib_error:
            logger.warning(f"⚠️ Joblib loading failed for {model_path}: {joblib_error}")
            
            # Fallback to pickle
            try:
                with open(model_path, 'rb') as f:
                    model = pickle.load(f)
                logger.info(f"✅ Custom model loaded with pickle from {model_path}")
                return model
            except Exception as pickle_error:
                logger.error(f"❌ Both loading methods failed for {model_path}")
                logger.error(f"   Joblib error: {joblib_error}")
                logger.error(f"   Pickle error: {pickle_error}")
                return None
                
    except Exception as e:
        logger.error(f"❌ Unexpected error loading custom model from {model_path}: {e}")
        return None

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

def get_session_custom_model(user_id: int):
    """Get custom model from session memory only"""
    logger.info(f"🔍 Looking for session model for user {user_id}")
    logger.info(f"📊 Current session models: {list(session_models.keys())}")
    
    if user_id in session_models:
        model_info = session_models[user_id]
        logger.info(f"✅ Found session model: {model_info.get('filename', 'Unknown')}")
        
        # Increment prediction count
        model_info['prediction_count'] = model_info.get('prediction_count', 0) + 1
        
        return model_info['model']
    else:
        logger.info(f"❌ No session model found for user {user_id}")
        return None
    
@app.get("/debug/session-models")
async def debug_session_models(current_user: User = Depends(get_current_user)):
    """Debug endpoint to see active session models"""
    if not current_user:
        raise HTTPException(status_code=401, detail="Authentication required")
    
    return {
        "total_session_models": len(session_models),
        "active_users": list(session_models.keys()),
        "current_user_has_model": current_user.id in session_models,
        "current_user_id": current_user.id,
        "models_info": {
            user_id: {
                "filename": info.get('filename', 'Unknown'),
                "model_type": info.get('model_type', 'Unknown'),
                "upload_time": info.get('upload_time', 'Unknown'),
                "prediction_count": info.get('prediction_count', 0)
            }
            for user_id, info in session_models.items()
        }
    }

# Add endpoint to check session model status
@app.get("/model/session/status")
async def get_session_model_status(current_user: User = Depends(get_current_user)):
    """Get current session's model status with detailed info"""
    if not current_user:
        raise HTTPException(status_code=401, detail="Authentication required")
    
    has_session_model = current_user.id in session_models
    
    logger.info(f"🔍 Checking session model status for user {current_user.id}")
    logger.info(f"📊 Active session models: {list(session_models.keys())}")
    
    if has_session_model:
        model_info = session_models[current_user.id]
        logger.info(f"✅ Session model found: {model_info.get('filename', 'Unknown')}")
        return {
            "has_session_model": True,
            "model_type": model_info.get('model_type', 'Unknown'),
            "filename": model_info.get('filename', 'Unknown'),
            "upload_time": model_info.get('upload_time', 'Unknown'),
            "prediction_count": model_info.get('prediction_count', 0),
            "has_probability": hasattr(model_info['model'], 'predict_proba'),
            "note": "⚠️ SESSION MODEL: Active for this session only. Will revert to default on logout/reload."
        }
    else:
        logger.info(f"❌ No session model found for user {current_user.id}")
        return {
            "has_session_model": False,
            "current_model": "phishing_model_dt.pkl (default)",
            "note": "Using default model. Upload a model to use custom predictions."
        }

@app.on_event("startup")
async def startup_event():
    """Clear any leftover session data on server startup"""
    global session_models
    session_models.clear()
    logger.info("🚀 Server started - session models cleared")
    
    # Clean up any leftover temporary files
    temp_models_dir = Path("temp_models")
    if temp_models_dir.exists():
        for file in temp_models_dir.glob("session_*"):
            try:
                file.unlink()
                logger.info(f"🧹 Cleaned up leftover temp file: {file}")
            except Exception as e:
                logger.warning(f"⚠️ Could not clean up {file}: {e}")
    

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8001)