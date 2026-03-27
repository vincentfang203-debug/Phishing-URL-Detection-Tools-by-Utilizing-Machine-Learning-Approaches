// Global variables
let authToken = localStorage.getItem('authToken');
let currentUser = null;
let isLoggedIn = false;
let fileUrls = [];
let currentAnalysisType = 'single';

// API Base URL - Updated to match your FastAPI server port
const API_BASE_URL = 'http://localhost:8001';

// Initialize the application
document.addEventListener('DOMContentLoaded', function() {
    initializeApp();
    loadStats();
    setupEventListeners();
});

function initializeApp() {
    if (authToken) {
        verifyToken();
    }
    updateAuthUI();
}

function setupEventListeners() {
    // File drag and drop
    const uploadArea = document.getElementById('uploadArea');
    if (uploadArea) {
        uploadArea.addEventListener('dragover', handleDragOver);
        uploadArea.addEventListener('dragleave', handleDragLeave);
        uploadArea.addEventListener('drop', handleFileDrop);
    }

    // Form submission
    const authForm = document.getElementById('authForm');
    if (authForm) {
        authForm.addEventListener('submit', handleAuthSubmit);
    }

    // URL input enter key
    const urlInput = document.getElementById('urlInput');
    if (urlInput) {
        urlInput.addEventListener('keypress', function(e) {
            if (e.key === 'Enter') {
                analyzeUrl();
            }
        });
    }
}

// Authentication Functions
function showModal(type) {
    const modal = document.getElementById('authModal');
    const modalTitle = document.getElementById('modalTitle');
    const submitBtn = document.getElementById('submitBtn');
    const confirmPasswordGroup = document.getElementById('confirmPasswordGroup');
    const switchText = document.getElementById('switchText');
    const switchLink = document.getElementById('switchLink');

    if (type === 'login') {
        modalTitle.textContent = 'Login';
        submitBtn.textContent = 'Login';
        confirmPasswordGroup.style.display = 'none';
        switchText.textContent = "Don't have an account?";
        switchLink.textContent = 'Sign Up';
        switchLink.setAttribute('data-mode', 'signup');
    } else {
        modalTitle.textContent = 'Sign Up';
        submitBtn.textContent = 'Sign Up';
        confirmPasswordGroup.style.display = 'block';
        switchText.textContent = 'Already have an account?';
        switchLink.textContent = 'Login';
        switchLink.setAttribute('data-mode', 'login');
    }

    modal.style.display = 'block';
}

function closeModal() {
    const modal = document.getElementById('authModal');
    modal.style.display = 'none';
    
    // Clear form
    document.getElementById('authForm').reset();
}

function toggleAuthMode() {
    const switchLink = document.getElementById('switchLink');
    const mode = switchLink.getAttribute('data-mode');
    closeModal();
    showModal(mode);
}

async function handleAuthSubmit(e) {
    e.preventDefault();
    
    const email = document.getElementById('email').value;
    const password = document.getElementById('password').value;
    const confirmPassword = document.getElementById('confirmPassword').value;
    const submitBtn = document.getElementById('submitBtn');
    const isSignUp = submitBtn.textContent === 'Sign Up';

    if (isSignUp && password !== confirmPassword) {
        alert('Passwords do not match!');
        return;
    }

    submitBtn.disabled = true;
    submitBtn.textContent = isSignUp ? 'Creating Account...' : 'Logging in...';

    try {
        const endpoint = isSignUp ? '/auth/register' : '/auth/login';
        const payload = isSignUp ? 
            { email, password, name: email.split('@')[0] } : 
            { email, password };

        const response = await fetch(`${API_BASE_URL}${endpoint}`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
            },
            body: JSON.stringify(payload)
        });

        const data = await response.json();

        if (response.ok) {
            authToken = data.access_token;
            currentUser = data.user;
            localStorage.setItem('authToken', authToken);
            isLoggedIn = true;
            
            updateAuthUI();
            closeModal();
            showSuccess(isSignUp ? 'Account created successfully!' : 'Logged in successfully!');
            
            if (isLoggedIn) {
                loadHistory();
            }
        } else {
            showError(data.detail || 'Authentication failed');
        }
    } catch (error) {
        console.error('Auth error:', error);
        showError('Connection error. Please check if your FastAPI server is running on localhost:8001');
    } finally {
        submitBtn.disabled = false;
        submitBtn.textContent = isSignUp ? 'Sign Up' : 'Login';
    }
}

async function verifyToken() {
    try {
        const response = await fetch(`${API_BASE_URL}/auth/me`, {
            headers: {
                'Authorization': `Bearer ${authToken}`
            }
        });

        if (response.ok) {
            currentUser = await response.json();
            isLoggedIn = true;
        } else {
            logout();
        }
    } catch (error) {
        console.error('Token verification failed:', error);
        logout();
    }
}

function logout() {
    authToken = null;
    currentUser = null;
    isLoggedIn = false;
    localStorage.removeItem('authToken');
    updateAuthUI();
    showSuccess('Logged out successfully!');
}

function updateAuthUI() {
    const authButtons = document.getElementById('authButtons');
    const userInfo = document.getElementById('userInfo');
    const userName = document.getElementById('userName');
    const userAvatar = document.getElementById('userAvatar');
    const modelSection = document.getElementById('modelSection');

    if (isLoggedIn && currentUser) {
        authButtons.style.display = 'none';
        userInfo.style.display = 'flex';
        userName.textContent = currentUser.name || currentUser.email;
        userAvatar.textContent = (currentUser.name || currentUser.email).charAt(0).toUpperCase();
        if (modelSection) modelSection.style.display = 'block';
        
        // Check session model status after login
        checkSessionModelStatus();
    } else {
        authButtons.style.display = 'flex';
        userInfo.style.display = 'none';
        if (modelSection) modelSection.style.display = 'none';
    }
}

// Tab switching - ENHANCED to properly clear results
// FIXED Tab switching function - Keep results visible until new analysis
function switchTab(tabName) {
    console.log('🔄 Switching to tab:', tabName);
    
    // Hide all tabs
    const tabs = document.querySelectorAll('.tab-content');
    tabs.forEach(tab => tab.classList.remove('active'));
    
    // Hide all tab buttons active state
    const tabBtns = document.querySelectorAll('.tab-btn');
    tabBtns.forEach(btn => btn.classList.remove('active'));
    
    // Show selected tab
    document.getElementById(tabName + 'Tab').classList.add('active');
    document.querySelector(`[data-tab="${tabName}"]`).classList.add('active');
    
    // DON'T CLEAR RESULTS - Keep them visible until new analysis starts
    // REMOVED: hideResults();
    // REMOVED: resetResultsSection();
    
    // Clear file preview when switching away from file tab (but keep fileUrls for reference)
    if (tabName !== 'file') {
        const filePreview = document.getElementById('filePreview');
        if (filePreview) {
            filePreview.style.display = 'none';
        }
        // DON'T clear fileUrls - keep them for potential re-analysis
        console.log('🧹 Hidden file preview but kept fileUrls for reference');
    }
    
    // Clear URL input when switching away from URL tab (but keep results visible)
    if (tabName !== 'url') {
        const urlInput = document.getElementById('urlInput');
        if (urlInput) {
            urlInput.value = '';
        }
    }
    
    console.log('✅ Tab switch complete, results kept visible');
}

// URL Analysis - COMPLETELY SEPARATE FROM BATCH ANALYSIS
async function analyzeUrl() {
    const urlInput = document.getElementById('urlInput');
    const url = urlInput.value.trim();
    
    console.log('🔍 Starting single URL analysis for:', url);
    
    if (!url) {
        showError('Please enter a URL to analyze');
        return;
    }

    if (!isValidUrl(url)) {
        showError('Please enter a valid URL (include http:// or https://)');
        return;
    }

    // FORCE CLEAR ANY BATCH DATA AND RESET LAYOUT
    fileUrls = [];
    currentAnalysisType = 'single';
    
    // THIS IS THE KEY FIX - ADD THIS LINE:
    resetResultsSection(); // ← THIS WAS MISSING!
    
    console.log('🧹 Cleared fileUrls array and reset results section for single URL analysis');

    const analyzeBtn = document.getElementById('analyzeBtn');
    const btnText = document.getElementById('btnText');
    
    // Disable button and show loading
    analyzeBtn.disabled = true;
    btnText.textContent = 'Analyzing...';
    
    // Show results section and loading
    showResults();
    showLoading();

    try {
        const headers = {
            'Content-Type': 'application/json'
        };

        // Only add auth header if user is logged in
        if (isLoggedIn && authToken) {
            headers['Authorization'] = `Bearer ${authToken}`;
        }

        console.log('📡 Sending single URL request to:', `${API_BASE_URL}/analyze/url`);

        const response = await fetch(`${API_BASE_URL}/analyze/url`, {
            method: 'POST',
            headers: headers,
            body: JSON.stringify({
                url: url,
                use_custom_model: false
            })
        });

        const result = await response.json();
        console.log('📨 Received response:', result);

        if (response.ok) {
            // Display single URL result
            displaySingleUrlResult(result);
            console.log('✅ Displayed single URL result');
            
            // Show login suggestion if user is not logged in
            if (!isLoggedIn) {
                showInfo('💡 Sign up to save your analysis history and upload custom models!');
            }
        } else {
            showError(result.detail || 'Analysis failed');
            hideResults();
        }
    } catch (error) {
        console.error('Analysis error:', error);
        showError('Connection error. Please make sure your FastAPI server is running on localhost:8001');
        hideResults();
    } finally {
        analyzeBtn.disabled = false;
        btnText.textContent = 'Analyze';
    }
}

// ADD THIS FUNCTION to your main_JS.js file - just before the displayResults function

function ensureSingleUrlLayout() {
    /**
     * Make sure the result content is set up for single URL display
     */
    const resultContent = document.getElementById('resultContent');
    if (resultContent && resultContent.innerHTML.includes('Batch Analysis Results')) {
        // If it contains batch results, reset to single URL layout
        resultContent.innerHTML = `
            <div class="result-header">
                <div>
                    <div class="result-url" id="resultUrl"></div>
                    <div class="scan-status" id="scanStatus">
                        <span id="statusIcon"></span>
                        <span id="statusText"></span>
                    </div>
                </div>
            </div>
            <div class="result-grid">
                <!-- ML Model Results -->
                <div class="feature-card">
                    <h3 class="card-title">🤖 ML Model Results</h3>
                    <ul class="feature-list">
                        <li class="feature-item">
                            <span class="feature-name">Classification</span>
                            <span class="feature-value" id="classification">-</span>
                        </li>
                        <li class="feature-item">
                            <span class="feature-name">Confidence Score</span>
                            <span class="feature-value" id="confidence">-</span>
                        </li>
                        <li class="feature-item">
                            <span class="feature-name">Risk Level</span>
                            <span class="feature-value" id="riskLevel">-</span>
                        </li>
                    </ul>
                    <div class="confidence-meter">
                        <div class="confidence-fill" id="confidenceFill"></div>
                    </div>
                </div>
                <!-- URL Features -->
                <div class="feature-card">
                    <h3 class="card-title">🔍 URL Features</h3>
                    <ul class="feature-list" id="urlFeatures">
                        <!-- Features will be populated dynamically -->
                    </ul>
                </div>
                <!-- Analysis Details -->
                <div class="feature-card">
                    <h3 class="card-title">📊 Analysis Details</h3>
                    <ul class="feature-list">
                        <li class="feature-item">
                            <span class="feature-name">Domain Age</span>
                            <span class="feature-value" id="domainAge">-</span>
                        </li>
                        <li class="feature-item">
                            <span class="feature-name">SSL Certificate</span>
                            <span class="feature-value" id="sslStatus">-</span>
                        </li>
                        <li class="feature-item">
                            <span class="feature-name">Redirect Count</span>
                            <span class="feature-value" id="redirectCount">-</span>
                        </li>
                        <li class="feature-item">
                            <span class="feature-name">Suspicious Keywords</span>
                            <span class="feature-value" id="suspiciousKeywords">-</span>
                        </li>
                    </ul>
                </div>
                <!-- Security Recommendations -->
                <div class="feature-card">
                    <h3 class="card-title">⚠️ Security Recommendations</h3>
                    <div id="recommendations">
                        <!-- Recommendations will be populated dynamically -->
                    </div>
                </div>
            </div>
        `;
    }
}

// MODIFY your existing displayResults function - add this line at the beginning:
// Add this line as the FIRST line in your displayResults function:
// ensureSingleUrlLayout();

// NEW FUNCTION: Force reset the entire results section
function resetResultsSection() {
    console.log('🔄 Force resetting results section');
    
    const resultsSection = document.getElementById('resultsSection');
    if (!resultsSection) {
        console.error('❌ Results section not found');
        return;
    }

    // COMPLETELY REPLACE the results section HTML with clean single URL layout
    resultsSection.innerHTML = `
        <div class="result-card">
            <div class="loading" id="loadingSection">
                <div class="spinner"></div>
                <p>Analyzing URL with machine learning models...</p>
            </div>
            <div id="resultContent" style="display: none;">
                <div class="result-header">
                    <div>
                        <div class="result-url" id="resultUrl"></div>
                        <div class="scan-status" id="scanStatus">
                            <span id="statusIcon"></span>
                            <span id="statusText"></span>
                        </div>
                    </div>
                </div>
                <div class="result-grid">
                    <!-- ML Model Results -->
                    <div class="feature-card">
                        <h3 class="card-title">🤖 ML Model Results</h3>
                        <ul class="feature-list">
                            <li class="feature-item">
                                <span class="feature-name">Classification</span>
                                <span class="feature-value" id="classification">-</span>
                            </li>
                            <li class="feature-item">
                                <span class="feature-name">Confidence Score</span>
                                <span class="feature-value" id="confidence">-</span>
                            </li>
                            <li class="feature-item">
                                <span class="feature-name">Risk Level</span>
                                <span class="feature-value" id="riskLevel">-</span>
                            </li>
                        </ul>
                        <div class="confidence-meter">
                            <div class="confidence-fill" id="confidenceFill"></div>
                        </div>
                    </div>
                    <!-- URL Features -->
                    <div class="feature-card">
                        <h3 class="card-title">🔍 URL Features</h3>
                        <ul class="feature-list" id="urlFeatures">
                            <!-- Features will be populated dynamically -->
                        </ul>
                    </div>
                    <!-- Analysis Details -->
                    <div class="feature-card">
                        <h3 class="card-title">📊 Analysis Details</h3>
                        <ul class="feature-list">
                            <li class="feature-item">
                                <span class="feature-name">Domain Age</span>
                                <span class="feature-value" id="domainAge">-</span>
                            </li>
                            <li class="feature-item">
                                <span class="feature-name">SSL Certificate</span>
                                <span class="feature-value" id="sslStatus">-</span>
                            </li>
                            <li class="feature-item">
                                <span class="feature-name">Redirect Count</span>
                                <span class="feature-value" id="redirectCount">-</span>
                            </li>
                            <li class="feature-item">
                                <span class="feature-name">Suspicious Keywords</span>
                                <span class="feature-value" id="suspiciousKeywords">-</span>
                            </li>
                        </ul>
                    </div>
                    <!-- Security Recommendations -->
                    <div class="feature-card">
                        <h3 class="card-title">⚠️ Security Recommendations</h3>
                        <div id="recommendations">
                            <!-- Recommendations will be populated dynamically -->
                        </div>
                    </div>
                </div>
            </div>
        </div>
    `;
    
    // Hide the results section
    resultsSection.style.display = 'none';
    
    console.log('✅ Results section force reset complete');
}

function updateAnalysisDetails(result) {
    console.log('🔧 Updating analysis details with result:', result);
    
    // Extract features for analysis details
    const features = result.features || {};
    
    // Update Domain Age
    const domainAge = document.getElementById('domainAge');
    if (domainAge) {
        if (features.AgeofDomain === -1) {
            domainAge.textContent = 'Old (>1 year)';
            domainAge.style.color = '#38a169'; // Green
        } else if (features.AgeofDomain === 1) {
            domainAge.textContent = 'New (<1 year)';
            domainAge.style.color = '#e53e3e'; // Red
        } else {
            domainAge.textContent = 'Unknown';
            domainAge.style.color = '#718096'; // Gray
        }
    }
    
    // Update SSL Certificate
    const sslStatus = document.getElementById('sslStatus');
    if (sslStatus) {
        if (features.HTTPS === -1) {
            sslStatus.textContent = 'Valid HTTPS';
            sslStatus.style.color = '#38a169'; // Green
        } else if (features.HTTPS === 1) {
            sslStatus.textContent = 'No HTTPS';
            sslStatus.style.color = '#e53e3e'; // Red
        } else {
            sslStatus.textContent = 'Unknown';
            sslStatus.style.color = '#718096'; // Gray
        }
    }
    
    // Update Redirect Count
    const redirectCount = document.getElementById('redirectCount');
    if (redirectCount) {
        if (features.WebsiteForwarding === -1) {
            redirectCount.textContent = 'Normal (≤2)';
            redirectCount.style.color = '#38a169'; // Green
        } else if (features.WebsiteForwarding === 1) {
            redirectCount.textContent = 'High (>2)';
            redirectCount.style.color = '#e53e3e'; // Red
        } else {
            redirectCount.textContent = 'Unknown';
            redirectCount.style.color = '#718096'; // Gray
        }
    }
    
    // Update Suspicious Keywords
    const suspiciousKeywords = document.getElementById('suspiciousKeywords');
    if (suspiciousKeywords) {
        // Check multiple features that might indicate suspicious keywords
        const hasKeywords = (
            features.detection_reason && features.detection_reason.includes('keyword')
        ) || (
            features.detector === 'keyword_detector'
        ) || (
            // Check URL structure features that might indicate suspicious content
            features['PrefixSuffix-'] === 1 || 
            features.HTTPSDomainURL === 1
        );
        
        if (hasKeywords) {
            suspiciousKeywords.textContent = 'Detected';
            suspiciousKeywords.style.color = '#e53e3e'; // Red
        } else {
            suspiciousKeywords.textContent = 'None';
            suspiciousKeywords.style.color = '#38a169'; // Green
        }
    }
    
    console.log('✅ Analysis details updated successfully');
}

function displaySingleUrlResult(result) {
    /**
     * Display ONLY single URL result - NOT batch results
     */
    console.log('📊 Displaying single URL result:', result);
    
    const loadingSection = document.getElementById('loadingSection');
    const resultContent = document.getElementById('resultContent');
    
    if (loadingSection) loadingSection.style.display = 'none';
    if (resultContent) resultContent.style.display = 'block';

    // Update result URL
    const resultUrl = document.getElementById('resultUrl');
    if (resultUrl) resultUrl.textContent = result.url;

    // Update status
    const statusIcon = document.getElementById('statusIcon');
    const statusText = document.getElementById('statusText');
    const scanStatus = document.getElementById('scanStatus');

    if (result.is_phishing) {
        if (statusIcon) statusIcon.textContent = '🚨';
        if (statusText) statusText.textContent = 'PHISHING DETECTED';
        if (scanStatus) scanStatus.className = 'scan-status status-danger';
    } else {
        if (statusIcon) statusIcon.textContent = '✅';
        if (statusText) statusText.textContent = 'SAFE';
        if (scanStatus) scanStatus.className = 'scan-status status-safe';
    }

    // Update ML results
    const classification = document.getElementById('classification');
    const confidence = document.getElementById('confidence');
    const riskLevel = document.getElementById('riskLevel');
    
    if (classification) classification.textContent = result.is_phishing ? 'Phishing' : 'Legitimate';
    if (confidence) confidence.textContent = `${(result.confidence * 100).toFixed(1)}%`;
    if (riskLevel) riskLevel.textContent = result.risk_level;

    // Update confidence meter
    const confidenceFill = document.getElementById('confidenceFill');
    if (confidenceFill) {
        confidenceFill.style.width = `${result.confidence * 100}%`;
        
        if (result.is_phishing) {
            confidenceFill.className = 'confidence-fill confidence-danger';
        } else {
            confidenceFill.className = 'confidence-fill confidence-safe';
        }
    }

    // Update URL features
    updateUrlFeatures(result.features);

    updateAnalysisDetails(result);

    // Update recommendations
    updateRecommendations(result.recommendations);
    
    console.log('✅ Single URL result display complete');
}

function isValidUrl(string) {
    try {
        new URL(string);
        return true;
    } catch (_) {
        return false;
    }
}

function showResults() {
    const resultsSection = document.getElementById('resultsSection');
    if (resultsSection) {
        resultsSection.style.display = 'block';
        resultsSection.scrollIntoView({ behavior: 'smooth' });
    }
}

function hideResults() {
    const resultsSection = document.getElementById('resultsSection');
    if (resultsSection) {
        resultsSection.style.display = 'none';
    }
}

function showLoading() {
    const loadingSection = document.getElementById('loadingSection');
    const resultContent = document.getElementById('resultContent');
    if (loadingSection) loadingSection.style.display = 'block';
    if (resultContent) resultContent.style.display = 'none';
}

function updateUrlFeatures(features) {
    const urlFeatures = document.getElementById('urlFeatures');
    if (!urlFeatures) return;
    
    urlFeatures.innerHTML = '';

    // Display key features
    const keyFeatures = [
        { name: 'Uses IP Address', value: features.UsingIP ? 'Yes' : 'No', key: 'UsingIP' },
        { name: 'Long URL', value: features.LongURL ? 'Yes' : 'No', key: 'LongURL' },
        { name: 'Short URL Service', value: features.ShortURL ? 'Yes' : 'No', key: 'ShortURL' },
        { name: 'HTTPS Enabled', value: features.HTTPS ? 'Yes' : 'No', key: 'HTTPS' },
        { name: 'Subdomains Count', value: features.SubDomains, key: 'SubDomains' }
    ];

    keyFeatures.forEach(feature => {
        const li = document.createElement('li');
        li.className = 'feature-item';
        
        const nameSpan = document.createElement('span');
        nameSpan.className = 'feature-name';
        nameSpan.textContent = feature.name;
        
        const valueSpan = document.createElement('span');
        valueSpan.className = 'feature-value';
        valueSpan.textContent = feature.value;
        
        // Color code dangerous features
        if ((feature.key === 'UsingIP' || feature.key === 'LongURL' || feature.key === 'ShortURL') && feature.value === 'Yes') {
            valueSpan.style.color = '#e53e3e';
        } else if (feature.key === 'HTTPS' && feature.value === 'No') {
            valueSpan.style.color = '#d69e2e';
        } else if (feature.key === 'HTTPS' && feature.value === 'Yes') {
            valueSpan.style.color = '#38a169';
        }
        
        li.appendChild(nameSpan);
        li.appendChild(valueSpan);
        urlFeatures.appendChild(li);
    });
}

function updateRecommendations(recommendations) {
    const recommendationsDiv = document.getElementById('recommendations');
    if (!recommendationsDiv) return;
    
    recommendationsDiv.innerHTML = '';

    recommendations.forEach(rec => {
        const p = document.createElement('p');
        p.textContent = rec;
        p.style.marginBottom = '0.5rem';
        p.style.padding = '0.5rem';
        p.style.backgroundColor = '#f7fafc';
        p.style.borderRadius = '5px';
        recommendationsDiv.appendChild(p);
    });
}

// File handling - REQUIRES LOGIN
function handleFileUpload(event) {
    const file = event.target.files[0];
    if (file) {
        if (!isLoggedIn) {
            showError('Please login to analyze multiple URLs from files');
            return;
        }
        processFile(file);
    }
}

function handleDragOver(e) {
    e.preventDefault();
    e.currentTarget.classList.add('dragover');
}

function handleDragLeave(e) {
    e.preventDefault();
    e.currentTarget.classList.remove('dragover');
}

function handleFileDrop(e) {
    e.preventDefault();
    e.currentTarget.classList.remove('dragover');
    
    if (!isLoggedIn) {
        showError('Please login to analyze multiple URLs from files');
        return;
    }
    
    const file = e.dataTransfer.files[0];
    if (file) {
        processFile(file);
    }
}

function processFile(file) {
    const reader = new FileReader();
    reader.onload = function(e) {
        const content = e.target.result;
        const urls = content.split('\n').filter(line => line.trim());
        
        fileUrls = urls;
        displayFilePreview(urls);
    };
    reader.readAsText(file);
}

function displayFilePreview(urls) {
    const filePreview = document.getElementById('filePreview');
    const fileContent = document.getElementById('fileContent');
    
    if (!filePreview || !fileContent) return;
    
    fileContent.innerHTML = '';
    
    urls.slice(0, 10).forEach(url => {
        const p = document.createElement('p');
        p.textContent = url;
        p.style.marginBottom = '0.5rem';
        fileContent.appendChild(p);
    });
    
    if (urls.length > 10) {
        const p = document.createElement('p');
        p.textContent = `... and ${urls.length - 10} more URLs`;
        p.style.fontStyle = 'italic';
        p.style.color = '#718096';
        fileContent.appendChild(p);
    }
    
    filePreview.style.display = 'block';
}

// Add this function after displayFilePreview()
async function analyzeFileUrls() {
    if (!isLoggedIn) {
        showError('Please login to analyze multiple URLs');
        return;
    }

    if (fileUrls.length === 0) {
        showError('No URLs to analyze');
        return;
    }

    console.log('📁 Starting batch analysis for', fileUrls.length, 'URLs');
    
    // Set analysis type
    currentAnalysisType = 'batch';
    
    // Clear previous results and prepare for batch display
    const resultContent = document.getElementById('resultContent');
    if (resultContent) {
        resultContent.innerHTML = '';
        resultContent.style.display = 'none';
    }
    
    showResults();
    showLoading();

    try {
        const response = await fetch(`${API_BASE_URL}/analyze/batch`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'Authorization': `Bearer ${authToken}`
            },
            body: JSON.stringify(fileUrls)
        });

        const result = await response.json();

        if (response.ok) {
            displayBatchResults(result.results);
            console.log('✅ Displayed batch results');
        } else {
            showError(result.detail || 'Batch analysis failed');
            hideResults();
        }
    } catch (error) {
        console.error('Batch analysis error:', error);
        showError('Connection error. Please try again.');
        hideResults();
    }
}

async function analyzeUrl() {
    const urlInput = document.getElementById('urlInput');
    const url = urlInput.value.trim();
    
    console.log('🔍 Starting single URL analysis for:', url);
    
    if (!url) {
        showError('Please enter a URL to analyze');
        return;
    }

    if (!isValidUrl(url)) {
        showError('Please enter a valid URL (include http:// or https://)');
        return;
    }

    // FORCE CLEAR ANY BATCH DATA AND RESET LAYOUT
    fileUrls = [];
    currentAnalysisType = 'single';
    resetResultsSection(); // THIS IS THE KEY FIX!
    console.log('🧹 Cleared fileUrls array and reset results section for single URL analysis');

    const analyzeBtn = document.getElementById('analyzeBtn');
    const btnText = document.getElementById('btnText');
    
    // Disable button and show loading
    analyzeBtn.disabled = true;
    btnText.textContent = 'Analyzing...';
    
    // Show results section and loading
    showResults();
    showLoading();

    try {
        const headers = {
            'Content-Type': 'application/json'
        };

        // Only add auth header if user is logged in
        if (isLoggedIn && authToken) {
            headers['Authorization'] = `Bearer ${authToken}`;
        }

        console.log('📡 Sending single URL request to:', `${API_BASE_URL}/analyze/url`);

        const response = await fetch(`${API_BASE_URL}/analyze/url`, {
            method: 'POST',
            headers: headers,
            body: JSON.stringify({
                url: url,
                use_custom_model: false
            })
        });

        const result = await response.json();
        console.log('📨 Received response:', result);

        if (response.ok) {
            // Display single URL result
            displaySingleUrlResult(result);
            console.log('✅ Displayed single URL result');
            
            // Show login suggestion if user is not logged in
            if (!isLoggedIn) {
                showInfo('💡 Sign up to save your analysis history and upload custom models!');
            }
        } else {
            showError(result.detail || 'Analysis failed');
            hideResults();
        }
    } catch (error) {
        console.error('Analysis error:', error);
        showError('Connection error. Please make sure your FastAPI server is running on localhost:8001');
        hideResults();
    } finally {
        analyzeBtn.disabled = false;
        btnText.textContent = 'Analyze';
    }
}

function displayBatchResults(results) {
    const loadingSection = document.getElementById('loadingSection');
    const resultContent = document.getElementById('resultContent');
    
    if (loadingSection) loadingSection.style.display = 'none';
    if (resultContent) {
        resultContent.style.display = 'block';
        
        // Create batch results display
        resultContent.innerHTML = `
            <h3>Batch Analysis Results</h3>
            <div id="batchResults"></div>
        `;

        const batchResults = document.getElementById('batchResults');
        
        results.forEach((result, index) => {
            const resultDiv = document.createElement('div');
            resultDiv.style.marginBottom = '1rem';
            resultDiv.style.padding = '1rem';
            resultDiv.style.border = '1px solid #e2e8f0';
            resultDiv.style.borderRadius = '10px';

            if (result.error) {
                resultDiv.innerHTML = `
                    <strong>URL ${index + 1}:</strong> ${result.url}<br>
                    <span style="color: #e53e3e;">Error: ${result.error}</span>
                `;
            } else {
                const statusColor = result.is_phishing ? '#e53e3e' : '#38a169';
                const status = result.is_phishing ? 'PHISHING' : 'SAFE';
                
                resultDiv.innerHTML = `
                    <strong>URL ${index + 1}:</strong> ${result.url}<br>
                    <span style="color: ${statusColor};">Status: ${status}</span><br>
                    <span>Confidence: ${(result.confidence * 100).toFixed(1)}%</span><br>
                    <span>Risk Level: ${result.risk_level}</span>
                `;
            }

            batchResults.appendChild(resultDiv);
        });
    }
}

// Model upload - REQUIRES LOGIN
async function handleModelUpload(event) {
    const file = event.target.files[0];
    if (!file) return;

    if (!isLoggedIn) {
        showError('Please login to upload a custom model');
        return;
    }

    const formData = new FormData();
    formData.append('file', file);

    try {
        showInfo('Uploading and validating model...');
        
        const response = await fetch(`${API_BASE_URL}/model/upload`, {
            method: 'POST',
            headers: {
                'Authorization': `Bearer ${authToken}`
            },
            body: formData
        });

        const result = await response.json();

        if (response.ok) {
            showSuccess(`${result.message}`);
            updateModelStatus(true, `${file.name} (Session)`);
            
            // Show session model info
            showInfo(`✨ Session model loaded: ${result.model_type}. This model will be used only for this session and will revert to default (phishing_model_dt.pkl) when you reload the page.`);
        } else {
            showError(result.detail || 'Model upload failed');
        }
    } catch (error) {
        console.error('Model upload error:', error);
        showError('Connection error. Please try again.');
    }
}

function updateModelStatus(active, filename = '') {
    const modelIndicator = document.getElementById('modelIndicator');
    const modelStatus = document.getElementById('modelStatus');

    if (modelIndicator && modelStatus) {
        if (active) {
            modelIndicator.classList.add('active');
            modelStatus.textContent = `Custom model loaded: ${filename}`;
        } else {
            modelIndicator.classList.remove('active');
            modelStatus.textContent = 'No custom model loaded';
        }
    }
}

// History management - REQUIRES LOGIN
async function loadHistory() {
    if (!isLoggedIn) return;

    try {
        const response = await fetch(`${API_BASE_URL}/history`, {
            headers: {
                'Authorization': `Bearer ${authToken}`
            }
        });

        const data = await response.json();

        if (response.ok) {
            displayHistory(data.history);
        }
    } catch (error) {
        console.error('Failed to load history:', error);
    }
}

function displayHistory(history) {
    const searchHistory = document.getElementById('searchHistory');
    if (!searchHistory) return;
    
    if (history.length === 0) {
        searchHistory.innerHTML = '<p style="color: #718096; text-align: center; padding: 2rem;">No search history available.</p>';
        return;
    }

    searchHistory.innerHTML = '';

    history.forEach(item => {
        const historyItem = document.createElement('div');
        historyItem.className = 'history-item';

        const statusClass = item.result === 'phishing' ? 'status-danger' : 'status-safe';
        const statusText = item.result === 'phishing' ? 'PHISHING' : 'SAFE';

        historyItem.innerHTML = `
            <div>
                <div class="history-url">${item.url}</div>
                <small style="color: #a0aec0;">${new Date(item.timestamp).toLocaleString()}</small>
            </div>
            <div>
                <div class="history-status ${statusClass}">${statusText}</div>
                <small>${(item.confidence * 100).toFixed(1)}%</small>
            </div>
        `;

        searchHistory.appendChild(historyItem);
    });
}

// Statistics
async function loadStats() {
    try {
        const response = await fetch(`${API_BASE_URL}/stats`);
        const data = await response.json();

        if (response.ok) {
            const scannedUrls = document.getElementById('scannedUrls');
            const detectedThreats = document.getElementById('detectedThreats');
            
            if (scannedUrls) scannedUrls.textContent = data.total_scans.toLocaleString();
            if (detectedThreats) detectedThreats.textContent = data.threats_detected.toLocaleString();
        }
    } catch (error) {
        console.error('Failed to load stats:', error);
    }
}

async function checkSessionModelStatus() {
    if (!isLoggedIn || !authToken) return;
    
    try {
        const response = await fetch(`${API_BASE_URL}/model/session/status`, {
            headers: {
                'Authorization': `Bearer ${authToken}`
            }
        });
        
        if (response.ok) {
            const data = await response.json();
            if (data.has_session_model) {
                updateModelStatus(true, `${data.model_type} (Session)`);
                showInfo(`Session model active: ${data.model_type}. Will revert to default on reload.`);
            } else {
                updateModelStatus(false, "phishing_model_dt.pkl (Default)");
            }
        }
    } catch (error) {
        console.log('Could not check session model status:', error);
        updateModelStatus(false, "phishing_model_dt.pkl (Default)");
    }
}

// Utility functions
function showSuccess(message) {
    alert('✅ ' + message);
}

function showError(message) {
    alert('❌ ' + message);
}

function showInfo(message) {
    alert('💡 ' + message);
}

// Close modal when clicking outside
window.onclick = function(event) {
    const modal = document.getElementById('authModal');
    if (event.target === modal) {
        closeModal();
    }
}