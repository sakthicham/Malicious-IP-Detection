// popup.js - IP Threat Monitor (FINAL VERSION with IP/Domain detection)

let analysisHistory = [];
let currentTab = null;
let isAnalyzing = false;

document.addEventListener('DOMContentLoaded', () => {
    console.log('Popup loaded');
    loadHistory();
    getCurrentTab();
});

function getCurrentTab() {
    chrome.tabs.query({active: true, currentWindow: true}, (tabs) => {
        if (tabs && tabs[0]) {
            currentTab = tabs[0];
            console.log('Current tab:', currentTab.url);
            analyzeCurrentPage();
        } else {
            console.error('No active tab found');
            showStatus('ERROR', 'analyzing');
        }
    });
}

// Check if string is an IPv4 address
function isIPAddress(str) {
    if (!str) return false;
    const ipv4Regex = /^(\d{1,3}\.){3}\d{1,3}$/;
    return ipv4Regex.test(str);
}

// Check if URL should be skipped
function shouldSkipURL(url) {
    if (!url) return true;
    const skipPrefixes = ['chrome://', 'chrome-extension://', 'about:', 'edge://', 'file://', 'view-source:', 'data:', 'javascript:'];
    return skipPrefixes.some(prefix => url.startsWith(prefix));
}

// Check if hostname is local/private
function isLocalAddress(hostname) {
    if (!hostname) return true;
    const localPatterns = ['localhost', '127.0.0.1', /^192\.168\./, /^10\./, /^172\.(1[6-9]|2[0-9]|3[0-1])\./, /^::1$/, /^fe80:/, /\.local$/];
    return localPatterns.some(pattern => {
        return (typeof pattern === 'string') ? hostname === pattern : pattern.test(hostname);
    });
}

function analyzeCurrentPage() {
    if (!currentTab || isAnalyzing) {
        console.log('Skipping: no tab or already analyzing');
        return;
    }
    
    try {
        const url = currentTab.url;
        
        // Skip system URLs
        if (shouldSkipURL(url)) {
            console.log('Skipping system URL:', url);
            showStatus('SYSTEM', 'benign');
            document.getElementById('currentIP').textContent = 'System Page';
            return;
        }
        
        // Parse URL
        const urlObj = new URL(url);
        const target = urlObj.hostname || urlObj.host;
        
        console.log('Extracted target:', target);
        console.log('Is IP address:', isIPAddress(target));
        
        // Validate target
        if (!target || target === '') {
            console.error('Could not extract hostname');
            showStatus('ERROR', 'analyzing');
            document.getElementById('currentIP').textContent = 'Invalid URL';
            return;
        }
        
        // Skip local addresses
        if (isLocalAddress(target)) {
            console.log('Skipping local address:', target);
            showStatus('LOCAL', 'benign');
            document.getElementById('currentIP').textContent = target + ' (Local)';
            return;
        }
        
        // Display target and start analysis
        document.getElementById('currentIP').textContent = target;
        document.getElementById('statusBadge').textContent = 'ANALYZING...';
        document.getElementById('statusBadge').className = 'status-badge analyzing';
        
        isAnalyzing = true;
        analyzeTarget(target);
        
    } catch (error) {
        console.error('Analysis error:', error);
        showStatus('ERROR', 'analyzing');
        document.getElementById('currentIP').textContent = 'Error parsing URL';
        isAnalyzing = false;
    }
}

function analyzeTarget(target) {
    console.log('=== Analyzing ===');
    console.log('Target:', target);
    
    // Validate
    if (!target || target === 'null' || target === 'undefined') {
        console.error('Invalid target:', target);
        showStatus('ERROR', 'analyzing');
        isAnalyzing = false;
        return;
    }
    
    // **KEY FIX: Detect if IP or domain and use correct endpoint**
    const isIP = isIPAddress(target);
    const endpoint = isIP ? '/api/analyze-ip' : '/api/analyze-domain';
    const API_URL = `http://localhost:5000${endpoint}`;
    const requestBody = isIP ? { ip: target } : { domain: target };
    
    console.log('Endpoint:', endpoint);
    console.log('Request body:', JSON.stringify(requestBody));
    
    fetch(API_URL, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(requestBody)
    })
    .then(response => {
        console.log('Response status:', response.status);
        
        if (!response.ok) {
            return response.json().then(errorData => {
                throw new Error(`HTTP ${response.status}: ${errorData.error || response.statusText}`);
            });
        }
        
        return response.json();
    })
    .then(data => {
        console.log('API Response:', data);
        isAnalyzing = false;
        
        if (data.success === false || data.error) {
            console.error('API error:', data.error);
            showStatus('ERROR', 'analyzing');
            return;
        }
        
        displayResult(data, target);
    })
    .catch(error => {
        console.error('Fetch error:', error);
        isAnalyzing = false;
        
        if (error.message.includes('Failed to fetch')) {
            showStatus('OFFLINE', 'analyzing');
            document.getElementById('currentIP').textContent = target + ' (API Offline)';
        } else {
            showStatus('ERROR', 'analyzing');
        }
    });
}

function displayResult(result, target) {
    console.log('Displaying result for:', target);
    
    const threatScore = result.threat_score || 0;
    const threatLevel = result.threat_level || 'UNKNOWN';
    const isThreat = result.is_threat || result.is_malicious || false;
    const isHighThreat = ['HIGH', 'CRITICAL', 'MALICIOUS'].includes(threatLevel.toUpperCase());
    
    let status, statusClass;
    
    if (isThreat || isHighThreat || threatScore >= 0.5) {
        status = 'MALICIOUS';
        statusClass = 'malicious';
    } else {
        status = 'BENIGN';
        statusClass = 'benign';
    }
    
    console.log('Final status:', status);
    
    // Update UI
    document.getElementById('statusBadge').textContent = status;
    document.getElementById('statusBadge').className = `status-badge ${statusClass}`;
    document.getElementById('statusIcon').textContent = status === 'MALICIOUS' ? '🔴' : '✅';
    document.getElementById('detailStatus').textContent = status;
    document.getElementById('detailVPN').textContent = result.vpn_detected ? '🔒 YES' : '✓ No';
    document.getElementById('detailAnomaly').textContent = result.is_anomaly ? '⚡ YES' : '✓ No';
    
    // Log AbuseIPDB if available
    if (result.abuseipdb) {
        console.log(`AbuseIPDB: ${result.abuseipdb.abuse_confidence_score}% confidence, ${result.abuseipdb.total_reports} reports`);
    }
    
    addToHistory(target, status, result);
}

function showStatus(status, type) {
    document.getElementById('statusBadge').textContent = status;
    document.getElementById('statusBadge').className = `status-badge ${type}`;
    
    let icon = '⏳';
    if (status === 'BENIGN' || status === 'LOCAL' || status === 'SYSTEM') icon = '✅';
    else if (status === 'MALICIOUS') icon = '🔴';
    else if (status === 'ERROR' || status === 'OFFLINE') icon = '❌';
    
    document.getElementById('statusIcon').textContent = icon;
    document.getElementById('detailStatus').textContent = status;
    document.getElementById('detailVPN').textContent = '--';
    document.getElementById('detailAnomaly').textContent = '--';
}

function addToHistory(ip, status, result) {
    const entry = { ip, status, result, timestamp: new Date() };
    
    const recentEntry = analysisHistory.find(e => 
        e.ip === ip && (Date.now() - new Date(e.timestamp).getTime()) < 10000
    );
    
    if (!recentEntry) {
        analysisHistory.unshift(entry);
        if (analysisHistory.length > 20) analysisHistory.pop();
        saveHistory();
        renderHistory();
    }
}

function renderHistory() {
    const list = document.getElementById('historyList');
    
    if (analysisHistory.length === 0) {
        list.innerHTML = '<div class="empty-history">No activity yet</div>';
        return;
    }
    
    list.innerHTML = analysisHistory.map((entry) => {
        const time = new Date(entry.timestamp);
        const timeStr = time.toLocaleTimeString();
        const statusClass = entry.status === 'MALICIOUS' ? 'malicious' : 'benign';
        const icon = entry.status === 'MALICIOUS' ? '🔴' : '✅';
        
        return `
            <div class="history-item ${statusClass}">
                <div class="history-ip">${icon} ${entry.ip}</div>
                <div style="display: flex; justify-content: space-between; margin-top: 5px;">
                    <span class="history-status">${entry.status}</span>
                    <span class="history-time">${timeStr}</span>
                </div>
                <div style="margin-top: 4px; opacity: 0.8;">
                    ${entry.result.vpn_detected ? "🔒 VPN" : ""}
                    ${entry.result.is_anomaly ? " | ⚡ Anomaly" : ""}
                </div>
                    ${entry.result.is_anomaly ? ' | ⚡ Anomaly' : ''}
                </div>
            </div>
        `;
    }).join('');
}

function saveHistory() {
    chrome.storage.local.set({ analysisHistory }, () => {
        if (chrome.runtime.lastError) {
            console.error('Error saving history:', chrome.runtime.lastError);
        }
    });
}

function loadHistory() {
    chrome.storage.local.get(['analysisHistory'], (result) => {
        if (chrome.runtime.lastError) {
            console.error('Error loading history:', chrome.runtime.lastError);
            return;
        }
        if (result.analysisHistory) {
            analysisHistory = result.analysisHistory;
            renderHistory();
            console.log('Loaded', analysisHistory.length, 'history entries');
        }
    });
}

function clearHistory() {
    if (confirm('Clear all history?')) {
        analysisHistory = [];
        saveHistory();
        renderHistory();
    }
}

console.log('Popup script loaded');