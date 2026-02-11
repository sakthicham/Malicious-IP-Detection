// background.js - Service worker for IP Threat Monitor extension

console.log('IP Threat Monitor background service worker loaded');

// Listen for extension installation
chrome.runtime.onInstalled.addListener((details) => {
    console.log('Extension installed:', details.reason);
    
    if (details.reason === 'install') {
        console.log('First time installation');
    } else if (details.reason === 'update') {
        console.log('Extension updated');
    }
});

// Keep service worker alive (important for Manifest V3)
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    console.log('Message received in background:', message);
    
    if (message.action === 'analyzeIP') {
        // Handle IP analysis request
        analyzeIP(message.ip)
            .then(result => sendResponse({success: true, data: result}))
            .catch(error => sendResponse({success: false, error: error.message}));
        return true; // Keep channel open for async response
    }
    
    if (message.action === 'analyzeDomain') {
        // Handle domain analysis request
        analyzeDomain(message.domain)
            .then(result => sendResponse({success: true, data: result}))
            .catch(error => sendResponse({success: false, error: error.message}));
        return true; // Keep channel open for async response
    }
});

// Function to analyze IP
async function analyzeIP(ip) {
    const API_URL = 'http://localhost:5000/api/analyze-ip';
    
    try {
        const response = await fetch(API_URL, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
            },
            body: JSON.stringify({ ip: ip })
        });
        
        if (!response.ok) {
            throw new Error(`HTTP ${response.status}: ${response.statusText}`);
        }
        
        const data = await response.json();
        return data;
    } catch (error) {
        console.error('IP analysis failed:', error);
        throw error;
    }
}

// Function to analyze domain
async function analyzeDomain(domain) {
    const API_URL = 'http://localhost:5000/api/analyze-domain';
    
    try {
        const response = await fetch(API_URL, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
            },
            body: JSON.stringify({ domain: domain })
        });
        
        if (!response.ok) {
            throw new Error(`HTTP ${response.status}: ${response.statusText}`);
        }
        
        const data = await response.json();
        return data;
    } catch (error) {
        console.error('Domain analysis failed:', error);
        throw error;
    }
}

// Handle tab updates to check for threats
chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
    if (changeInfo.status === 'complete' && tab.url) {
        console.log('Tab updated:', tab.url);
        // You can add automatic analysis here if needed
    }
});

// Log when service worker is activated
console.log('Background service worker is active and listening');