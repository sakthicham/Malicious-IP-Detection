/**
 * content.js - Content script for inline threat alerts
 */

let alertShowing = false;
let currentAlert = null;

/**
 * Create and show threat alert banner
 */
function showThreatAlert(alertData) {
  if (alertShowing) return;
  
  alertShowing = true;
  currentAlert = alertData;
  
  // Create alert container
  const alertDiv = document.createElement('div');
  alertDiv.id = 'ip-threat-alert';
  alertDiv.style.cssText = `
    position: fixed;
    top: 0;
    left: 0;
    right: 0;
    z-index: 2147483647;
    background: linear-gradient(135deg, ${getThreatColor(alertData.threatLevel)} 0%, ${getThreatColorDark(alertData.threatLevel)} 100%);
    color: white;
    padding: 15px 20px;
    box-shadow: 0 4px 12px rgba(0,0,0,0.4);
    font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Arial, sans-serif;
    animation: slideDown 0.3s ease-out;
  `;
  
  // Create content
  alertDiv.innerHTML = `
    <style>
      @keyframes slideDown {
        from { transform: translateY(-100%); }
        to { transform: translateY(0); }
      }
      @keyframes pulse {
        0%, 100% { opacity: 1; }
        50% { opacity: 0.7; }
      }
      #ip-threat-alert .threat-icon {
        animation: pulse 2s infinite;
      }
      #ip-threat-alert button {
        transition: all 0.2s;
      }
      #ip-threat-alert button:hover {
        transform: scale(1.05);
        opacity: 0.9;
      }
    </style>
    <div style="display: flex; align-items: center; justify-content: space-between; max-width: 1200px; margin: 0 auto;">
      <div style="display: flex; align-items: center; gap: 15px;">
        <div class="threat-icon" style="font-size: 32px;">
          ${getThreatIcon(alertData.threatLevel)}
        </div>
        <div>
          <div style="font-size: 18px; font-weight: bold; margin-bottom: 5px;">
            ${alertData.threatLevel} THREAT DETECTED
          </div>
          <div style="font-size: 14px; opacity: 0.95;">
            <strong>IP:</strong> ${alertData.ip || 'Unknown'}
            ${alertData.domain ? ` <strong>•</strong> ${alertData.domain}` : ''}
            <strong>•</strong> Score: ${(alertData.threatScore * 100).toFixed(1)}%
            <strong>•</strong> ${alertData.attackType}
          </div>
          <div style="font-size: 12px; opacity: 0.9; margin-top: 3px;">
            ${alertData.vpnDetected ? '🔒 VPN/Proxy Detected ' : ''}
            ${alertData.isAnomaly ? '⚡ Anomalous Behavior ' : ''}
            ${alertData.recommendedAction ? '• Action: ' + alertData.recommendedAction.replace('_', ' ') : ''}
          </div>
        </div>
      </div>
      <div style="display: flex; gap: 10px;">
        <button id="threat-details-btn" style="
          background: rgba(255,255,255,0.25);
          border: 1px solid rgba(255,255,255,0.4);
          color: white;
          padding: 8px 16px;
          border-radius: 6px;
          cursor: pointer;
          font-size: 14px;
          font-weight: 600;
        ">
          Details
        </button>
        <button id="threat-report-btn" style="
          background: rgba(255,255,255,0.25);
          border: 1px solid rgba(255,255,255,0.4);
          color: white;
          padding: 8px 16px;
          border-radius: 6px;
          cursor: pointer;
          font-size: 14px;
          font-weight: 600;
        ">
          Report
        </button>
        <button id="threat-close-btn" style="
          background: rgba(255,255,255,0.25);
          border: 1px solid rgba(255,255,255,0.4);
          color: white;
          padding: 8px 16px;
          border-radius: 6px;
          cursor: pointer;
          font-size: 14px;
          font-weight: 600;
        ">
          Dismiss
        </button>
      </div>
    </div>
  `;
  
  // Add to page
  document.body.insertBefore(alertDiv, document.body.firstChild);
  
  // Add body margin
  document.body.style.marginTop = '80px';
  
  // Add event listeners
  document.getElementById('threat-close-btn').addEventListener('click', closeThreatAlert);
  document.getElementById('threat-details-btn').addEventListener('click', showThreatDetails);
  document.getElementById('threat-report-btn').addEventListener('click', reportThreat);
  
  // Auto-dismiss for LOW threats
  if (alertData.threatLevel === 'LOW') {
    setTimeout(closeThreatAlert, 15000);
  } else if (alertData.threatLevel === 'MEDIUM') {
    setTimeout(closeThreatAlert, 30000);
  }
}

/**
 * Close threat alert
 */
function closeThreatAlert() {
  const alertDiv = document.getElementById('ip-threat-alert');
  if (alertDiv) {
    alertDiv.style.animation = 'slideUp 0.3s ease-out';
    setTimeout(() => {
      alertDiv.remove();
      document.body.style.marginTop = '';
      alertShowing = false;
    }, 300);
  }
}

/**
 * Show detailed threat information
 */
function showThreatDetails() {
  if (!currentAlert) return;
  
  let details = `
╔════════════════════════════════════════════════╗
║       THREAT DETECTION DETAILS                 ║
╚════════════════════════════════════════════════╝

🎯 Target Information:
   IP: ${currentAlert.ip || 'Unknown'}
   ${currentAlert.domain ? `Domain: ${currentAlert.domain}` : ''}

⚠️  Threat Assessment:
   Level: ${currentAlert.threatLevel}
   Score: ${(currentAlert.threatScore * 100).toFixed(2)}%
   Attack Type: ${currentAlert.attackType}
   Confidence: ${(currentAlert.threatScore * 100).toFixed(1)}%

🔍 Detection Details:
   ${currentAlert.vpnDetected ? '🔒 VPN/Proxy: DETECTED' : '✓ VPN: Not detected'}
   ${currentAlert.isAnomaly ? '⚡ Anomaly: DETECTED' : '✓ Anomaly: Not detected'}

📊 Recommended Action:
   ${currentAlert.recommendedAction || 'Monitor'}

`;
  
  if (currentAlert.explanation) {
    const exp = currentAlert.explanation;
    details += `\n💡 Explanation:\n   ${exp.summary}\n`;
    
    if (exp.indicators && exp.indicators.length > 0) {
      details += `\n📌 Indicators:\n`;
      exp.indicators.slice(0, 5).forEach(ind => {
        details += `   • ${ind}\n`;
      });
    }
    
    if (exp.recommendations && exp.recommendations.length > 0) {
      details += `\n⚡ Recommendations:\n`;
      exp.recommendations.slice(0, 3).forEach(rec => {
        details += `   • ${rec}\n`;
      });
    }
  }
  
  details += `\n⏰ Detected: ${new Date(currentAlert.timestamp).toLocaleString()}`;
  
  alert(details);
}

/**
 * Report false positive or provide feedback
 */
function reportThreat() {
  if (!currentAlert) return;
  
  const isFalsePositive = confirm(
    `Is this a FALSE POSITIVE?\n\n` +
    `IP: ${currentAlert.ip}\n` +
    `Threat Level: ${currentAlert.threatLevel}\n\n` +
    `Click OK if this is NOT a threat (false positive)\n` +
    `Click Cancel if this IS a real threat`
  );
  
  // Send feedback to background
  chrome.runtime.sendMessage({
    type: 'SUBMIT_FEEDBACK',
    data: {
      ip: currentAlert.ip,
      predicted_label: 1, // Model predicted malicious
      actual_label: isFalsePositive ? 0 : 1,
      notes: isFalsePositive ? 'User reported false positive' : 'User confirmed threat'
    }
  }, (response) => {
    if (response && response.success) {
      alert('Thank you! Your feedback helps improve detection accuracy.');
      closeThreatAlert();
    } else {
      alert('Failed to submit feedback. Please try again later.');
    }
  });
}

/**
 * Get threat color
 */
function getThreatColor(level) {
  const colors = {
    'LOW': '#4CAF50',
    'MEDIUM': '#FF9800',
    'HIGH': '#FF5722',
    'CRITICAL': '#D32F2F'
  };
  return colors[level] || '#757575';
}

/**
 * Get darker threat color
 */
function getThreatColorDark(level) {
  const colors = {
    'LOW': '#388E3C',
    'MEDIUM': '#F57C00',
    'HIGH': '#D84315',
    'CRITICAL': '#B71C1C'
  };
  return colors[level] || '#616161';
}

/**
 * Get threat icon
 */
function getThreatIcon(level) {
  const icons = {
    'LOW': '⚠️',
    'MEDIUM': '🚨',
    'HIGH': '🔴',
    'CRITICAL': '💀'
  };
  return icons[level] || '⚠️';
}

/**
 * Listen for messages from background
 */
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.type === 'SHOW_THREAT_ALERT') {
    showThreatAlert(message.data);
    sendResponse({ success: true });
  }
});

console.log('✓ IP Threat Detector content script loaded');