import streamlit as st
import requests
import json
from datetime import datetime
import time
import re

# Import Ollama library
try:
    import ollama
    OLLAMA_AVAILABLE = True
except ImportError:
    OLLAMA_AVAILABLE = False
    st.error("❌ Ollama Python package not installed. Please run: pip install ollama")
    st.stop()

# ============================================================================
# PAGE CONFIGURATION
# ============================================================================
st.set_page_config(
    page_title="IP Threat AI Assistant",
    page_icon="🤖",
    layout="wide",
    initial_sidebar_state="expanded"
)

# ============================================================================
# CUSTOM CSS
# ============================================================================
st.markdown("""
<style>
    .main { background: linear-gradient(135deg, #1e3c72 0%, #2a5298 100%); }
    .chat-container { background-color: rgba(255, 255, 255, 0.95); border-radius: 15px; padding: 20px; margin: 10px 0; box-shadow: 0 4px 6px rgba(0, 0, 0, 0.1); }
    .user-message { background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); color: white; padding: 15px 20px; border-radius: 18px 18px 5px 18px; margin: 10px 0; max-width: 80%; float: right; clear: both; box-shadow: 0 2px 4px rgba(0, 0, 0, 0.1); }
    .ai-message { background: linear-gradient(135deg, #f093fb 0%, #f5576c 100%); color: white; padding: 15px 20px; border-radius: 18px 18px 18px 5px; margin: 10px 0; max-width: 80%; float: left; clear: both; box-shadow: 0 2px 4px rgba(0, 0, 0, 0.1); }
    .system-message { background-color: #f8f9fa; color: #495057; padding: 12px 16px; border-radius: 10px; margin: 10px 0; border-left: 4px solid #6c757d; font-style: italic; }
    .threat-card { background: white; border-radius: 12px; padding: 20px; margin: 15px 0; box-shadow: 0 4px 8px rgba(0, 0, 0, 0.15); border-left: 5px solid #dc3545; }
    .threat-card.safe { border-left-color: #28a745; }
    .threat-card.warning { border-left-color: #ffc107; }
    .threat-card.danger { border-left-color: #dc3545; }
    .badge { display: inline-block; padding: 5px 12px; border-radius: 12px; font-size: 12px; font-weight: bold; margin: 3px; }
    .badge-critical { background-color: #dc3545; color: white; }
    .badge-high { background-color: #fd7e14; color: white; }
    .badge-medium { background-color: #ffc107; color: black; }
    .badge-low { background-color: #28a745; color: white; }
    .badge-clean { background-color: #20c997; color: white; }
    .stTextInput input { border-radius: 20px; border: 2px solid #667eea; padding: 12px 20px; font-size: 16px; }
    .stButton button { border-radius: 20px; padding: 10px 30px; font-weight: bold; background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); color: white; border: none; }
    .stButton button:hover { background: linear-gradient(135deg, #764ba2 0%, #667eea 100%); transform: translateY(-2px); box-shadow: 0 4px 8px rgba(0, 0, 0, 0.2); }
</style>
""", unsafe_allow_html=True)

# ============================================================================
# CONFIGURATION
# ============================================================================
API_URL = "http://localhost:5000"
MODEL_NAME = "llama3.2:3b"

# ============================================================================
# SYSTEM KNOWLEDGE - TEXT-ONLY VERSION (NO NUMBERS)
# ============================================================================
SYSTEM_KNOWLEDGE = """
=== COMPLETE SYSTEM ARCHITECTURE ===

**🎯 DETECTION PIPELINE:**
Our system uses a multi-layered detection approach:
Step 1: Check AbuseIPDB API for real-time threat intelligence
Step 2: Consult our Known Threats Database containing high-risk IPs
Step 3: Check against known VPN and proxy ranges
Step 4: Run Machine Learning analysis using advanced models
Step 5: Combine all intelligence sources for final verdict

**🤖 MACHINE LEARNING MODEL:**
- Model Type: Advanced Gradient Boosting Classifier
- Algorithm: LightGBM (Light Gradient Boosting Machine)
- Training Approach: Highly sensitive configuration designed to catch threats
- Training Data: Industry-standard network attack dataset with augmented malicious samples
- Features Analyzed: Comprehensive network traffic characteristics
- Model Depth: Very deep decision trees for precise pattern recognition
- Learning Approach: Slow and precise training for maximum accuracy
- Class Handling: Automatically balanced for imbalanced threat data

**🔍 ANOMALY DETECTION:**
- Algorithm: Isolation Forest
- Purpose: Detect unusual patterns that don't match known attacks
- Sensitivity: Configured to flag suspicious anomalies
- Coverage: Analyzes all traffic features simultaneously
- Boost: Provides additional threat indication when patterns are unusual

**🎲 HYBRID INTELLIGENCE SCORING:**
Our system combines multiple intelligence sources:
- Primary Analysis: Machine learning prediction
- Secondary Intelligence: AbuseIPDB community reports
- Anomaly Detection: Additional boost for unusual patterns
- Conservative Approach: Disabled aggressive scoring to prevent false positives
- Decision Making: Comprehensive threat threshold evaluation

**📊 THREAT LEVELS:**
We categorize threats into clear severity levels:
- CRITICAL: Extreme danger requiring immediate action
- HIGH: Serious threat requiring blocking and security team notification
- MEDIUM: Moderate concern requiring close monitoring and rate limiting
- LOW: Minor risk requiring continued observation
- CLEAN: No threat detected, normal traffic patterns

**🛡️ AGGRESSIVE MODE:**
- Current Status: DISABLED by default
- Purpose: Adds extra suspicion to unknown IP ranges
- Why Disabled: Prevents false positives on legitimate traffic
- Safe Ranges: Extensive list of known legitimate providers including:
  * Major cloud providers (AWS, Google Cloud, Azure)
  * Content delivery networks
  * DNS service providers
  * Major hosting companies
  * Popular CDN services

**🗄️ KNOWN THREATS DATABASE:**
- High-Risk IPs: Curated collection of verified malicious sources
- Data Sources: Industry threat intelligence including MaxMind
- Custom Additions: User-reported threats from our community
- Processing: Instant blocking without ML analysis required
- Severity: Automatically classified as HIGH risk

**🌐 ABUSEIPDB INTEGRATION:**
- Live Intelligence: Real-time lookups against global abuse database
- Caching: Results stored temporarily to optimize performance
- Report Analysis: Evaluates community abuse reports
- Severity Classification:
  * Extensive Reports: CRITICAL threat level
  * Significant Reports: HIGH threat level
  * Moderate Reports: MEDIUM threat level
  * Few Reports: LOW threat level
  * No Reports: CLEAN status

**📈 NETWORK TRAFFIC FEATURES ANALYZED:**
Our system examines comprehensive network characteristics:

Core Traffic Metrics:
- Destination port and protocol information
- Connection duration and timing
- Packet counts in both directions
- Packet size statistics and variations
- Data transfer rates
- Packet timing patterns
- TCP connection flags
- Header information
- Window sizes
- Transfer patterns
- Connection activity timing

Most Important Indicators:
- Overall connection duration
- Data transfer rates
- Packet flow rates
- Target port identification
- Packet size patterns
- Forward traffic characteristics
- Traffic ratio analysis

**🔄 CONTINUOUS LEARNING:**
- Learning Status: ENABLED
- Data Storage: Persistent storage of analyzed traffic
- Auto-save: Regular batch saving of samples
- User Feedback: Correction system for false positives and negatives
- Model Updates: Periodic retraining with new data
- Data Priority: Recent live traffic weighted more heavily
- Available Features:
  * Submit feedback on incorrect classifications
  * View collection statistics
  * Track system improvements

**⚠️ FALSE POSITIVE PREVENTION:**
Why legitimate services won't be flagged as threats:
- Conservative Mode: Aggressive penalties disabled
- Safe Hosting: Major cloud providers recognized as legitimate
- Clean Reports: Legitimate sites have no abuse history
- Normal Patterns: Standard traffic recognized as benign
- Smart Training: Model trained to distinguish cloud traffic from attacks

**🔧 SYSTEM CAPABILITIES:**
The system provides several analysis endpoints:
- Quick IP lookup for instant threat status
- Detailed IP analysis with comprehensive breakdown
- Domain resolution and analysis
- Direct threat intelligence queries
- User feedback submission
- System statistics and health monitoring
- Data collection tracking

**📝 TYPICAL ANALYSIS SCENARIOS:**

Scenario: Checking a Well-Known DNS Server
- Threat Intelligence Check → No abuse reports found
- Known Threats Database → Not listed
- VPN Detection → Not a VPN range
- Traffic Analysis → Generate or use default patterns
- ML Prediction → Classified as benign
- Anomaly Detection → No unusual patterns
- Aggressive Boost → Skipped (in safe range)
- Final Assessment → CLEAN status
- Recommendation → Continue normal monitoring

Scenario: Detecting a Known Malicious IP
- Threat Intelligence Check → Extensive abuse reports
- Known Threats Database → May be listed
- Traffic Analysis → Generate patterns
- ML Prediction → Strong threat indicators
- Anomaly Detection → Unusual patterns detected
- Combined Assessment → Multiple threat signals
- Final Classification → CRITICAL threat
- Recommendation → Immediate blocking required

**🎓 MODEL TRAINING APPROACH:**
- Dataset: Industry-standard network attack dataset
- Augmentation: Extensive synthetic malicious samples
- Data Split: Proper training, validation, and testing separation
- Attack Types: DDoS, port scans, spam, exploits, and more
- Balance Strategy: Automatic handling of imbalanced classes
- Validation: Multiple performance metrics
- Model Files: Complete model suite including scalers and metadata

**💡 DETECTION PHILOSOPHY:**
Our system prioritizes:
- Accuracy over speed (comprehensive analysis)
- Multiple validation layers (defense in depth)
- Community intelligence (global threat sharing)
- Continuous improvement (learning from mistakes)
- Conservative classification (avoid false alarms)
- Transparent reasoning (explainable decisions)
"""

# ============================================================================
# SESSION STATE
# ============================================================================
if 'chat_history' not in st.session_state:
    st.session_state.chat_history = []
if 'analysis_results' not in st.session_state:
    st.session_state.analysis_results = {}
if 'conversation_context' not in st.session_state:
    st.session_state.conversation_context = []
if 'input_key' not in st.session_state:
    st.session_state.input_key = 0
if 'system_stats' not in st.session_state:
    st.session_state.system_stats = {}

# ============================================================================
# HELPER FUNCTIONS
# ============================================================================

def check_ollama_status():
    """Check if Ollama is running"""
    try:
        models = ollama.list()
        model_names = [m['name'] for m in models.get('models', [])]
        if MODEL_NAME in model_names or MODEL_NAME.split(':')[0] in [m.split(':')[0] for m in model_names]:
            return True, "✅ Connected"
        else:
            return False, f"⚠️ Model not found"
    except Exception as e:
        return False, f"❌ Ollama not running"

def check_api_status():
    """Check API and get system stats"""
    try:
        response = requests.get(f"{API_URL}/health", timeout=3)
        if response.status_code == 200:
            health = response.json()
            
            # Get additional stats
            try:
                stats_resp = requests.get(f"{API_URL}/api/stats", timeout=3)
                collection_resp = requests.get(f"{API_URL}/api/collection-stats", timeout=3)
                
                if stats_resp.status_code == 200:
                    st.session_state.system_stats = stats_resp.json()
                
                if collection_resp.status_code == 200:
                    collection_data = collection_resp.json().get('stats', {})
                    st.session_state.system_stats['collection'] = collection_data
            except:
                pass
            
            return True, "✅ Connected", health
        return False, f"⚠️ Connection issue", None
    except Exception as e:
        return False, "❌ API not running", None

def extract_ip_from_text(text):
    """Extract IP addresses from text"""
    ip_pattern = r'\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b'
    return re.findall(ip_pattern, text)

def analyze_ip_with_api(ip_address):
    """Analyze IP using Flask API"""
    try:
        response = requests.post(
            f"{API_URL}/api/analyze-ip",
            json={"src_ip": ip_address},
            timeout=10
        )
        
        if response.status_code == 200:
            return response.json()
        else:
            return None
    except Exception as e:
        st.error(f"API Error: {e}")
        return None

def submit_feedback(ip_address, is_malicious):
    """Submit user feedback to API"""
    try:
        response = requests.post(
            f"{API_URL}/api/feedback",
            json={
                "src_ip": ip_address,
                "is_malicious": is_malicious
            },
            timeout=5
        )
        return response.status_code == 200
    except:
        return False

def get_report_level_description(count):
    """Convert report count to qualitative description"""
    if count >= 50:
        return "EXTENSIVE", "#dc3545"
    elif count >= 20:
        return "SIGNIFICANT", "#fd7e14"
    elif count >= 10:
        return "MODERATE", "#ffc107"
    elif count > 0:
        return "SOME", "#28a745"
    else:
        return "NONE", "#6c757d"

def get_ml_assessment_text(ml_score):
    """Convert ML score to qualitative description"""
    if ml_score >= 0.8:
        return "LightGBM identified CRITICAL threat patterns in the traffic"
    elif ml_score >= 0.65:
        return "LightGBM detected HIGH-risk traffic characteristics"
    elif ml_score >= 0.5:
        return "LightGBM found MEDIUM threat indicators"
    else:
        return "LightGBM classified as BENIGN traffic"

def query_llama_model(user_message, conversation_history, analysis_context=""):
    """Query Ollama with complete system knowledge and analysis context"""
    try:
        system_prompt = f"""You are an expert cybersecurity AI assistant with COMPLETE knowledge of this IP threat detection system.

{SYSTEM_KNOWLEDGE}

YOUR EXPERTISE:
- Explain EXACTLY how this system works using qualitative descriptions
- Discuss the detection pipeline and methodology
- Explain the machine learning approach without numerical details
- Clarify threat classification levels
- Discuss the data collection and learning process

WHEN ANSWERING QUESTIONS:
1. About the model → Describe the training approach and methodology
2. About detection → Explain the multi-layered pipeline
3. About features → Mention traffic characteristics analyzed
4. About thresholds → Explain threat levels qualitatively
5. About false positives → Explain safe ranges and conservative approach
6. About data collection → Explain continuous learning and feedback

ANALYSIS INTERPRETATION:
When IP analysis results are provided:
- Explain WHY the IP received that classification
- Reference which detection method identified it
- Interpret the threat level meaningfully
- Explain recommended actions
- Connect to actual system capabilities

CRITICAL RULES:
- Use ONLY qualitative descriptions (CRITICAL/HIGH/MEDIUM/LOW/CLEAN)
- Never mention specific numerical scores, percentages, or metrics
- Be specific about OUR system (not generic systems)
- Provide actionable security advice in plain language
- Explain technical concepts clearly without numbers

{analysis_context}
"""

        messages = [{"role": "system", "content": system_prompt}]
        
        # Add history (last 10 messages for context)
        for msg in conversation_history[-10:]:
            messages.append({
                "role": msg.get('role', 'user'),
                "content": msg.get('content', '')
            })
        
        # Add current message
        messages.append({
            "role": "user",
            "content": user_message
        })
        
        # Query Ollama
        response = ollama.chat(
            model=MODEL_NAME,
            messages=messages,
            options={
                "temperature": 0.7,
                "top_p": 0.9,
                "num_predict": 800,
            }
        )
        
        return response['message']['content']
        
    except Exception as e:
        st.error(f"Ollama Error: {e}")
        return "I'm having trouble connecting to the AI model. Please ensure Ollama is running."

def get_threat_class(threat_level):
    """Get CSS class for threat level"""
    threat_map = {
        'CRITICAL': 'danger',
        'HIGH': 'danger',
        'MEDIUM': 'warning',
        'LOW': 'warning',
        'CLEAN': 'safe'
    }
    return threat_map.get(threat_level, 'warning')

def get_badge_class(threat_level):
    """Get badge CSS class"""
    badge_map = {
        'CRITICAL': 'badge-critical',
        'HIGH': 'badge-high',
        'MEDIUM': 'badge-medium',
        'LOW': 'badge-low',
        'CLEAN': 'badge-clean'
    }
    return badge_map.get(threat_level, 'badge-medium')

def display_threat_analysis(result):
    """Display threat analysis results with qualitative descriptions only"""
    ip = result.get('ip', 'Unknown')
    threat_level = result.get('threat_level', 'UNKNOWN')
    is_threat = result.get('is_threat', False)
    
    threat_class = get_threat_class(threat_level)
    badge_class = get_badge_class(threat_level)
    
    status_emoji = "🚨" if is_threat else "✅"
    status_text = "THREAT DETECTED" if is_threat else "CLEAN"
    
    html = f"""
    <div class="threat-card {threat_class}">
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 15px;">
            <h3 style="margin: 0; color: #2c3e50;">{status_emoji} IP Analysis: {ip}</h3>
            <span class="badge {badge_class}">{threat_level}</span>
        </div>
        
        <div style="background: #f8f9fa; padding: 15px; border-radius: 8px; margin-bottom: 10px;">
            <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 15px;">
                <div>
                    <div style="color: #6c757d; font-size: 12px; margin-bottom: 5px;">STATUS</div>
                    <div style="font-weight: bold; color: {'#dc3545' if is_threat else '#28a745'};">{status_text}</div>
                </div>
                <div>
                    <div style="color: #6c757d; font-size: 12px; margin-bottom: 5px;">THREAT LEVEL</div>
                    <div style="font-weight: bold; color: #2c3e50;">{threat_level}</div>
                </div>
    """
    
    # Detection method
    method = result.get('detection_method', 'Unknown')
    html += f"""
                <div>
                    <div style="color: #6c757d; font-size: 12px; margin-bottom: 5px;">DETECTION METHOD</div>
                    <div style="font-weight: bold; color: #6c757d; font-size: 11px;">{method}</div>
                </div>
    """
    
    # AbuseIPDB
    if result.get('abuseipdb'):
        abuse = result['abuseipdb']
        reports = abuse.get('total_reports', 0)
        report_text, report_color = get_report_level_description(reports)
        
        html += f"""
                <div>
                    <div style="color: #6c757d; font-size: 12px; margin-bottom: 5px;">ABUSE REPORTS</div>
                    <div style="font-weight: bold; color: {report_color};">{report_text}</div>
                </div>
        """
    
    html += """
            </div>
        </div>
    """
    
    # Additional Context
    context_items = []
    
    if result.get('abuseipdb'):
        abuse = result['abuseipdb']
        if abuse.get('country_code'):
            context_items.append(f"🌍 Origin: {abuse.get('country_code')} ({abuse.get('isp', 'Unknown ISP')})")
        if abuse.get('is_tor'):
            context_items.append(f"🔐 TOR Exit Node detected")
        if abuse.get('is_whitelisted'):
            context_items.append(f"✓ On trusted whitelist")
    
    if context_items:
        html += """
        <div style="margin-top: 10px; padding: 10px; background: #e9ecef; border-radius: 6px;">
        """
        for item in context_items:
            html += f"<div style='margin: 3px 0; color: #495057; font-size: 13px;'>{item}</div>"
        html += "</div>"
    
    # Recommendations
    recommendations = result.get('recommendations', [])
    if recommendations:
        html += """
        <div style="margin-top: 15px;">
            <h4 style="color: #2c3e50; margin-bottom: 10px;">🛡️ Recommendations:</h4>
            <ul style="margin: 0; padding-left: 20px;">
        """
        for rec in recommendations[:3]:
            html += f"<li style='margin: 5px 0; color: #495057;'>{rec}</li>"
        html += "</ul></div>"
    
    html += "</div>"
    
    st.markdown(html, unsafe_allow_html=True)
    
    # Feedback buttons
    col1, col2, col3 = st.columns([1, 1, 3])
    with col1:
        if st.button("✅ Correct", key=f"correct_{ip}"):
            if submit_feedback(ip, is_threat):
                st.success("Feedback recorded!")
    with col2:
        if st.button("❌ Wrong", key=f"wrong_{ip}"):
            if submit_feedback(ip, not is_threat):
                st.success("Feedback recorded!")

def process_user_query(user_message):
    """Process user query with detailed API integration using text descriptions only"""
    ips = extract_ip_from_text(user_message)
    
    analysis_context = ""
    analysis_results = []
    
    if ips:
        analysis_context += "\n\n=== 🔍 REAL-TIME ANALYSIS RESULTS ===\n"
        
        for ip in ips[:3]:
            result = analyze_ip_with_api(ip)
            if result:
                analysis_results.append(result)
                
                analysis_context += f"\n{'='*60}\n"
                analysis_context += f"📍 IP ADDRESS: {ip}\n"
                analysis_context += f"{'='*60}\n\n"
                
                # Detection Result
                threat_level = result.get('threat_level', 'UNKNOWN')
                is_threat = result.get('is_threat', False)
                analysis_context += f"🎯 VERDICT: {'⚠️ THREAT DETECTED' if is_threat else '✅ BENIGN'}\n"
                analysis_context += f"📊 Threat Classification: {threat_level}\n"
                analysis_context += f"🔍 Detection Method: {result.get('detection_method', 'Unknown')}\n\n"
                
                # ML Assessment (qualitative only)
                if result.get('ml_prediction') is not None:
                    ml_score = result['ml_prediction']
                    analysis_context += f"🤖 Machine Learning Assessment:\n"
                    analysis_context += f"   - {get_ml_assessment_text(ml_score)}\n"
                
                # Anomaly Detection
                if result.get('is_anomaly'):
                    analysis_context += f"⚡ Anomaly Detection: Detected UNUSUAL pattern (additional threat indicator)\n"
                else:
                    analysis_context += f"✓ Anomaly Detection: No anomalies detected\n"
                
                analysis_context += "\n"
                
                # AbuseIPDB Intelligence
                if result.get('abuseipdb'):
                    abuse = result['abuseipdb']
                    reports = abuse.get('total_reports', 0)
                    report_level, _ = get_report_level_description(reports)
                    
                    analysis_context += f"🌐 Global Threat Intelligence (AbuseIPDB):\n"
                    analysis_context += f"   - Community Reports: {report_level}\n"
                    
                    if abuse.get('country_code'):
                        analysis_context += f"   - Origin Country: {abuse.get('country_code')}\n"
                        analysis_context += f"   - Service Provider: {abuse.get('isp', 'Unknown')}\n"
                    
                    if abuse.get('is_tor'):
                        analysis_context += f"   - ⚠️ TOR Exit Node identified\n"
                    
                    if abuse.get('is_whitelisted'):
                        analysis_context += f"   - ✓ Listed on trusted whitelist\n"
                    
                    analysis_context += "\n"
                
                # Known Threats Database
                if result.get('threat_type') == 'High-Risk IP (Anonymous Proxy/VPN)':
                    analysis_context += f"🚫 Known Threats Database:\n"
                    analysis_context += f"   - IP found in curated high-risk database\n"
                    analysis_context += f"   - Classification: {result.get('description', 'Malicious source')}\n\n"
                
                # Traffic Analysis
                if result.get('traffic_analysis'):
                    traffic = result['traffic_analysis']
                    analysis_context += f"📈 Network Traffic Patterns:\n"
                    if traffic.get('packet_count'):
                        packet_desc = "Many packets" if traffic['packet_count'] > 100 else "Few packets"
                        analysis_context += f"   - Packet Volume: {packet_desc}\n"
                    if traffic.get('duration'):
                        duration = traffic['duration']
                        duration_desc = "Long duration" if duration > 60 else "Short duration" if duration < 10 else "Normal duration"
                        analysis_context += f"   - Connection Duration: {duration_desc}\n"
                    if traffic.get('dst_port'):
                        analysis_context += f"   - Target Port: {traffic['dst_port']}\n"
                    analysis_context += "\n"
                
                # Security Recommendations
                if result.get('recommendations'):
                    analysis_context += f"🛡️ Security Recommendations:\n"
                    for i, rec in enumerate(result['recommendations'][:3], 1):
                        analysis_context += f"   {i}. {rec}\n"
                    analysis_context += "\n"
                
                # Detection Reasoning
                analysis_context += f"💡 Detection Reasoning:\n"
                
                if result.get('detection_method') == 'Known Threat Database':
                    analysis_context += f"   - IP matched our curated database of known malicious sources\n"
                    analysis_context += f"   - Instant classification without ML analysis needed\n"
                elif result.get('detection_method') == 'VPN Range Detection':
                    analysis_context += f"   - IP belongs to known VPN or proxy range\n"
                    analysis_context += f"   - Requires monitoring but not automatically malicious\n"
                else:
                    analysis_context += f"   - Advanced ML model analyzed comprehensive traffic features\n"
                    analysis_context += f"   - Anomaly detection checked for unusual patterns\n"
                    if result.get('abuseipdb'):
                        analysis_context += f"   - Global threat intelligence consulted\n"
                    analysis_context += f"   - Combined analysis: {'Above' if is_threat else 'Below'} threat threshold\n"
                
                analysis_context += f"\n{'='*60}\n"
    
    # Handle general questions
    if not ips:
        lower_msg = user_message.lower()
        
        if any(word in lower_msg for word in ['model', 'ml', 'algorithm', 'train', 'lightgbm']):
            analysis_context += "\n[User asking about ML model - describe methodology without numbers]\n"
        
        if any(word in lower_msg for word in ['feature', 'analyze', 'check', 'detect']):
            analysis_context += "\n[User asking about detection - explain pipeline and features]\n"
        
        if any(word in lower_msg for word in ['aggressive', 'false positive', 'safe']):
            analysis_context += "\n[User asking about aggressive mode - explain conservative approach]\n"
        
        if any(word in lower_msg for word in ['threat level', 'score', 'threshold']):
            analysis_context += "\n[User asking about classification - explain levels qualitatively]\n"
        
        if any(word in lower_msg for word in ['data', 'collect', 'learn', 'feedback']):
            analysis_context += "\n[User asking about learning - explain continuous improvement]\n"
    
    # Query AI
    ai_response = query_llama_model(user_message, st.session_state.conversation_context, analysis_context)
    
    return ai_response, analysis_results

# ============================================================================
# SIDEBAR
# ============================================================================
with st.sidebar:
    st.title("🤖 AI Assistant")
    st.divider()
    
    # System Status
    st.subheader("📊 System Status")
    
    api_status, api_msg, health_data = check_api_status()
    
    st.markdown(f"**Detection API:** {api_msg}")
    
    if health_data:
        st.caption(f"Models: {'Loaded' if health_data.get('models_loaded') else 'Not Loaded'}")
        st.caption(f"Mode: {'Aggressive' if health_data.get('aggressive_mode') else 'Conservative'}")
        st.caption(f"Learning: {'Active' if health_data.get('data_collection_enabled') else 'Inactive'}")
    
    st.divider()
    
    # System Stats (text only)
    if st.session_state.system_stats:
        st.subheader("📈 Activity")
        stats = st.session_state.system_stats
        
        total = stats.get('total_analyzed', 0)
        threats = stats.get('threats_detected', 0)
        
        if total > 0:
            activity_level = "High" if total > 100 else "Moderate" if total > 20 else "Low"
            st.caption(f"Activity Level: {activity_level}")
            st.caption(f"IPs Analyzed: Many" if total > 50 else "IPs Analyzed: Some")
            st.caption(f"Threats Found: {'Multiple' if threats > 5 else 'Few' if threats > 0 else 'None'}")
        
        if 'collection' in stats:
            coll = stats['collection']
            samples = coll.get('total_samples_saved', 0)
            if samples > 0:
                st.caption(f"Learning Data: {'Extensive' if samples > 100 else 'Growing'}")
    
    st.divider()
    
    # Quick Actions
    st.subheader("⚡ Quick Actions")
    
    if st.button("🔄 Refresh", use_container_width=True):
        st.rerun()
    
    if st.button("🗑️ Clear Chat", use_container_width=True):
        st.session_state.chat_history = []
        st.session_state.conversation_context = []
        st.session_state.analysis_results = {}
        st.rerun()
    
    st.divider()
    
    # Example Queries
    st.subheader("💡 Examples")
    examples = [
        "Analyze 8.8.8.8",
        "How does detection work?",
        "What is aggressive mode?",
        "Check 192.168.1.1",
        "Explain threat levels",
        "How does learning work?"
    ]
    
    for ex in examples:
        if st.button(f"💬 {ex}", key=f"ex_{ex}", use_container_width=True):
            st.session_state.chat_history.append({
                "role": "user",
                "content": ex,
                "timestamp": datetime.now().isoformat()
            })
            st.session_state.input_key += 1
            st.rerun()

# ============================================================================
# MAIN CHAT INTERFACE
# ============================================================================

st.title("🛡️ IP Threat Detection AI Assistant")


# Show system readiness
if api_status:
    st.success("✅ Connected to Live Threat Detection System | Models Active | Learning Enabled")
else:
    st.warning("⚠️ Detection API is offline. Start it with: `python app.py`")

# Display chat history
for message in st.session_state.chat_history:
    role = message["role"]
    content = message["content"]
    
    if role == "user":
        st.markdown(f"""
        <div class="user-message">
            👤 <strong>You</strong><br>{content}
        </div>
        <div style="clear: both;"></div>
        """, unsafe_allow_html=True)
    
    elif role == "assistant":
        st.markdown(f"""
        <div class="ai-message">
            🤖 <strong>AI Assistant</strong><br>{content}
        </div>
        <div style="clear: both;"></div>
        """, unsafe_allow_html=True)
        
        # Display analysis results
        msg_id = message.get("timestamp")
        if msg_id in st.session_state.analysis_results:
            for result in st.session_state.analysis_results[msg_id]:
                display_threat_analysis(result)

# Chat input
st.markdown("<br>", unsafe_allow_html=True)

col1, col2 = st.columns([6, 1])

with col1:
    user_input = st.text_input(
        "Ask me anything...",
        key=f"input_{st.session_state.input_key}",
        placeholder="e.g., 'Analyze 8.8.8.8' or 'How does the system work?'",
        label_visibility="collapsed"
    )

with col2:
    send_button = st.button("📤 Send", use_container_width=True)

# Process message
if (send_button or user_input) and user_input:
    timestamp = datetime.now().isoformat()
    
    # Add user message
    st.session_state.chat_history.append({
        "role": "user",
        "content": user_input,
        "timestamp": timestamp
    })
    
    st.session_state.conversation_context.append({
        "role": "user",
        "content": user_input
    })
    
    # Process query
    with st.spinner("🤖 Analyzing..."):
        ai_response, analysis_results = process_user_query(user_input)
        
        if analysis_results:
            st.session_state.analysis_results[timestamp] = analysis_results
        
        # Add AI response
        st.session_state.chat_history.append({
            "role": "assistant",
            "content": ai_response,
            "timestamp": timestamp
        })
        
        st.session_state.conversation_context.append({
            "role": "assistant",
            "content": ai_response
        })
    
    st.session_state.input_key += 1
    st.rerun()

# Footer
st.markdown("<br><br>", unsafe_allow_html=True)
st.markdown("""
<div style="text-align: center; color: white; padding: 20px;">
    <small>
        🛡️ IP Threat Detection AI
</div>
""", unsafe_allow_html=True)
