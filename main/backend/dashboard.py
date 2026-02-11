"""
dashboard.py - Real-time IP Threat Detection Dashboard with Streamlit
Run: streamlit run dashboard.py
Install: pip install streamlit plotly
"""
import streamlit as st
import requests
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
from datetime import datetime, timedelta
import time
import json

# Page configuration
st.set_page_config(
    page_title="IP Threat Detection Dashboard",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Custom CSS
st.markdown("""
<style>
    .main {
        background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
    }
    .stMetric {
        background-color: white;
        padding: 20px;
        border-radius: 10px;
        box-shadow: 0 4px 6px rgba(0,0,0,0.1);
    }
    .threat-critical {
        background-color: #ff4444;
        color: white;
        padding: 10px;
        border-radius: 5px;
        font-weight: bold;
    }
    .threat-high {
        background-color: #ff8800;
        color: white;
        padding: 10px;
        border-radius: 5px;
        font-weight: bold;
    }
    .threat-medium {
        background-color: #ffbb33;
        color: white;
        padding: 10px;
        border-radius: 5px;
        font-weight: bold;
    }
    .threat-low {
        background-color: #00C851;
        color: white;
        padding: 10px;
        border-radius: 5px;
        font-weight: bold;
    }
</style>
""", unsafe_allow_html=True)

try:
    API_URL = st.secrets["API_URL"]
except (FileNotFoundError, KeyError):
    API_URL = "http://localhost:5000"

# Initialize session state
if 'refresh_count' not in st.session_state:
    st.session_state.refresh_count = 0
if 'analysis_history' not in st.session_state:
    st.session_state.analysis_history = []

def fetch_api_stats():
    """Fetch statistics from API"""
    try:
        response = requests.get(f'{API_URL}/api/stats', timeout=5)
        if response.status_code == 200:
            return response.json()
    except Exception as e:
        st.error(f"Failed to connect to API: {e}")
    return None

def fetch_threat_feed():
    """Fetch recent threats from API"""
    try:
        response = requests.get(f'{API_URL}/api/threat-feed', timeout=5)
        if response.status_code == 200:
            return response.json()
    except:
        pass
    return None

def analyze_target(target):
    """Analyze IP or domain"""
    try:
        import re
        ip_pattern = r'^(\d{1,3}\.){3}\d{1,3}$'
        is_ip = re.match(ip_pattern, target)
        
        endpoint = '/api/analyze-ip' if is_ip else '/api/analyze-domain'
        payload = {'ip': target} if is_ip else {'domain': target}
        
        response = requests.post(f'{API_URL}{endpoint}', json=payload, timeout=10)
        
        if response.status_code == 200:
            result = response.json()
            st.session_state.analysis_history.insert(0, result)
            if len(st.session_state.analysis_history) > 50:
                st.session_state.analysis_history.pop()
            return result
        else:
            return None
    except Exception as e:
        st.error(f"Analysis failed: {e}")
        return None

# ============================================================================
# HEADER
# ============================================================================
st.title("🛡️ IP Threat Detection Dashboard")
st.markdown("### Real-time Network Security Monitoring with VPN & Anomaly Detection")

# ============================================================================
# SIDEBAR
# ============================================================================
with st.sidebar:
    st.header("⚙️ Control Panel")
    
    # Manual Analysis Section
    st.subheader("🔍 Manual Analysis")
    target = st.text_input("Enter IP or Domain:", placeholder="192.168.1.1 or example.com")
    
    if st.button("🚀 Analyze", use_container_width=True):
        if target:
            with st.spinner("Analyzing..."):
                result = analyze_target(target)
                if result:
                    st.success("Analysis complete!")
        else:
            st.warning("Please enter an IP or domain")
    
    st.divider()
    
    # Settings
    st.subheader("⚙️ Settings")
    auto_refresh = st.checkbox("Auto-refresh (5s)", value=True)
    show_vpn_only = st.checkbox("Show VPN threats only", value=False)
    show_anomalies = st.checkbox("Show anomalies only", value=False)
    
    st.divider()
    
    # API Status
    st.subheader("📡 API Status")
    try:
        health = requests.get(f'{API_URL}/health', timeout=3)
        if health.status_code == 200:
            st.success("🟢 API Online")
        else:
            st.error("🔴 API Error")
    except:
        st.error("🔴 API Offline")
    
    st.caption(f"API: {API_URL}")
    
    if st.button("🔄 Force Refresh", use_container_width=True):
        st.rerun()

# ============================================================================
# MAIN DASHBOARD
# ============================================================================

# Fetch data
stats = fetch_api_stats()
threats = fetch_threat_feed()


st.markdown("""
    <style>
        .metric-container {
            background-color: #f0f8ff;  /* Light blue background */
            padding: 1rem;
            border-radius: 0.5rem;
            text-align: center;
            box-shadow: 0 0 5px rgba(0, 0, 0, 0.1);
        }
        .metric-label {
            font-weight: bold;
            color: #333;
        }
        .metric-value {
            font-size: 1.5rem;
            color: #000;
        }
    </style>
""", unsafe_allow_html=True)


if stats:
    # Statistics Cards
    col1, col2, col3, col4 = st.columns(4)
    
    with col1:
        st.markdown("""
            <div class="metric-container">
                <div class="metric-label">📊 IPs Analyzed</div>
                <div class="metric-value">{}</div>
            </div>
        """.format(stats.get('total_analyzed', 0)), unsafe_allow_html=True)
    
    with col2:
        st.markdown("""
            <div class="metric-container">
                <div class="metric-label">⚠️ Threats Detected</div>
                <div class="metric-value">{}</div>
            </div>
        """.format(stats.get('threats_detected', 0)), unsafe_allow_html=True)
    
    with col3:
        st.markdown("""
            <div class="metric-container">
                <div class="metric-label">🔒 VPNs Detected</div>
                <div class="metric-value">{}</div>
            </div>
        """.format(stats.get('vpns_detected', 0)), unsafe_allow_html=True)
    
    with col4:
        st.markdown("""
            <div class="metric-container">
                <div class="metric-label">⚡ Anomalies Found</div>
                <div class="metric-value">{}</div>
            </div>
        """.format(stats.get('anomalies_found', 0)), unsafe_allow_html=True)
    
    st.divider()
    
    # Threat Feed
    if threats and 'threats' in threats:
        threat_list = threats['threats']
        
        # Apply filters
        if show_vpn_only:
            threat_list = [t for t in threat_list if t.get('vpn_detected')]
        if show_anomalies:
            threat_list = [t for t in threat_list if t.get('is_anomaly')]
        
        # Create tabs
        tab1, tab2, tab3, tab4 = st.tabs(["📋 Threat List", "📊 Analytics", "🗺️ Geo Map", "📈 Timeline"])
        
        # TAB 1: Threat List
        with tab1:
            st.subheader("Active Threats")
            
            if threat_list:
                for threat in threat_list[:20]:
                    threat_level = threat.get('threat_level', 'LOW')
                    threat_score = threat.get('threat_score', 0)
                    ip = threat.get('ip', 'Unknown')
                    vpn = threat.get('vpn_detected', False)
                    anomaly = threat.get('is_anomaly', False)
                    
                    # Color based on threat level
                    color_map = {
                        'CRITICAL': '🔴',
                        'HIGH': '🟠',
                        'MEDIUM': '🟡',
                        'LOW': '🟢'
                    }
                    
                    with st.container():
                        col1, col2, col3 = st.columns([2, 1, 1])
                        
                        with col1:
                            st.markdown(f"### {color_map.get(threat_level, '⚪')} {ip}")
                            badges = []
                            if vpn:
                                badges.append("🔒 VPN")
                            if anomaly:
                                badges.append("⚡ ANOMALY")
                            if badges:
                                st.caption(" • ".join(badges))
                        
                        with col2:
                            st.metric("Threat Score", f"{threat_score*100:.1f}%")
                        
                        with col3:
                            st.metric("Level", threat_level)
                        
                        # Expandable details
                        with st.expander("📄 View Details"):
                            col_a, col_b = st.columns(2)
                            
                            with col_a:
                                st.write("**Detection Info:**")
                                st.write(f"- Method: {threat.get('detection_method', 'N/A')}")
                                st.write(f"- Confidence: {threat.get('confidence', 0)*100:.1f}%")
                                st.write(f"- Timestamp: {threat.get('timestamp', 'N/A')[:19]}")
                            
                            with col_b:
                                if threat.get('geolocation'):
                                    geo = threat['geolocation']
                                    st.write("**Geolocation:**")
                                    st.write(f"- Country: {geo.get('country', 'Unknown')}")
                                    st.write(f"- City: {geo.get('city', 'Unknown')}")
                                    st.write(f"- Org: {geo.get('org', 'Unknown')}")
                        
                        st.divider()
            else:
                st.success("✅ No threats detected")
        
        # TAB 2: Analytics
        with tab2:
            st.subheader("Threat Analytics")
            
            col1, col2 = st.columns(2)
            
            with col1:
                # Threat level distribution
                threat_levels = {'LOW': 0, 'MEDIUM': 0, 'HIGH': 0, 'CRITICAL': 0}
                for threat in threat_list:
                    level = threat.get('threat_level', 'LOW')
                    threat_levels[level] += 1
                
                fig_levels = go.Figure(data=[go.Pie(
                    labels=list(threat_levels.keys()),
                    values=list(threat_levels.values()),
                    hole=.4,
                    marker_colors=['#00C851', '#ffbb33', '#ff8800', '#ff4444']
                )])
                fig_levels.update_layout(
                    title="Threats by Level",
                    height=400
                )
                st.plotly_chart(fig_levels, use_container_width=True)
            
            with col2:
                # Detection methods
                methods = {'supervised': 0, 'anomaly': 0}
                for threat in threat_list:
                    method = threat.get('detection_method', 'supervised')
                    methods[method] += 1
                
                fig_methods = go.Figure(data=[go.Bar(
                    x=list(methods.keys()),
                    y=list(methods.values()),
                    marker_color=['#667eea', '#764ba2']
                )])
                fig_methods.update_layout(
                    title="Detection Methods",
                    height=400,
                    xaxis_title="Method",
                    yaxis_title="Count"
                )
                st.plotly_chart(fig_methods, use_container_width=True)
            
            # Threat score distribution
            threat_scores = [t.get('threat_score', 0) for t in threat_list]
            if threat_scores:
                fig_dist = go.Figure(data=[go.Histogram(
                    x=threat_scores,
                    nbinsx=20,
                    marker_color='#667eea'
                )])
                fig_dist.update_layout(
                    title="Threat Score Distribution",
                    xaxis_title="Threat Score",
                    yaxis_title="Frequency",
                    height=400
                )
                st.plotly_chart(fig_dist, use_container_width=True)
        
        # TAB 3: Geo Map
        with tab3:
            st.subheader("Geographic Distribution")
            
            geo_data = []
            for threat in threat_list:
                if threat.get('geolocation'):
                    geo = threat['geolocation']
                    geo_data.append({
                        'ip': threat.get('ip'),
                        'country': geo.get('country', 'Unknown'),
                        'city': geo.get('city', 'Unknown'),
                        'threat_score': threat.get('threat_score', 0),
                        'threat_level': threat.get('threat_level', 'LOW')
                    })
            
            if geo_data:
                df_geo = pd.DataFrame(geo_data)
                
                # Country distribution
                country_counts = df_geo['country'].value_counts().head(10)
                fig_geo = go.Figure(data=[go.Bar(
                    x=country_counts.values,
                    y=country_counts.index,
                    orientation='h',
                    marker_color='#764ba2'
                )])
                fig_geo.update_layout(
                    title="Top 10 Countries by Threat Count",
                    xaxis_title="Count",
                    yaxis_title="Country",
                    height=500
                )
                st.plotly_chart(fig_geo, use_container_width=True)
                
                # Data table
                st.dataframe(df_geo, use_container_width=True, height=400)
            else:
                st.info("No geolocation data available")
        
        # TAB 4: Timeline
        with tab4:
            st.subheader("Threat Timeline (Last 24 Hours)")
            
            # Create hourly timeline
            current_time = datetime.now()
            timeline_data = []
            
            for i in range(24):
                hour = current_time - timedelta(hours=i)
                hour_str = hour.strftime('%H:00')
                
                count = 0
                for threat in threat_list:
                    try:
                        threat_time = datetime.fromisoformat(threat.get('timestamp', '').replace('Z', ''))
                        if hour - timedelta(hours=1) <= threat_time < hour:
                            count += 1
                    except:
                        pass
                
                timeline_data.append({
                    'hour': hour_str,
                    'count': count
                })
            
            timeline_data.reverse()
            df_timeline = pd.DataFrame(timeline_data)
            
            fig_timeline = go.Figure(data=[go.Scatter(
                x=df_timeline['hour'],
                y=df_timeline['count'],
                mode='lines+markers',
                line=dict(color='#667eea', width=3),
                marker=dict(size=8),
                fill='tozeroy'
            )])
            fig_timeline.update_layout(
                title="Threats Detected Over Time",
                xaxis_title="Time (Hour)",
                yaxis_title="Threat Count",
                height=400
            )
            st.plotly_chart(fig_timeline, use_container_width=True)

else:
    st.error("❌ Unable to fetch data from API. Make sure the API server is running.")
    st.info("Start the API with: `python app.py`")

# Analysis History
if st.session_state.analysis_history:
    st.divider()
    st.subheader("📜 Recent Manual Analysis")
    
    for idx, result in enumerate(st.session_state.analysis_history[:5]):
        with st.expander(f"#{idx+1} - {result.get('ip', 'Unknown')} - {result.get('threat_level', 'N/A')}"):
            col1, col2, col3 = st.columns(3)
            with col1:
                st.metric("Threat Score", f"{result.get('threat_score', 0)*100:.1f}%")
            with col2:
                st.metric("Level", result.get('threat_level', 'N/A'))
            with col3:
                vpn_status = "✅ Detected" if result.get('vpn_detected') else "❌ Not Detected"
                st.metric("VPN", vpn_status)

# Auto-refresh
if auto_refresh:
    st.session_state.refresh_count += 1
    st.caption(f"Last refresh: {datetime.now().strftime('%H:%M:%S')} | Refresh #{st.session_state.refresh_count}")
    time.sleep(5)
    st.rerun()