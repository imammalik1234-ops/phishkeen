import streamlit as st
import joblib

# ============================================================================
# PAGE CONFIGURATION
# ============================================================================
st.set_page_config(
    page_title="PhishKeen | Email Security",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="collapsed"
)

# ============================================================================
# CUSTOM STYLING
# ============================================================================
st.markdown("""
<style>
    /* Overall theme */
    :root {
        --primary-color: #00D4FF;
        --success-color: #00FF88;
        --danger-color: #FF3D3D;
        --bg-dark: #0F1419;
        --bg-darker: #0A0E13;
        --card-bg: #1A1F2E;
        --border-color: #2A3142;
        --text-primary: #E8EAED;
        --text-secondary: #A8AEBC;
    }
    
    /* Main container */
    .main {
        background-color: var(--bg-dark);
        color: var(--text-primary);
    }
    
    /* Header styling */
    .header-container {
        background: linear-gradient(135deg, #0F1419 0%, #1A1F2E 100%);
        padding: 2.5rem 1rem;
        border-bottom: 2px solid var(--border-color);
        margin-bottom: 2.5rem;
        text-align: center;
    }
    
    .header-title {
        font-size: 2.8rem;
        font-weight: 700;
        color: var(--primary-color);
        margin: 0;
        letter-spacing: 0.5px;
        text-shadow: 0 2px 10px rgba(0, 212, 255, 0.1);
    }
    
    .header-subtitle {
        font-size: 1rem;
        color: var(--text-secondary);
        margin-top: 0.5rem;
        font-weight: 300;
        letter-spacing: 0.3px;
    }
    
    /* Input section */
    .input-section {
        background-color: var(--card-bg);
        border: 1px solid var(--border-color);
        border-radius: 8px;
        padding: 2rem;
        margin-bottom: 2rem;
        box-shadow: 0 4px 12px rgba(0, 0, 0, 0.2);
    }
    
    .section-title {
        font-size: 1.2rem;
        font-weight: 600;
        color: var(--primary-color);
        margin-bottom: 1rem;
        display: flex;
        align-items: center;
        gap: 0.5rem;
    }
    
    /* Result card styling */
    .result-card {
        border-radius: 8px;
        padding: 2rem;
        border-left: 4px solid;
        background-color: var(--card-bg);
        box-shadow: 0 4px 12px rgba(0, 0, 0, 0.2);
        margin-bottom: 1.5rem;
    }
    
    .result-card.legitimate {
        border-left-color: var(--success-color);
        background: rgba(0, 255, 136, 0.05);
    }
    
    .result-card.phishing {
        border-left-color: var(--danger-color);
        background: rgba(255, 61, 61, 0.05);
    }
    
    /* Status indicator */
    .status-indicator {
        display: inline-block;
        padding: 0.5rem 1.2rem;
        border-radius: 4px;
        font-weight: 600;
        font-size: 1.1rem;
        letter-spacing: 0.5px;
    }
    
    .status-legitimate {
        background-color: rgba(0, 255, 136, 0.15);
        color: var(--success-color);
        border: 1px solid var(--success-color);
    }
    
    .status-phishing {
        background-color: rgba(255, 61, 61, 0.15);
        color: var(--danger-color);
        border: 1px solid var(--danger-color);
    }
    
    /* Analyze button */
    .stButton > button {
        background: linear-gradient(135deg, #00D4FF 0%, #0099CC 100%);
        color: #0F1419;
        font-weight: 700;
        font-size: 1rem;
        padding: 0.75rem 2rem;
        border: none;
        border-radius: 6px;
        cursor: pointer;
        transition: all 0.3s ease;
        width: 100%;
        height: 50px;
        letter-spacing: 0.5px;
    }
    
    .stButton > button:hover {
        background: linear-gradient(135deg, #00E6FF 0%, #00B3E6 100%);
        box-shadow: 0 4px 16px rgba(0, 212, 255, 0.3);
        transform: translateY(-2px);
    }
    
    /* Text input area */
    .stTextArea textarea {
        background-color: #0A0E13;
        color: var(--text-primary);
        border: 1px solid var(--border-color);
        border-radius: 6px;
        font-family: 'Monaco', 'Courier New', monospace;
    }
    
    .stTextArea textarea:focus {
        border-color: var(--primary-color);
        box-shadow: 0 0 8px rgba(0, 212, 255, 0.2);
    }
    
    /* Info text styling */
    .info-box {
        background-color: rgba(0, 212, 255, 0.1);
        border-left: 3px solid var(--primary-color);
        padding: 1rem;
        border-radius: 4px;
        margin-top: 1rem;
        font-size: 0.9rem;
        color: var(--text-secondary);
    }
    
    /* Metrics container */
    .metric-card {
        background-color: #0A0E13;
        border: 1px solid var(--border-color);
        border-radius: 6px;
        padding: 1.2rem;
        text-align: center;
    }
    
    .metric-label {
        font-size: 0.85rem;
        color: var(--text-secondary);
        font-weight: 500;
        margin-bottom: 0.5rem;
        text-transform: uppercase;
        letter-spacing: 0.5px;
    }
    
    .metric-value {
        font-size: 1.8rem;
        font-weight: 700;
        color: var(--primary-color);
    }
    
    /* Scrollbar styling */
    ::-webkit-scrollbar {
        width: 8px;
    }
    
    ::-webkit-scrollbar-track {
        background: var(--bg-darker);
    }
    
    ::-webkit-scrollbar-thumb {
        background: var(--border-color);
        border-radius: 4px;
    }
    
    ::-webkit-scrollbar-thumb:hover {
        background: var(--primary-color);
    }
    
    /* Responsive adjustments */
    @media (max-width: 768px) {
        .header-title {
            font-size: 2rem;
        }
        
        .input-section {
            padding: 1.5rem;
        }
    }
</style>
""", unsafe_allow_html=True)

# ============================================================================
# LOAD MODEL AND VECTORIZER
# ============================================================================
@st.cache_resource
def load_model_and_vectorizer():
    """Load the trained model and vectorizer from pickle files."""
    model = joblib.load("phishing_model.pkl")
    vectorizer = joblib.load("vectorizer.pkl")
    return model, vectorizer

try:
    model, vectorizer = load_model_and_vectorizer()
except FileNotFoundError as e:
    st.error(f"❌ Error: Could not load model files. {str(e)}")
    st.stop()

# ============================================================================
# HEADER SECTION
# ============================================================================
st.markdown("""
<div class="header-container">
    <h1 class="header-title">🛡️ PhishKeen</h1>
    <p class="header-subtitle">Machine learning analysis of email content for phishing characteristics</p>
</div>
""", unsafe_allow_html=True)

# ============================================================================
# MAIN CONTENT
# ============================================================================

# Input Section
st.markdown("""
<div class="input-section">
    <div class="section-title">📧 Email Analysis</div>
""", unsafe_allow_html=True)

email_text = st.text_area(
    label="Paste email text for analysis",
    placeholder="Paste the email content here for security analysis...",
    height=200,
    label_visibility="collapsed"
)

col1, col2, col3 = st.columns([1, 2, 1])
with col2:
    analyze_button = st.button("🔍 ANALYZE EMAIL", use_container_width=True)

st.markdown("</div>", unsafe_allow_html=True)

# ============================================================================
# PREDICTION LOGIC
# ============================================================================

if analyze_button:
    if not email_text.strip():
        st.warning("⚠️ Please paste an email to analyze.")
    else:
        # Show loading state
        with st.spinner("🔍 Analyzing email..."):
            # Transform email text using vectorizer
            X = vectorizer.transform([email_text])
            # Get prediction from model
            prediction = model.predict(X)[0]
            
            # Get prediction probability if available
            try:
                proba = model.predict_proba(X)[0]
                confidence = max(proba) * 100
            except:
                confidence = None
        
        # Display Results
        st.markdown("<br>", unsafe_allow_html=True)
        
        if prediction == 1:
            # PHISHING DETECTED
            st.markdown("""
            <div class="result-card phishing">
                <div style="display: flex; align-items: center; gap: 1rem; margin-bottom: 1rem;">
                    <span style="font-size: 2rem;">⚠️</span>
                    <span class="status-indicator status-phishing">PHISHING DETECTED</span>
                </div>
                <p style="color: var(--text-secondary); margin: 0; font-size: 0.95rem;">
                    This email exhibits characteristics consistent with phishing attempts. 
                    Exercise caution and do not click links or provide personal information.
                </p>
            </div>
            """, unsafe_allow_html=True)
        else:
            # LEGITIMATE EMAIL
            st.markdown("""
            <div class="result-card legitimate">
                <div style="display: flex; align-items: center; gap: 1rem; margin-bottom: 1rem;">
                    <span style="font-size: 2rem;">✅</span>
                    <span class="status-indicator status-legitimate">LEGITIMATE</span>
                </div>
                <p style="color: var(--text-secondary); margin: 0; font-size: 0.95rem;">
                    This email appears to be legitimate based on content analysis.
                </p>
            </div>
            """, unsafe_allow_html=True)
        
        # Display Confidence if available
        if confidence is not None:
            st.markdown("<br>", unsafe_allow_html=True)
            
            col1, col2 = st.columns(2)
            
            with col1:
                st.markdown(f"""
                <div class="metric-card">
                    <div class="metric-label">Detection Confidence</div>
                    <div class="metric-value">{confidence:.1f}%</div>
                </div>
                """, unsafe_allow_html=True)
            
            with col2:
                status_text = "Phishing Risk" if prediction == 1 else "Legitimacy Score"
                st.markdown(f"""
                <div class="metric-card">
                    <div class="metric-label">{status_text}</div>
                    <div class="metric-value" style="color: {'var(--danger-color)' if prediction == 1 else 'var(--success-color)'};\">{confidence:.1f}%</div>
                </div>
                """, unsafe_allow_html=True)

# ============================================================================
# FOOTER / INFORMATION
# ============================================================================
st.markdown("<br><br>", unsafe_allow_html=True)
st.markdown("""
<div class="info-box">
    <strong>ℹ️ Security Information:</strong><br>
    PhishKeen uses machine learning to analyze email content for phishing characteristics.
    Always exercise caution with suspicious emails, verify sender addresses independently, 
    and never click links or download attachments from untrusted sources.
</div>
""", unsafe_allow_html=True)