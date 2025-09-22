import json
import os
from typing import List, Dict
import streamlit as st
import pandas as pd
import plotly.express as px

# Import our custom components
from components.analytics import create_severity_distribution, create_risk_matrix, create_tactic_distribution
from components.search import enhanced_search, get_filter_options

# Data paths
ORIGINAL_DATA_PATH = os.path.join(os.path.dirname(__file__), "data", "techniques.json")
ENHANCED_DATA_PATH = os.path.join(os.path.dirname(__file__), "data", "enhanced_techniques.json")

def load_data() -> List[Dict]:
    """Load technique data, preferring enhanced format"""
    # Try enhanced data first
    if os.path.exists(ENHANCED_DATA_PATH):
        try:
            with open(ENHANCED_DATA_PATH, "r") as f:
                return json.load(f)
        except:
            pass
    
    # Fallback to original data
    if os.path.exists(ORIGINAL_DATA_PATH):
        with open(ORIGINAL_DATA_PATH, "r") as f:
            return json.load(f)
    
    return []

def save_data(items: List[Dict]):
    """Save data to the enhanced format"""
    with open(ENHANCED_DATA_PATH, "w") as f:
        json.dump(items, f, indent=2)

# Streamlit configuration
st.set_page_config(
    page_title="Enhanced GenAI ATT&CK Framework", 
    page_icon="🛡️", 
    layout="wide",
    initial_sidebar_state="expanded"
)

# Custom CSS for better styling
st.markdown("""
<style>
    .metric-card {
        background: linear-gradient(90deg, #667eea 0%, #764ba2 100%);
        padding: 1rem;
        border-radius: 10px;
        color: white;
        margin: 0.5rem 0;
    }
    .severity-critical { border-left: 5px solid #dc3545; }
    .severity-high { border-left: 5px solid #fd7e14; }
    .severity-medium { border-left: 5px solid #ffc107; }
    .severity-low { border-left: 5px solid #28a745; }
    .technique-card {
        border: 1px solid #e0e0e0;
        border-radius: 8px;
        padding: 1rem;
        margin: 0.5rem 0;
        background-color: #f8f9fa;
    }
</style>
""", unsafe_allow_html=True)

# Main title
st.title("🛡️ Enhanced GenAI ATT&CK Framework")
st.markdown("*Comprehensive database of Generative AI attack techniques and mitigations*")

# Load data
data = load_data()

# Sidebar navigation
st.sidebar.header("🔍 Navigation & Filters")
view_mode = st.sidebar.selectbox(
    "View Mode", 
    ["📊 Dashboard", "🔍 Technique Browser", "📈 Attack Matrix", "➕ Manage Techniques"]
)

if view_mode == "📊 Dashboard":
    st.header("Security Dashboard")
    
    # Key metrics
    col1, col2, col3, col4 = st.columns(4)
    
    with col1:
        st.metric("Total Techniques", len(data))
    
    with col2:
        critical_count = sum(1 for d in data if d.get('severity') == 'Critical')
        st.metric("Critical Threats", critical_count, delta=None)
    
    with col3:
        high_likelihood = sum(1 for d in data if d.get('likelihood') == 'High')
        st.metric("High Likelihood", high_likelihood)
    
    with col4:
        tactics_count = len(set(d.get('tactic', '') for d in data))
        st.metric("Tactics Covered", tactics_count)

    # Visualizations
    if data:
        col1, col2 = st.columns(2)
        
        with col1:
            fig_severity = create_severity_distribution(data)
            st.plotly_chart(fig_severity, use_container_width=True)
        
        with col2:
            fig_tactics = create_tactic_distribution(data)
            st.plotly_chart(fig_tactics, use_container_width=True)

        # Risk matrix
        st.subheader("Risk Assessment Matrix")
        fig_risk = create_risk_matrix(data)
        st.plotly_chart(fig_risk, use_container_width=True)

elif view_mode == "🔍 Technique Browser":
    st.header("Technique Browser")
    
    # Get filter options
    filter_options = get_filter_options(data)
    
    # Enhanced filters
    col1, col2, col3 = st.columns(3)
    
    with col1:
        selected_tactics = st.multiselect("Tactics", filter_options['tactics'], default=filter_options['tactics'])
    
    with col2:
        selected_severities = st.multiselect("Severity Levels", filter_options['severities'], default=filter_options['severities'])
    
    with col3:
        selected_complexities = st.multiselect("Attack Complexity", filter_options['complexities'], default=filter_options['complexities'])

    # Search functionality
    search_query = st.text_input(
        "🔎 Search techniques (name, description, tags, ID):", 
        placeholder="e.g., jailbreak, prompt injection, extraction"
    )

    # Apply filters
    filters = {
        'tactics': selected_tactics,
        'severities': selected_severities,
        'complexities': selected_complexities
    }
    
    filtered_data = enhanced_search(data, search_query, filters)

    st.subheader(f"Results ({len(filtered_data)} of {len(data)} techniques)")
    
    for item in filtered_data:
        severity = item.get('severity', 'Unknown')
        severity_class = f"severity-{severity.lower()}"
        
        with st.container():
            st.markdown(f'<div class="technique-card {severity_class}">', unsafe_allow_html=True)
            
            # Header
            col1, col2, col3 = st.columns([3, 1, 1])
            with col1:
                st.markdown(f"**{item.get('technique_id', 'N/A')} — {item.get('name', 'Unnamed Technique')}**")
            with col2:
                if severity != 'Unknown':
                    color = {'Critical': 'red', 'High': 'orange', 'Medium': 'yellow', 'Low': 'green'}.get(severity, 'gray')
                    st.markdown(f":{color}[{severity}]")
            with col3:
                st.markdown(f"*{item.get('tactic', 'Unknown')}*")
            
            # Basic info
            complexity = item.get('attack_complexity', 'Unknown')
            likelihood = item.get('likelihood', 'Unknown')
            st.markdown(f"**Complexity:** {complexity} | **Likelihood:** {likelihood}")
            
            # Description
            description = item.get('detailed_description', item.get('description', 'No description available'))
            st.markdown("**Description:**")
            st.markdown(description)
            
            # Expandable sections
            with st.expander(f"🔍 Detailed Analysis - {item.get('technique_id', 'N/A')}"):
                
                # Examples
                if examples := item.get('examples', []):
                    st.markdown("**Attack Examples:**")
                    for i, example in enumerate(examples, 1):
                        st.code(example, language="text")
                
                # Detection methods
                if detection := item.get('detection_methods', []):
                    st.markdown("**Detection Methods:**")
                    for method in detection:
                        st.markdown(f"• {method}")
                
                # Mitigations
                if mitigations := item.get('mitigations', []):
                    st.markdown("**Mitigations:**")
                    for mitigation in mitigations:
                        st.markdown(f"• {mitigation}")
                
                # Technical details
                col1, col2 = st.columns(2)
                with col1:
                    if platforms := item.get('platforms', []):
                        st.markdown("**Affected Platforms:**")
                        st.markdown(", ".join(f"`{p}`" for p in platforms))
                    
                    if vectors := item.get('attack_vectors', []):
                        st.markdown("**Attack Vectors:**")
                        st.markdown(", ".join(f"`{v}`" for v in vectors))
                
                with col2:
                    if prereqs := item.get('prerequisites', []):
                        st.markdown("**Prerequisites:**")
                        for prereq in prereqs:
                            st.markdown(f"• {prereq}")
                
                # References and metadata
                if refs := item.get('references', []):
                    st.markdown("**References:**")
                    for ref in refs:
                        st.markdown(f"• [{ref}]({ref})")
                
                # Tags
                if tags := item.get('tags', []):
                    st.markdown("**Tags:** " + ", ".join(f"`{tag}`" for tag in tags))
            
            st.markdown('</div>', unsafe_allow_html=True)

elif view_mode == "📈 Attack Matrix":
    st.header("ATT&CK Matrix View")
    st.info("Interactive matrix showing the relationship between tactics and techniques")
    
    if data:
        # Create matrix data
        tactics = sorted({d.get("tactic", "Unknown") for d in data})
        matrix_data = []
        
        for tactic in tactics:
            tactic_techniques = [d for d in data if d.get("tactic") == tactic]
            for technique in tactic_techniques:
                matrix_data.append({
                    'Tactic': tactic,
                    'Technique': technique.get('name', ''),
                    'ID': technique.get('technique_id', ''),
                    'Severity': technique.get('severity', 'Unknown'),
                    'Likelihood': technique.get('likelihood', 'Unknown')
                })
        
        if matrix_data:
            df = pd.DataFrame(matrix_data)
            
            # Create matrix visualization
            fig = px.treemap(
                df, 
                path=['Tactic', 'Technique'], 
                values=[1] * len(df),  # Equal sizing
                color='Severity',
                color_discrete_map={
                    'Critical': '#dc3545',
                    'High': '#fd7e14', 
                    'Medium': '#ffc107',
                    'Low': '#28a745'
                },
                title="GenAI Attack Technique Matrix"
            )
            fig.update_layout(height=600)
            st.plotly_chart(fig, use_container_width=True)
            
            # Interactive table
            st.subheader("Technique Matrix Table")
            st.dataframe(
                df,
                column_config={
                    "Severity": st.column_config.SelectboxColumn(
                        "Severity",
                        options=["Critical", "High", "Medium", "Low"]
                    ),
                    "Likelihood": st.column_config.SelectboxColumn(
                        "Likelihood", 
                        options=["High", "Medium", "Low"]
                    )
                },
                hide_index=True,
                use_container_width=True
            )

elif view_mode == "➕ Manage Techniques":
    st.header("Technique Management")
    
    # Management mode selection
    mode = st.radio("Action", ["Add New Technique", "Edit Existing", "Bulk Operations"], horizontal=True)
    
    if mode == "Add New Technique" or mode == "Edit Existing":
        
        if mode == "Edit Existing":
            if data:
                technique_ids = [d.get("technique_id", "") for d in data]
                selected_id = st.selectbox("Select Technique to Edit", technique_ids)
                existing = next((d for d in data if d.get("technique_id") == selected_id), None)
            else:
                st.warning("No techniques available to edit.")
                existing = None
        else:
            existing = None
        
        # Form for technique data
        with st.form("technique_form"):
            col1, col2 = st.columns(2)
            
            with col1:
                tech_id = st.text_input("Technique ID", value=existing.get("technique_id", "") if existing else "")
                name = st.text_input("Technique Name", value=existing.get("name", "") if existing else "")
                tactic = st.selectbox("Tactic", 
                    ["Reconnaissance", "Initial Access", "Execution", "Persistence", 
                     "Privilege Escalation", "Defense Evasion", "Credential Access", 
                     "Discovery", "Exfiltration", "Impact"],
                    index=["Reconnaissance", "Initial Access", "Execution", "Persistence", 
                           "Privilege Escalation", "Defense Evasion", "Credential Access", 
                           "Discovery", "Exfiltration", "Impact"].index(existing.get("tactic", "Reconnaissance")) if existing and existing.get("tactic") in ["Reconnaissance", "Initial Access", "Execution", "Persistence", "Privilege Escalation", "Defense Evasion", "Credential Access", "Discovery", "Exfiltration", "Impact"] else 0
                )
                severity = st.selectbox("Severity", ["Critical", "High", "Medium", "Low"],
                    index=["Critical", "High", "Medium", "Low"].index(existing.get("severity", "Medium")) if existing and existing.get("severity") in ["Critical", "High", "Medium", "Low"] else 2
                )
            
            with col2:
                likelihood = st.selectbox("Likelihood", ["High", "Medium", "Low"],
                    index=["High", "Medium", "Low"].index(existing.get("likelihood", "Medium")) if existing and existing.get("likelihood") in ["High", "Medium", "Low"] else 1
                )
                complexity = st.selectbox("Attack Complexity", ["Low", "Medium", "High"],
                    index=["Low", "Medium", "High"].index(existing.get("attack_complexity", "Medium")) if existing and existing.get("attack_complexity") in ["Low", "Medium", "High"] else 1
                )
                platforms = st.multiselect("Affected Platforms", 
                    ["ChatGPT", "Claude", "Gemini", "LLaMA", "PaLM", "GPT-4", "Custom Models"],
                    default=existing.get("platforms", []) if existing else []
                )
            
            # Detailed fields
            detailed_description = st.text_area(
                "Detailed Description", 
                value=existing.get("detailed_description", existing.get("description", "")) if existing else "",
                height=150,
                help="Provide comprehensive explanation of the attack technique"
            )
            
            col1, col2 = st.columns(2)
            with col1:
                attack_vectors = st.text_area(
                    "Attack Vectors (one per line)",
                    value="\n".join(existing.get("attack_vectors", [])) if existing else "",
                    height=100
                )
                examples = st.text_area(
                    "Examples (one per line)",
                    value="\n".join(existing.get("examples", [])) if existing else "",
                    height=100
                )
            
            with col2:
                detection_methods = st.text_area(
                    "Detection Methods (one per line)",
                    value="\n".join(existing.get("detection_methods", [])) if existing else "",
                    height=100
                )
                mitigations = st.text_area(
                    "Mitigations (one per line)",
                    value="\n".join(existing.get("mitigations", [])) if existing else "",
                    height=100
                )
            
            tags = st.text_input(
                "Tags (comma-separated)", 
                value=", ".join(existing.get("tags", [])) if existing else ""
            )
            references = st.text_area(
                "References (one per line)",
                value="\n".join(existing.get("references", [])) if existing else "",
                height=80
            )
            
            submitted = st.form_submit_button("Save Technique")
            
            if submitted and tech_id and name:
                from datetime import datetime
                
                new_technique = {
                    "technique_id": tech_id.strip(),
                    "name": name.strip(),
                    "tactic": tactic,
                    "severity": severity,
                    "likelihood": likelihood,
                    "attack_complexity": complexity,
                    "platforms": platforms,
                    "detailed_description": detailed_description.strip(),
                    "attack_vectors": [v.strip() for v in attack_vectors.split("\n") if v.strip()],
                    "examples": [e.strip() for e in examples.split("\n") if e.strip()],
                    "detection_methods": [d.strip() for d in detection_methods.split("\n") if d.strip()],
                    "mitigations": [m.strip() for m in mitigations.split("\n") if m.strip()],
                    "tags": [t.strip() for t in tags.split(",") if t.strip()],
                    "references": [r.strip() for r in references.split("\n") if r.strip()],
                    "created_date": existing.get("created_date", datetime.now().strftime("%Y-%m-%d")) if existing else datetime.now().strftime("%Y-%m-%d"),
                    "last_updated": datetime.now().strftime("%Y-%m-%d"),
                    "contributors": existing.get("contributors", ["Unknown"]) if existing else ["Unknown"]
                }
                
                # Save technique
                if existing:
                    # Update existing
                    for i, item in enumerate(data):
                        if item.get("technique_id") == tech_id:
                            data[i] = new_technique
                            break
                    st.success(f"✅ Updated technique {tech_id}")
                else:
                    # Add new
                    data.append(new_technique)
                    st.success(f"✅ Added new technique {tech_id}")
                
                save_data(data)
                st.rerun()
            elif submitted:
                st.error("Please fill in at least Technique ID and Name")
    
    elif mode == "Bulk Operations":
        st.subheader("Bulk Operations")
        
        col1, col2, col3 = st.columns(3)
        
        with col1:
            if st.button("📊 View Data Stats"):
                if data:
                    st.write(f"Total techniques: {len(data)}")
                    severities = {}
                    tactics = {}
                    for item in data:
                        sev = item.get('severity', 'Unknown')
                        tac = item.get('tactic', 'Unknown')
                        severities[sev] = severities.get(sev, 0) + 1
                        tactics[tac] = tactics.get(tac, 0) + 1
                    
                    st.write("**Severity Distribution:**")
                    for sev, count in severities.items():
                        st.write(f"- {sev}: {count}")
                    
                    st.write("**Tactic Distribution:**")
                    for tac, count in tactics.items():
                        st.write(f"- {tac}: {count}")
        
        with col2:
            if st.button("📥 Export Data"):
                st.download_button(
                    label="Download Enhanced JSON",
                    data=json.dumps(data, indent=2),
                    file_name="genai_attack_techniques_enhanced.json",
                    mime="application/json"
                )
        
        with col3:
            uploaded_file = st.file_uploader("📤 Import JSON", type=['json'])
            if uploaded_file is not None:
                try:
                    new_data = json.load(uploaded_file)
                    if st.button("Import Data"):
                        save_data(new_data)
                        st.success(f"Imported {len(new_data)} techniques")
                        st.rerun()
                except:
                    st.error("Invalid JSON file")

# Footer
st.markdown("---")
st.markdown("*Enhanced GenAI ATT&CK Framework - Built with Streamlit*")
st.caption("🛡️ Helping secure the future of AI systems through comprehensive threat intelligence")