import plotly.express as px
import plotly.graph_objects as go
import pandas as pd
from typing import List, Dict

def create_severity_distribution(data: List[Dict]):
    """Create severity distribution pie chart"""
    severity_counts = {}
    for item in data:
        sev = item.get('severity', 'Unknown')
        severity_counts[sev] = severity_counts.get(sev, 0) + 1
    
    fig = px.pie(
        values=list(severity_counts.values()), 
        names=list(severity_counts.keys()),
        title="Threat Severity Distribution",
        color_discrete_map={
            'Critical': '#dc3545',
            'High': '#fd7e14', 
            'Medium': '#ffc107',
            'Low': '#28a745'
        }
    )
    return fig

def create_risk_matrix(data: List[Dict]):
    """Create risk assessment matrix"""
    risk_data = []
    severity_map = {'Low': 1, 'Medium': 2, 'High': 3, 'Critical': 4}
    likelihood_map = {'Low': 1, 'Medium': 2, 'High': 3}
    
    for item in data:
        risk_data.append({
            'Technique': item.get('name', ''),
            'Severity': severity_map.get(item.get('severity'), 0),
            'Likelihood': likelihood_map.get(item.get('likelihood'), 0),
            'ID': item.get('technique_id', '')
        })
    
    fig = px.scatter(
        risk_data, 
        x='Likelihood', 
        y='Severity',
        hover_name='Technique',
        hover_data=['ID'],
        title="Risk Assessment Matrix",
        labels={'Likelihood': 'Attack Likelihood', 'Severity': 'Impact Severity'}
    )
    fig.update_layout(
        xaxis=dict(tickmode='array', tickvals=[1,2,3], ticktext=['Low','Medium','High']),
        yaxis=dict(tickmode='array', tickvals=[1,2,3,4], ticktext=['Low','Medium','High','Critical'])
    )
    return fig

def create_tactic_distribution(data: List[Dict]):
    """Create tactic distribution bar chart"""
    tactic_counts = {}
    for item in data:
        tactic = item.get('tactic', 'Unknown')
        tactic_counts[tactic] = tactic_counts.get(tactic, 0) + 1
    
    fig = px.bar(
        x=list(tactic_counts.keys()), 
        y=list(tactic_counts.values()),
        title="Techniques by Tactic",
        labels={'x': 'Tactic', 'y': 'Number of Techniques'}
    )
    fig.update_layout(xaxis_tickangle=-45)
    return fig