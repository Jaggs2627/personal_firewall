import streamlit as st
import pandas as pd
from scapy.all import sniff, IP, TCP, UDP
import threading
import time

# Initialize session state for rules and captured logs
if 'rules' not in st.session_state:
    st.session_state.rules = []
if 'logs' not in st.session_state:
    st.session_state.logs = []

st.set_page_config(page_title="Cyber-Command Firewall", layout="wide")
st.title("🛡️ Host-Based Traffic Monitor & Firewall")

# --- SIDEBAR: RULE CONFIGURATION ---
st.sidebar.header("Add Firewall Rule")
rule_type = st.sidebar.selectbox("Action", ["BLOCK", "ALLOW"])
target_ip = st.sidebar.text_input("Target IP (e.g., 192.168.1.1)", "")
target_port = st.sidebar.number_input("Target Port", min_value=0, max_value=65535, value=80)
proto = st.sidebar.selectbox("Protocol", ["ANY", "TCP", "UDP"])

if st.sidebar.button("Apply Rule"):
    st.session_state.rules.append({
        "action": rule_type, "ip": target_ip, "port": target_port, "protocol": proto
    })
    st.sidebar.success("Rule deployed successfully!")

# Display Active Rules
st.sidebar.subheader("Active Rule Base")
if st.session_state.rules:
    st.sidebar.dataframe(pd.DataFrame(st.session_state.rules))
else:
    st.sidebar.info("No active rules. Traffic flowing implicitly.")

# --- MAIN INTERFACE: TRAFFIC LOGS ---
st.subheader("Live Packet Inspection")

# Placeholder packet processing function
def process_packet(packet):
    if packet.haslayer(IP):
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        proto_name = "OTHER"
        sport, dport = 0, 0
        
        if packet.haslayer(TCP):
            proto_name = "TCP"
            sport, dport = packet[TCP].sport, packet[TCP].dport
        elif packet.haslayer(UDP):
            proto_name = "UDP"
            sport, dport = packet[UDP].sport, packet[UDP].dport

        # Check against rules engine
        action = "ALLOWED"
        for rule in st.session_state.rules:
            if rule['ip'] in [src_ip, dst_ip] or rule['ip'] == "":
                if rule['port'] == dport or rule['port'] == sport:
                    if rule['protocol'] == proto_name or rule['protocol'] == "ANY":
                        action = rule['action'] + "ED"

        # Append to live view logs
        st.session_state.logs.append({
            "Time": time.strftime("%H:%M:%S"),
            "Source": src_ip,
            "Destination": dst_ip,
            "Protocol": proto_name,
            "Dest Port": dport,
            "Status": action
        })

# Dynamic Log Display Table
if st.session_state.logs:
    df_logs = pd.DataFrame(st.session_state.logs[-20:]) # Show last 20 packets
    st.dataframe(df_logs.style.map(
        lambda val: 'color: red; font-weight: bold;' if val == "BLOCKED" else ('color: green;' if val == "ALLOWED" else ''),
        subset=['Status']
    ), use_container_width=True)
else:
    st.warning("No active traffic detected yet. Start network activity to capture packets.")
