import asyncio
import pandas as pd
import streamlit as st
from streamlit_autorefresh import st_autorefresh

from config import DEFAULT_CIDR
from db import get_all_devices, init_db, upsert_devices
from scanner import scan_subnet

# Page Setup
st.set_page_config(page_title="Network Inventory & MAC Cache", layout="wide")
init_db()

st.title("Network Device Inventory")

# Sidebar Controls
with st.sidebar:
    st.header("Scan Parameters")
    cidr_input = st.text_input("Subnet CIDR:", value=DEFAULT_CIDR)

    st.markdown("---")
    auto_scan = st.checkbox("Enable Auto-Scan Timer", value=False)
    interval_minutes = st.number_input(
        "Timer Interval (Minutes):", min_value=1, max_value=60, value=5
    )

    manual_scan = st.button("Run Scan Now", type="primary", use_container_width=True)

# Trigger auto-refresh loop if enabled
if auto_scan:
    st_autorefresh(interval=interval_minutes * 60 * 1000, key="network_scan_refresh")
    should_run = True
else:
    should_run = manual_scan


def execute_scan():
    with st.spinner(f"Probing {cidr_input} and updating persistent cache..."):
        active_records, free_ips, subnet_hosts = asyncio.run(scan_subnet(cidr_input))
        upsert_devices(active_records, set(subnet_hosts))
        st.session_state["free_ips"] = free_ips
        st.toast("Scan completed and cache updated!", icon="✅")


if should_run:
    execute_scan()

# Load Cached State
df_cached = get_all_devices()

online_count = (df_cached["status"] == "Online").sum() if not df_cached.empty else 0
offline_count = (df_cached["status"] == "Offline").sum() if not df_cached.empty else 0

# Metric Cards
m1, m2, m3 = st.columns(3)
m1.metric("Total Tracked MACs", len(df_cached))
m2.metric("Currently Online", online_count)
m3.metric("Offline / Powered Off", offline_count)

tab_devices, tab_free = st.tabs(["Tracked Devices", "Available (Free) IPs"])

with tab_devices:
    if not df_cached.empty:
        search_query = st.text_input("Filter by MAC, IP, or Hostname:", "")
        filtered_df = df_cached
        if search_query:
            filtered_df = df_cached[
                df_cached["mac_address"].str.contains(search_query, case=False, na=False)
                | df_cached["last_ip"].str.contains(search_query, case=False, na=False)
                | df_cached["hostname"].str.contains(search_query, case=False, na=False)
            ]

        st.dataframe(
            filtered_df.rename(columns={
                "mac_address": "MAC Address",
                "last_ip": "Last Known IP",
                "hostname": "Computer Name",
                "status": "State",
                "first_seen": "First Seen",
                "last_seen": "Last Active",
            }),
            use_container_width=True,
            hide_index=True,
        )
    else:
        st.info("No devices registered in cache yet. Click 'Run Scan Now' to start.")

with tab_free:
    if "free_ips" in st.session_state and st.session_state["free_ips"]:
        free_df = pd.DataFrame(st.session_state["free_ips"], columns=["Unassigned IP Address"])
        st.dataframe(free_df, use_container_width=True, hide_index=True)
    else:
        st.caption("Run a scan to list unallocated IP addresses in this subnet.")