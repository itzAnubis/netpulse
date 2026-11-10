import asyncio
import pandas as pd
import streamlit as st
from streamlit_autorefresh import st_autorefresh

from db import get_all_devices, init_db, upsert_devices
from scanner import scan_multiple_subnets

st.set_page_config(page_title="Multi-Subnet Device Inventory", layout="wide")
init_db()

st.title("Multi-Network Device Inventory")

with st.sidebar:
    st.header("Subnet Configurations")
    # Supports multiple subnets separated by comma or newline
    subnets_input = st.text_area(
        "Target Subnets (one per line or comma-separated):",
        value="1.55.2.0/24\n192.168.1.0/24",
        help="Add up to 5 subnets to monitor simultaneously.",
    )

    st.markdown("---")
    auto_scan = st.checkbox("Enable Auto-Scan Timer", value=False)
    interval_minutes = st.number_input(
        "Timer Interval (Minutes):", min_value=1, max_value=60, value=5
    )

    manual_scan = st.button("Run Scan Now", type="primary", use_container_width=True)

if auto_scan:
    st_autorefresh(interval=interval_minutes * 60 * 1000, key="multi_net_refresh")
    should_run = True
else:
    should_run = manual_scan


def execute_scan():
    # Parse subnets from textarea
    raw_subnets = [s.strip() for s in subnets_input.replace("\n", ",").split(",") if s.strip()]
    with st.spinner(f"Scanning {len(raw_subnets)} subnets concurrently..."):
        active_records, free_ips, subnet_hosts = asyncio.run(scan_multiple_subnets(raw_subnets))
        upsert_devices(active_records, set(subnet_hosts))
        st.session_state["free_ips"] = free_ips
        st.toast("Scan finished! Cached multi-IP devices updated.", icon="✅")


if should_run:
    execute_scan()

df_cached = get_all_devices()

online_count = (df_cached["status"] == "Online").sum() if not df_cached.empty else 0
offline_count = (df_cached["status"] == "Offline").sum() if not df_cached.empty else 0

m1, m2, m3, m4 = st.columns(4)
m1.metric("Tracked Hardware Devices (MAC)", len(df_cached))
m2.metric("Currently Online", online_count)
m3.metric("Offline Devices", offline_count)
multi_ip_devices = (df_cached["ip_count"] > 1).sum() if not df_cached.empty else 0
m4.metric("Devices with Multi-IPs", multi_ip_devices)

tab_devices, tab_free = st.tabs(["Device Registry (Multi-IP)", "Available IPs per Subnet"])

with tab_devices:
    if not df_cached.empty:
        search_query = st.text_input("Search (MAC, IP, Hostname):", "")
        filtered_df = df_cached
        if search_query:
            filtered_df = df_cached[
                df_cached["mac_address"].str.contains(search_query, case=False, na=False)
                | df_cached["ip_addresses"].str.contains(search_query, case=False, na=False)
                | df_cached["hostname"].str.contains(search_query, case=False, na=False)
            ]

        st.dataframe(
            filtered_df.rename(columns={
                "mac_address": "MAC Address",
                "ip_addresses": "Discovered IP Addresses",
                "ip_count": "Total IPs",
                "hostname": "Computer Name",
                "status": "State",
                "first_seen": "First Seen",
                "last_seen": "Last Active",
            }),
            use_container_width=True,
            hide_index=True,
        )
    else:
        st.info("No records in cache yet. Click 'Run Scan Now'.")

with tab_free:
    if "free_ips" in st.session_state and st.session_state["free_ips"]:
        free_df = pd.DataFrame(st.session_state["free_ips"], columns=["Unassigned IP Address"])
        st.dataframe(free_df, use_container_width=True, hide_index=True)
    else:
        st.caption("Run a scan to list unallocated IP addresses across target subnets.")