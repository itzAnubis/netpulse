import asyncio
from datetime import datetime
import io
import ipaddress
import pandas as pd
import streamlit as st
from streamlit_autorefresh import st_autorefresh

from config import DEFAULT_CIDRS
from db import (
    delete_devices,
    detect_ip_conflicts,
    get_all_devices,
    get_cached_free_ips,
    init_db,
    prune_offline_devices,
    save_free_ips,
    update_device_credentials,
    upsert_devices,
)
from exporter import generate_excel_report, generate_word_report
from scanner import (
    audit_host_ports,
    parse_and_validate_subnets,
    run_live_ping,
    scan_multiple_subnets,
    send_wake_on_lan,
)

# ----------------- PAGE CONFIG -----------------
st.set_page_config(
    page_title="Network Inventory & Remote Access",
    page_icon="🌐",
    layout="wide",
    initial_sidebar_state="expanded",
)

# Initialize Database Schema & Cache
init_db()

st.title("🌐 Network Device Inventory & Remote Access Assistant")

# ----------------- SIDEBAR -----------------
with st.sidebar:
    st.header("⚙️ Subnet Monitor")
    default_subnets_text = "\n".join(DEFAULT_CIDRS)
    subnets_input = st.text_area(
        "Target Subnets (CIDR or Host IPs):",
        value=default_subnets_text,
        help="Enter subnets (e.g. 1.55.2.0/24) or single IPs (e.g. 192.168.1.10).",
        height=100,
    )

    # Subnet syntax validation in sidebar
    raw_subnets = [s.strip() for s in subnets_input.replace("\n", ",").split(",") if s.strip()]
    valid_nets, net_errors = parse_and_validate_subnets(raw_subnets)
    if net_errors:
        for err in net_errors:
            st.warning(f"⚠️ {err}")

    st.markdown("---")
    st.subheader("⏱️ Auto-Scan Timer")
    auto_scan = st.checkbox("Enable Auto-Scan Timer", value=False)
    interval_minutes = st.number_input(
        "Scan Interval (Minutes):", min_value=1, max_value=60, value=5
    )

    manual_scan = st.button("🚀 Run Scan Now", type="primary", use_container_width=True)

# ----------------- FIX FOR AUTO-SCAN TRIGGER BUG -----------------
# Ensure the scan is ONLY triggered when the timer ticks or when manual button is clicked.
# Arbitrary UI keystrokes, searches, or table cell edits must NOT trigger an unprompted scan.
auto_tick = 0
if auto_scan:
    auto_tick = st_autorefresh(
        interval=int(interval_minutes * 60 * 1000),
        key="network_auto_scan_timer",
    )

if "last_auto_tick" not in st.session_state:
    st.session_state["last_auto_tick"] = 0

timer_fired = auto_scan and (auto_tick > st.session_state["last_auto_tick"])
if timer_fired:
    st.session_state["last_auto_tick"] = auto_tick

should_run_scan = manual_scan or timer_fired


def execute_scan(target_cidrs):
    if not target_cidrs:
        st.error("No valid subnets configured to scan.")
        return

    total_hosts = sum(n.num_addresses if n.num_addresses == 1 else len(list(n.hosts())) for n in valid_nets)
    with st.spinner(f"Scanning {len(target_cidrs)} subnet(s) (~{total_hosts} hosts) concurrently..."):
        try:
            active_records, free_records, subnet_hosts = asyncio.run(
                scan_multiple_subnets(target_cidrs)
            )

            # 1. Update devices inventory & active status
            upsert_devices(active_records, set(subnet_hosts))

            # 2. Persist clean subnet-mapped free IPs
            save_free_ips(free_records, target_cidrs)

            st.toast(
                f"✅ Scan finished! {len(active_records)} active devices discovered.",
                icon="📡",
            )
        except Exception as e:
            st.error(f"Scan encountered an error: {e}")


if should_run_scan:
    execute_scan(raw_subnets)

# ----------------- LOAD DATA & METRICS -----------------
df_cached = get_all_devices()
df_free = get_cached_free_ips()
df_conflicts = detect_ip_conflicts()

total_devices = len(df_cached)
online_count = (df_cached["status"] == "Online").sum() if not df_cached.empty else 0
offline_count = (df_cached["status"] == "Offline").sum() if not df_cached.empty else 0
total_free_ips = len(df_free)
conflicts_count = len(df_conflicts)

# Summary KPI Cards
m1, m2, m3, m4, m5 = st.columns(5)
m1.metric("📦 Tracked Devices", total_devices)
m2.metric("🟢 Online Now", online_count)
m3.metric("🔴 Offline", offline_count)
m4.metric("🆓 Available Free IPs", total_free_ips)
m5.metric(
    "⚠️ IP Conflicts",
    conflicts_count,
    delta="- Conflict Detected" if conflicts_count > 0 else "Normal",
    delta_color="inverse" if conflicts_count > 0 else "off",
)

if conflicts_count > 0:
    with st.expander("🚨 **CRITICAL: IP Conflicts Detected on the Network**", expanded=True):
        st.error(
            "The following IP addresses are claimed by multiple distinct MAC addresses at the same time!"
        )
        st.dataframe(df_conflicts, use_container_width=True, hide_index=True)

# ----------------- TABS ARCHITECTURE -----------------
tab_devices, tab_free, tab_tools, tab_maintenance = st.tabs([
    "🖥️ Device Inventory & Remote Access",
    "🟢 Available (Free) IPs",
    "🛠️ Network Admin Tools",
    "📊 Reports & Maintenance",
])


# ----------------- TAB 1: DEVICE INVENTORY & REMOTE CREDENTIALS -----------------
with tab_devices:
    if not df_cached.empty:
        col_s1, col_s2, col_s3 = st.columns([2, 1, 1])
        with col_s1:
            search_query = st.text_input(
                "🔍 Search (IP, MAC, Brand, Hostname, Custom Name, Notes):",
                "",
                placeholder="Type to filter immediately...",
            )
        with col_s2:
            status_filter = st.selectbox("Filter Status:", ["All Devices", "Online Only", "Offline Only", "Has Credentials"])
        with col_s3:
            mask_passwords = st.checkbox("🔒 Mask Passwords", value=True)

        filtered_df = df_cached.copy()

        # Apply Status Filter
        if status_filter == "Online Only":
            filtered_df = filtered_df[filtered_df["status"] == "Online"]
        elif status_filter == "Offline Only":
            filtered_df = filtered_df[filtered_df["status"] == "Offline"]
        elif status_filter == "Has Credentials":
            filtered_df = filtered_df[
                (filtered_df["remote_user"].str.strip() != "")
                | (filtered_df["remote_password"].str.strip() != "")
            ]

        # Apply Search Query
        if search_query:
            query_lower = search_query.lower()
            filtered_df = filtered_df[
                filtered_df["mac_address"].str.lower().str.contains(query_lower, na=False)
                | filtered_df["current_ip"].str.lower().str.contains(query_lower, na=False)
                | filtered_df["ip_addresses"].str.lower().str.contains(query_lower, na=False)
                | filtered_df["vendor"].str.lower().str.contains(query_lower, na=False)
                | filtered_df["hostname"].str.lower().str.contains(query_lower, na=False)
                | filtered_df["custom_name"].str.lower().str.contains(query_lower, na=False)
                | filtered_df["remote_user"].str.lower().str.contains(query_lower, na=False)
                | filtered_df["notes"].str.lower().str.contains(query_lower, na=False)
            ]

        display_df = filtered_df.copy()
        if mask_passwords:
            display_df["display_password"] = display_df["remote_password"].apply(
                lambda p: "••••••••" if (p and str(p).strip()) else ""
            )
        else:
            display_df["display_password"] = display_df["remote_password"]

        st.caption(
            "💡 **Tip:** Double click on **Custom Display Name**, **Remote User**, **Remote Password**, or **Notes** to edit. Click **Save Changes** below to persist."
        )

        edited_df = st.data_editor(
            display_df,
            column_config={
                "status": st.column_config.TextColumn("Status", disabled=True),
                "current_ip": st.column_config.TextColumn("Active IP", disabled=True),
                "vendor": st.column_config.TextColumn("Hardware Vendor", disabled=True),
                "hostname": st.column_config.TextColumn("NetBIOS Hostname", disabled=True),
                "custom_name": st.column_config.TextColumn("Custom Display Name"),
                "remote_user": st.column_config.TextColumn("Remote User"),
                "remote_password": None if mask_passwords else st.column_config.TextColumn("Remote Password"),
                "display_password": st.column_config.TextColumn("Password (Masked)", disabled=True) if mask_passwords else None,
                "notes": st.column_config.TextColumn("Notes / Location"),
                "mac_address": st.column_config.TextColumn("MAC Address", disabled=True),
                "ip_addresses": st.column_config.TextColumn("Historical IP(s)", disabled=True),
                "ip_count": None,
                "first_seen": st.column_config.TextColumn("First Seen", disabled=True),
                "last_seen": st.column_config.TextColumn("Last Active", disabled=True),
            },
            hide_index=True,
            use_container_width=True,
            key="devices_editor",
        )

        # Save Button
        if st.button("💾 Save Credentials & Custom Names to Database", type="primary"):
            updated_count = 0
            for _, row in edited_df.iterrows():
                # If masked, preserve existing password unless unmasked edit
                pwd = str(row.get("remote_password", "") or "")
                update_device_credentials(
                    mac=row["mac_address"],
                    custom_name=str(row.get("custom_name", "") or ""),
                    remote_user=str(row.get("remote_user", "") or ""),
                    remote_password=pwd,
                    notes=str(row.get("notes", "") or ""),
                )
                updated_count += 1
            st.success(f"✅ Successfully saved details for {updated_count} devices!")
            st.rerun()

        # ----------------- QUICK REMOTE ACTION DRAWER -----------------
        st.markdown("---")
        with st.expander("⚡ **Quick Remote Connect & Web Admin Access**", expanded=False):
            st.write("Generate one-click remote connections for any device on your network:")
            active_options = df_cached[df_cached["current_ip"] != ""].copy()
            if not active_options.empty:
                active_options["label"] = active_options.apply(
                    lambda r: f"{r['current_ip']} | {r['custom_name'] or r['hostname']} ({r['vendor'] or 'Generic'}) [{r['status']}]",
                    axis=1,
                )
                selected_label = st.selectbox("Select Target Device:", active_options["label"].tolist())
                target_row = active_options[active_options["label"] == selected_label].iloc[0]
                target_ip = target_row["current_ip"]
                target_user = target_row.get("remote_user", "")

                act_col1, act_col2, act_col3 = st.columns(3)
                with act_col1:
                    # Generate .RDP file download
                    rdp_content = f"full address:s:{target_ip}\r\nprompt for credentials:i:1\r\nadministrative session:i:1\r\nscreen mode id:i:2\r\n"
                    if target_user:
                        rdp_content += f"username:s:{target_user}\r\n"

                    st.download_button(
                        label=f"🖥️ Download .RDP Shortcut ({target_ip})",
                        data=rdp_content.encode("utf-8"),
                        file_name=f"connect_{target_ip.replace('.', '_')}.rdp",
                        mime="application/x-rdp",
                        use_container_width=True,
                    )
                with act_col2:
                    st.link_button(
                        f"🌐 Open HTTP Web Admin (:{target_ip})",
                        f"http://{target_ip}",
                        use_container_width=True,
                    )
                with act_col3:
                    st.link_button(
                        f"🔒 Open HTTPS Web Admin (:{target_ip})",
                        f"https://{target_ip}",
                        use_container_width=True,
                    )
    else:
        st.info("No records in cache yet. Click 'Run Scan Now' in the sidebar to discover devices.")


# ----------------- TAB 2: AVAILABLE (FREE) IPS -----------------
with tab_free:
    if not df_free.empty:
        # Get unique subnets
        available_subnets = ["All Subnets"] + sorted(list(df_free["subnet"].unique()))
        f_col1, f_col2, f_col3 = st.columns([2, 1, 1])

        with f_col1:
            selected_sub = st.selectbox("Filter by Subnet Pool:", available_subnets)
        with f_col2:
            free_search = st.text_input("Filter IP Address:", "", placeholder="e.g. 1.55.2.5")
        with f_col3:
            csv_free_data = df_free.to_csv(index=False).encode("utf-8")
            st.download_button(
                label="📥 Export Free IPs (CSV)",
                data=csv_free_data,
                file_name=f"free_ips_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv",
                mime="text/csv",
                use_container_width=True,
            )

        df_free_view = df_free.copy()
        if selected_sub != "All Subnets":
            df_free_view = df_free_view[df_free_view["subnet"] == selected_sub]
        if free_search:
            df_free_view = df_free_view[df_free_view["ip_address"].str.contains(free_search, na=False)]

        st.write(
            f"Showing **{len(df_free_view)}** available free IPs (out of {len(df_free)} total unassigned IPs)."
        )

        st.dataframe(
            df_free_view.rename(columns={
                "ip_address": "Available Unassigned IP",
                "subnet": "Subnet Pool",
                "last_checked": "Last Scan Timestamp",
            }),
            use_container_width=True,
            hide_index=True,
        )
    else:
        st.info("No available IPs cached yet. Run a scan to discover and record available IP addresses.")


# ----------------- TAB 3: NETWORK ADMIN TOOLS -----------------
with tab_tools:
    st.subheader("🛠️ Network Diagnostic & Remote Admin Toolbox")

    tool_t1, tool_t2, tool_t3 = st.tabs([
        "🔍 Port & Service Auditor",
        "⚡ Wake-on-LAN (WOL)",
        "📶 Live ICMP Ping Test",
    ])

    # 1. Port Auditor
    with tool_t1:
        st.markdown("Audit common administrative ports on any device (SSH, HTTP, HTTPS, SMB, RDP, DNS, Printer).")
        p_col1, p_col2 = st.columns([3, 1])
        with p_col1:
            target_audit_ip = st.text_input("Host IP to Audit:", value="1.55.2.7")
        with p_col2:
            audit_btn = st.button("Audit Ports Now", type="primary", use_container_width=True)

        if audit_btn and target_audit_ip:
            with st.spinner(f"Probing administrative ports on {target_audit_ip}..."):
                port_results = asyncio.run(audit_host_ports(target_audit_ip.strip()))

                res_data = []
                for p_num, (p_name, is_open) in port_results.items():
                    res_data.append({
                        "Port": p_num,
                        "Service": p_name,
                        "State": "🟢 OPEN" if is_open else "🔴 Closed",
                    })
                st.dataframe(pd.DataFrame(res_data), use_container_width=True, hide_index=True)

    # 2. Wake-on-LAN
    with tool_t2:
        st.markdown("Send a Wake-on-LAN (Magic Packet) to power on sleeping computers across your network.")
        wol_col1, wol_col2 = st.columns([3, 1])
        with wol_col1:
            wol_target_mac = st.text_input("Target Computer MAC Address:", placeholder="e.g. 18-03-73-45-ac-65")
        with wol_col2:
            wol_btn = st.button("⚡ Send Wake-on-LAN Packet", type="primary", use_container_width=True)

        if wol_btn and wol_target_mac:
            success = send_wake_on_lan(wol_target_mac.strip())
            if success:
                st.success(f"🚀 Magic Packet broadcast successfully sent to MAC `{wol_target_mac}`!")
            else:
                st.error("Invalid MAC address format. Please provide a standard 12-hex-digit MAC.")

    # 3. Live Ping
    with tool_t3:
        st.markdown("Test live connectivity and latency directly from this server to any IP address.")
        ping_col1, ping_col2 = st.columns([3, 1])
        with ping_col1:
            ping_ip = st.text_input("Target IP for Ping:", value="1.55.2.1")
        with ping_col2:
            ping_btn = st.button("Ping Host", type="primary", use_container_width=True)

        if ping_btn and ping_ip:
            with st.spinner(f"Pinging {ping_ip}..."):
                res = run_live_ping(ping_ip.strip(), count=4)
                if res["alive"]:
                    st.success(f"Host {ping_ip} is ONLINE & Responding!")
                else:
                    st.error(f"Host {ping_ip} did not reply (Request timed out or unreachable).")
                st.code(res["output"], language="text")


# ----------------- TAB 4: REPORTS & MAINTENANCE -----------------
with tab_maintenance:
    st.subheader("📊 Executive Reports & Maintenance")

    st.markdown("#### 📥 Export Network Inventory")
    exp_col1, exp_col2, exp_col3 = st.columns(3)

    with exp_col1:
        # Microsoft Word (.docx) Landscape
        word_buf = generate_word_report(df_cached, subnets_input.replace("\n", ", "))
        st.download_button(
            label="📄 Export Word (.docx Landscape)",
            data=word_buf,
            file_name=f"network_inventory_{datetime.now().strftime('%Y%m%d_%H%M%S')}.docx",
            mime="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            use_container_width=True,
        )

    with exp_col2:
        # Microsoft Excel (.xlsx) Formatted
        excel_buf = generate_excel_report(df_cached, df_free, subnets_input.replace("\n", ", "))
        st.download_button(
            label="📊 Export Excel (.xlsx Styled)",
            data=excel_buf,
            file_name=f"network_inventory_{datetime.now().strftime('%Y%m%d_%H%M%S')}.xlsx",
            mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            use_container_width=True,
        )

    with exp_col3:
        # CSV Export
        dev_csv = df_cached.to_csv(index=False).encode("utf-8")
        st.download_button(
            label="📑 Export Devices (.csv)",
            data=dev_csv,
            file_name=f"devices_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv",
            mime="text/csv",
            use_container_width=True,
        )

    st.markdown("---")
    st.markdown("#### 🧹 Database Cleanup & Maintenance")
    clean_col1, clean_col2 = st.columns(2)

    with clean_col1:
        st.write("**Prune Stale Offline Devices**")
        prune_days = st.selectbox("Prune devices offline for more than:", [30, 60, 90, 180], index=0)
        if st.button("🗑️ Prune Stale Devices", type="secondary"):
            deleted_count = prune_offline_devices(days=prune_days)
            st.success(f"Pruned {deleted_count} stale devices from database.")
            st.rerun()

    with clean_col2:
        st.write("**Delete Specific Device**")
        if not df_cached.empty:
            mac_options = [
                f"{r['mac_address']} - {r['current_ip']} ({r['custom_name'] or r['hostname']})"
                for _, r in df_cached.iterrows()
            ]
            selected_dev_to_delete = st.selectbox("Choose Device to Delete:", mac_options)
            if st.button("❌ Delete Selected Device", type="secondary"):
                selected_mac = selected_dev_to_delete.split(" - ")[0]
                delete_devices([selected_mac])
                st.success(f"Device {selected_mac} deleted.")
                st.rerun()
