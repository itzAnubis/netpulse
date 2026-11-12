import asyncio
from datetime import datetime
import time
import pandas as pd
import streamlit as st
from streamlit_autorefresh import st_autorefresh

import access_control
import auth
from config import DEFAULT_CIDRS, SERVICE_CLIENT_PERSIST_SECONDS, SESSION_REFRESH_SECONDS
from db import (
    create_access_policy,
    delete_access_policy,
    delete_devices,
    detect_ip_conflicts,
    get_access_policy,
    get_all_devices,
    get_cached_free_ips,
    get_device_index,
    get_enabled_access_policies,
    get_inventory_summary,
    get_known_service_clients,
    get_login_attempts,
    get_policy_summary,
    get_recent_discoveries,
    get_recent_events,
    get_service_activity,
    get_subnet_utilization,
    init_db,
    list_access_policies,
    log_event,
    prune_offline_devices,
    record_service_clients,
    save_free_ips,
    set_access_policy_enabled,
    set_access_policy_result,
    update_access_policy_ip,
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
from sessions import clients_for_storage, get_snapshot

# ----------------- PAGE CONFIG -----------------
st.set_page_config(
    page_title="Network Inventory & Remote Access",
    page_icon="🌐",
    layout="wide",
    initial_sidebar_state="expanded",
)

# Initialize Database Schema & Cache
init_db()

# Local username/password gate (offline; no OIDC or external provider).
auth.require_login()
current_user = auth.current_user() or {}
is_admin_user = auth.is_admin()

st.title("🌐 Network Device Inventory & Remote Access Assistant")


def _humanize_age(timestamp: str) -> str:
    """Returns a compact age such as '12m', '5h', or '3d' for a local timestamp."""
    try:
        then = datetime.strptime(str(timestamp), "%Y-%m-%d %H:%M:%S")
    except (TypeError, ValueError):
        return "unknown"
    seconds = int((datetime.now() - then).total_seconds())
    if seconds < 60:
        return "just now" if seconds < 0 else f"{seconds}s"
    if seconds < 3600:
        return f"{seconds // 60}m"
    if seconds < 86400:
        return f"{seconds // 3600}h"
    return f"{seconds // 86400}d"


# ----------------- SIDEBAR -----------------
with st.sidebar:
    st.caption(f"👤 **{current_user.get('username', '')}** — {current_user.get('role', '')}")
    if st.button("🚪 Log out", use_container_width=True):
        auth.logout()
        st.rerun()
    st.markdown("---")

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
    auto_scan = st.checkbox("Enable Auto-Scan Timer", value=False, disabled=not is_admin_user)
    interval_minutes = st.number_input(
        "Scan Interval (Minutes):", min_value=1, max_value=60, value=5, disabled=not is_admin_user
    )

    manual_scan = st.button(
        "🚀 Run Scan Now",
        type="primary",
        use_container_width=True,
        disabled=not is_admin_user,
    )
    st.caption("🔒 Offline mode: no cloud lookups or external services.")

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

should_run_scan = is_admin_user and (manual_scan or timer_fired)


def execute_scan(target_cidrs):
    if not is_admin_user:
        st.error("Administrator role required to run scans.")
        return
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

# ----------------- LOCAL SERVICES / LIVE CLIENTS -----------------


def _listener_rows(snapshot):
    return [
        {
            "Local Port": row["local_port"],
            "Bind Address": row["local_address"],
            "Exposure": row.get("exposure", ""),
            "Process": row.get("process_name", ""),
            "PID": row.get("pid", 0),
        }
        for row in snapshot.get("listeners", [])
    ]


def _client_rows(snapshot):
    rows = []
    for row in snapshot.get("clients", []):
        rows.append(
            {
                "Local Port": row["local_port"],
                "Remote IP": row["remote_address"],
                "Remote Port": row["remote_port"],
                "MAC": row.get("mac_address", ""),
                "Vendor": row.get("vendor", ""),
                "Device": row.get("device_name", ""),
                "Process": row.get("process_name", ""),
                "State": row["state"],
            }
        )
    return rows


@st.fragment(run_every=SESSION_REFRESH_SECONDS)
def _live_services_fragment(port_filter):
    if not auth.touch_session():
        st.rerun()

    snapshot = get_snapshot(get_device_index())
    st.session_state["live_snapshot"] = snapshot
    listeners = snapshot.get("listeners", [])
    clients = snapshot.get("clients", [])
    if port_filter:
        listeners = [row for row in listeners if row["local_port"] == port_filter]
        clients = [row for row in clients if row["local_port"] == port_filter]

    st.caption(f"Live snapshot: {snapshot['timestamp']} (refreshes every {SESSION_REFRESH_SECONDS}s)")

    st.markdown("**Listening TCP services on this PC**")
    listener_rows = _listener_rows({"listeners": listeners})
    if listener_rows:
        st.dataframe(pd.DataFrame(listener_rows), use_container_width=True, hide_index=True)
    else:
        st.info("No matching listeners found.")

    st.markdown("**Clients currently connected to local services**")
    client_rows = _client_rows({"clients": clients})
    if not client_rows:
        st.info("No remote clients are connected right now.")
        return

    st.dataframe(pd.DataFrame(client_rows), use_container_width=True, hide_index=True)

    # Persist a throttled history snapshot for the "known clients" view.
    now = time.time()
    last_persist = float(st.session_state.get("last_client_persist", 0))
    if now - last_persist >= SERVICE_CLIENT_PERSIST_SECONDS:
        record_service_clients(clients_for_storage({"clients": snapshot.get("clients", [])}))
        st.session_state["last_client_persist"] = now

    if is_admin_user:
        labels = [
            f"{row['local_port']} ← {row['remote_address']} "
            f"({row.get('device_name') or row.get('vendor') or 'unknown device'})"
            for row in clients
        ]
        selected = st.selectbox("Select a client to block", labels, key="block_client_select")
        if st.button("⛔ Block selected client", key="block_client_button", type="secondary"):
            row = clients[labels.index(selected)]
            dashboard_port = int(st.get_option("server.port") or 8501)
            if not row.get("remote_address"):
                st.error("This client has no usable remote IP.")
            elif row["local_port"] == dashboard_port:
                st.error("Refusing to block the dashboard's own port. Use a different local port.")
            elif not access_control.is_windows_admin():
                st.error("Restart the dashboard as Administrator to apply firewall rules.")
            else:
                policy_id = create_access_policy(
                    row.get("mac_address", ""),
                    row["remote_address"],
                    row["local_port"],
                    note=f"Blocked from Services tab ({row.get('process_name', '')})",
                )
                policy = get_access_policy(policy_id)
                if not policy:
                    st.error("Could not create the access policy.")
                else:
                    ok, message = access_control.apply_policy(policy)
                    set_access_policy_result(
                        policy_id, access_control.rule_name(policy_id), "" if ok else message
                    )
                    log_event(
                        "info" if ok else "error",
                        "access",
                        f"Block client {row['remote_address']} on port {row['local_port']}: "
                        f"{'applied' if ok else message}",
                        row.get("mac_address", ""),
                        row["remote_address"],
                        row["local_port"],
                    )
                    if ok:
                        st.success(
                            f"Blocked {row['remote_address']} on port {row['local_port']}."
                        )
                    else:
                        st.error(message)


# ----------------- TABS ARCHITECTURE -----------------
tab_dashboard, tab_devices, tab_services, tab_free, tab_tools, tab_access, tab_maintenance = st.tabs([
    "📊 Overview",
    "🖥️ Device Inventory & Remote Access",
    "🔌 Services & Clients",
    "🟢 Available (Free) IPs",
    "🛠️ Network Admin Tools",
    "⛔ Access Control",
    "📊 Reports & Maintenance",
])


# ----------------- TAB 0: OVERVIEW DASHBOARD -----------------
with tab_dashboard:
    st.subheader("📊 Network Overview")
    summary = get_inventory_summary()
    utilization_df = get_subnet_utilization()
    policy_summary = get_policy_summary()
    discoveries_df = get_recent_discoveries(7)
    service_activity_df = get_service_activity(8)
    dashboard_events_df = get_recent_events(10)

    total_devices = int(summary["total_devices"])
    online_count = int(summary["online"])
    offline_count = int(summary["offline"])
    conflicts_count = len(df_conflicts)
    last_scan = str(summary.get("last_scan") or "")

    dashboard_admin = access_control.is_windows_admin()
    stale_scan = False
    if last_scan:
        try:
            stale_scan = (
                datetime.now() - datetime.strptime(last_scan, "%Y-%m-%d %H:%M:%S")
            ).total_seconds() > 86400
        except ValueError:
            stale_scan = False

    status_parts = [
        f"👤 **{current_user.get('username', '')}** ({current_user.get('role', '')})",
        f"🛡️ Firewall: {'**elevated**' if dashboard_admin else '**read-only** (not elevated)'}",
    ]
    if last_scan:
        age_text = _humanize_age(last_scan)
        if age_text != "just now":
            age_text = f"{age_text} ago"
        status_parts.append(f"🕒 Last scan: **{last_scan}** ({age_text})")
    else:
        status_parts.append("🕒 Last scan: **never**")
    st.markdown(" · ".join(status_parts))

    if not last_scan:
        st.info("Run **🚀 Run Scan Now** in the sidebar to populate the dashboard.")
    elif stale_scan:
        st.warning(
            f"The inventory is {_humanize_age(last_scan)} old. Run a scan for current data.",
            icon="⏳",
        )

    # KPI cards
    online_pct = round((online_count / total_devices) * 100, 1) if total_devices else 0.0
    k1, k2, k3, k4 = st.columns(4)
    k1.metric("📦 Tracked Devices", total_devices)
    k2.metric(
        "🟢 Online Now",
        online_count,
        delta=f"{online_pct}% of inventory",
        delta_color="off",
    )
    k3.metric("🔴 Offline", offline_count)
    k4.metric("🆓 Available Free IPs", len(df_free))

    k5, k6, k7, k8 = st.columns(4)
    k5.metric(
        "⚠️ IP Conflicts",
        conflicts_count,
        delta="Action needed" if conflicts_count else "None",
        delta_color="inverse" if conflicts_count else "off",
    )
    k6.metric(
        "⛔ Enabled Policies",
        policy_summary["enabled"],
        delta=f"{policy_summary['applied']} applied",
        delta_color="off",
    )
    k7.metric(
        "🔑 Devices With Credentials",
        summary["with_credentials"],
        delta=f"{summary['missing_credentials']} missing",
        delta_color="off",
    )
    k8.metric("🆕 New in 24h", summary["new_24h"])

    if conflicts_count > 0:
        with st.expander("🚨 **CRITICAL: IP Conflicts Detected on the Network**", expanded=True):
            st.error(
                "The following IP addresses are claimed by multiple distinct MAC addresses at the same time!"
            )
            st.dataframe(df_conflicts, width="stretch", hide_index=True)

    # Network health
    st.markdown("---")
    health_left, health_right = st.columns(2)
    with health_left:
        st.markdown("##### 🧮 Subnet Utilization")
        if utilization_df.empty:
            st.caption("No subnet data yet. Run a scan to populate used/free address counts.")
        else:
            st.dataframe(
                utilization_df.rename(
                    columns={
                        "subnet": "Subnet",
                        "used": "Used",
                        "free": "Free",
                        "total": "Total",
                        "pct_used": "% Used",
                        "last_checked": "Last Scanned",
                    }
                ),
                width="stretch",
                hide_index=True,
            )
            st.caption(
                "Used counts include every IP recorded in the inventory, even addresses last held by offline devices."
            )
            st.bar_chart(
                utilization_df.set_index("subnet")[["used", "free"]],
                horizontal=True,
                height=220,
            )

    with health_right:
        st.markdown("##### 🏷️ Device Makeup")
        if df_cached.empty:
            st.caption("No devices discovered yet.")
        else:
            vendor_series = (
                df_cached["vendor"]
                .fillna("")
                .astype(str)
                .str.strip()
                .replace({"": "Unknown", "Generic Device": "Unknown"})
            )
            vendor_counts = vendor_series.value_counts()
            if len(vendor_counts) > 8:
                top_vendors = vendor_counts.head(8).copy()
                top_vendors.loc["Other"] = int(vendor_counts.iloc[8:].sum())
                vendor_counts = top_vendors
            st.caption(f"{summary['vendor_count']} distinct vendors detected")
            st.bar_chart(vendor_counts.rename("Devices"), height=240)
            st.bar_chart(
                df_cached["status"].value_counts().rename("Devices"),
                horizontal=True,
                height=120,
            )

    # Needs attention
    st.markdown("---")
    st.markdown("##### 🚩 Needs Attention")
    attention_rows = []

    def _attention_row(area, count, where):
        attention_rows.append(
            {
                "Status": "⚠️" if int(count) else "✅",
                "Check": area,
                "Count": int(count),
                "Where to fix": where,
            }
        )

    _attention_row(
        "IP conflicts (one IP claimed by multiple MACs)",
        conflicts_count,
        "Conflict table above / Device Inventory",
    )
    _attention_row(
        "Firewall policies reporting an error",
        policy_summary["failed"],
        "⛔ Access Control",
    )
    _attention_row(
        "Devices offline longer than 30 days",
        summary["stale_offline_30d"],
        "📊 Reports & Maintenance → Prune",
    )
    _attention_row(
        "Devices without vendor information",
        summary["missing_vendor"],
        "🖥️ Device Inventory",
    )
    _attention_row(
        "Devices without a hostname or custom name",
        summary["missing_hostname"],
        "🖥️ Device Inventory → Custom Display Name",
    )
    _attention_row(
        "Devices without stored remote credentials",
        summary["missing_credentials"],
        "🖥️ Device Inventory → Remote User/Password",
    )
    _attention_row(
        "Inventory older than 24 hours",
        1 if stale_scan else 0,
        "Sidebar → Run Scan Now",
    )
    _attention_row(
        "Dashboard not elevated (firewall changes disabled)",
        0 if dashboard_admin else 1,
        "Start with run_server_admin.vbs",
    )
    st.dataframe(pd.DataFrame(attention_rows), width="stretch", hide_index=True)

    # Recent activity
    st.markdown("---")
    st.markdown("##### 🕒 Recent Activity")
    activity_left, activity_right = st.columns(2)
    with activity_left:
        st.markdown("**Newly discovered devices (7 days)**")
        if discoveries_df.empty:
            st.caption("No devices were first seen in the last 7 days.")
        else:
            st.dataframe(
                discoveries_df.rename(
                    columns={
                        "mac_address": "MAC",
                        "ip_address": "IP",
                        "hostname": "Hostname",
                        "vendor": "Vendor",
                        "custom_name": "Custom Name",
                        "status": "Status",
                        "first_seen": "First Seen",
                        "last_seen": "Last Seen",
                    }
                ),
                width="stretch",
                hide_index=True,
            )

        snapshot = st.session_state.get("live_snapshot")
        if isinstance(snapshot, dict):
            st.caption(
                f"🔌 Live services at {snapshot.get('timestamp', '')}: "
                f"{len(snapshot.get('listeners', []))} listener(s), "
                f"{len(snapshot.get('clients', []))} client(s). See the Services tab."
            )
        else:
            st.caption(
                "🔌 Live listeners and clients appear here after the Services tab refreshes."
            )

    with activity_right:
        st.markdown("**Busiest local service ports**")
        if service_activity_df.empty:
            st.caption("No client history recorded yet.")
        else:
            st.dataframe(
                service_activity_df.rename(
                    columns={
                        "local_port": "Local Port",
                        "process_name": "Process",
                        "client_count": "Clients",
                        "last_seen": "Last Seen",
                    }
                ),
                width="stretch",
                hide_index=True,
            )

    st.markdown("**Recent audit events**")
    if dashboard_events_df.empty:
        st.caption("No events recorded yet.")
    else:
        st.dataframe(
            dashboard_events_df.rename(
                columns={
                    "ts": "Time",
                    "level": "Level",
                    "category": "Category",
                    "message": "Message",
                    "mac_address": "MAC",
                    "ip_address": "IP",
                    "port": "Port",
                }
            ),
            width="stretch",
            hide_index=True,
        )

    # Admin-only section
    if is_admin_user:
        st.markdown("---")
        st.markdown("##### 🔐 Firewall & Accounts (admin)")
        p1, p2, p3, p4, p5 = st.columns(5)
        p1.metric("Policies", policy_summary["total"])
        p2.metric("Enabled", policy_summary["enabled"])
        p3.metric("Applied", policy_summary["applied"])
        p4.metric("Failed", policy_summary["failed"])
        p5.metric("Disabled", policy_summary["disabled"])

        users_df = pd.DataFrame(auth.list_users())
        if users_df.empty:
            st.caption("No local users found.")
        else:
            st.dataframe(
                users_df.rename(
                    columns={
                        "username": "Username",
                        "role": "Role",
                        "disabled": "Disabled",
                        "created_at": "Created",
                        "last_login": "Last Login",
                    }
                ),
                width="stretch",
                hide_index=True,
            )

        attempts_df = get_login_attempts()
        if not attempts_df.empty:
            st.caption("Failed sign-in counters")
            st.dataframe(
                attempts_df.rename(
                    columns={
                        "username": "Username",
                        "failures": "Failures",
                        "locked_until": "Locked Until",
                        "last_failure": "Last Failure",
                    }
                ),
                width="stretch",
                hide_index=True,
            )
    else:
        st.caption(
            "🔐 Firewall policy and local account details are visible to administrator accounts."
        )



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
            mask_passwords = st.checkbox(
                "🔒 Mask Passwords", value=True, disabled=not is_admin_user
            )
        if not is_admin_user:
            mask_passwords = True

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
        if not is_admin_user:
            # Never send stored passwords to a viewer's browser, even in hidden columns.
            display_df = display_df.drop(columns=["remote_password"], errors="ignore")
        if mask_passwords:
            # Viewer frames no longer carry remote_password, so mask from the source frame.
            password_values = (
                filtered_df["remote_password"]
                if "remote_password" in filtered_df.columns
                else pd.Series("", index=filtered_df.index, dtype=object)
            )
            display_df["display_password"] = password_values.apply(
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
                "remote_password": None if (mask_passwords or not is_admin_user) else st.column_config.TextColumn("Remote Password"),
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
            disabled=not is_admin_user,
        )

        # Save Button
        if is_admin_user and st.button("💾 Save Credentials & Custom Names to Database", type="primary"):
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


# ----------------- TAB: SERVICES & LIVE CLIENTS -----------------
with tab_services:
    st.subheader("🔌 Local Services & Connected Clients")
    st.caption(
        "See which apps on this PC are listening, and which LAN devices are connected to them. "
        "Remote IPs are matched to MAC addresses through the local ARP cache."
    )

    s_col1, s_col2 = st.columns([1, 3])
    with s_col1:
        port_filter_input = st.number_input(
            "Filter local port (0 = all)",
            min_value=0,
            max_value=65535,
            value=0,
            step=1,
            help="Use 8080 to focus on a specific hosted app.",
        )
    with s_col2:
        st.info(
            "Blocking requires the dashboard to run as Administrator and only blocks traffic "
            "to or from this PC. Existing TCP sessions may survive until they close.",
            icon="ℹ️",
        )

    port_filter = int(port_filter_input) or None
    _live_services_fragment(port_filter)

    st.markdown("---")
    with st.expander("📜 Known client history (persisted)"):
        df_known = get_known_service_clients(port_filter)
        if df_known.empty:
            st.info("No client history recorded yet.")
        else:
            display_known = df_known.rename(
                columns={
                    "local_port": "Local Port",
                    "remote_ip": "Remote IP",
                    "mac_address": "MAC",
                    "process_name": "Process",
                    "device_name": "Known Device",
                    "vendor": "Vendor",
                    "first_seen": "First Seen",
                    "last_seen": "Last Seen",
                }
            )
            st.dataframe(display_known, use_container_width=True, hide_index=True)
            st.download_button(
                "📥 Export client history (CSV)",
                data=df_known.to_csv(index=False).encode("utf-8"),
                file_name=f"service_clients_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv",
                mime="text/csv",
                use_container_width=True,
            )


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


# ----------------- TAB: ACCESS CONTROL -----------------
with tab_access:
    st.subheader("⛔ Access Control (Windows Firewall)")
    st.caption(
        "Policies block a remote device from reaching a local TCP port, or all local ports. "
        "Rules are stored in SQLite and applied with Windows Firewall."
    )

    windows_admin = access_control.is_windows_admin()
    if not windows_admin:
        st.warning(
            "The dashboard is not running as Administrator. Policy actions are read-only. "
            "Start Streamlit from an elevated terminal to apply or remove firewall rules.",
            icon="🔒",
        )
    if not is_admin_user:
        st.info("Viewer role: access-control changes require an administrator account.", icon="👤")

    policies_df = list_access_policies()

    with st.expander("➕ Create a policy manually"):
        with st.form("manual_policy_form"):
            policy_ip = st.text_input("Remote IP", placeholder="192.168.1.50")
            policy_port = st.number_input(
                "Local port (0 = all local ports)", min_value=0, max_value=65535, value=8080
            )
            policy_note = st.text_input("Note", placeholder="Optional reason")
            create_policy_submit = st.form_submit_button("Create policy", type="primary")
        if create_policy_submit:
            port_value = int(policy_port) or None
            ok, message = access_control.validate_policy(policy_ip, port_value)
            if not ok:
                st.error(message)
            else:
                policy_id = create_access_policy(
                    "", policy_ip.strip(), port_value, note=policy_note
                )
                policy = get_access_policy(policy_id)
                if policy and windows_admin:
                    ok, message = access_control.apply_policy(policy)
                    set_access_policy_result(
                        policy_id, access_control.rule_name(policy_id), "" if ok else message
                    )
                    log_event(
                        "info" if ok else "error",
                        "access",
                        f"Manual policy #{policy_id} created: {'applied' if ok else message}",
                        "",
                        policy_ip.strip(),
                        port_value,
                    )
                    if ok:
                        st.success(f"Policy #{policy_id} created and applied.")
                    else:
                        st.error(message)
                else:
                    st.info(
                        f"Policy #{policy_id} saved. It will be applied when the dashboard runs as Administrator."
                    )
                st.rerun()

    st.markdown("#### Stored policies")
    if policies_df.empty:
        st.info("No policies yet. Use the Services tab to block a connected client.")
    else:
        display_policies = policies_df.rename(
            columns={
                "id": "ID",
                "mac_address": "MAC",
                "ip_address": "Remote IP",
                "port": "Local Port",
                "direction": "Direction",
                "enabled": "Desired",
                "rule_name": "Rule",
                "note": "Note",
                "created_at": "Created",
                "updated_at": "Updated",
                "last_error": "Last Error",
            }
        )
        st.dataframe(display_policies, use_container_width=True, hide_index=True)

        policy_labels = {
            f"#{int(row.id)} — {access_control.describe_policy(row._asdict() if hasattr(row, '_asdict') else row.to_dict())}": int(row.id)
            for row in policies_df.itertuples(index=False)
        }
        selected_label = st.selectbox("Select policy", list(policy_labels.keys()), key="access_policy_select")
        selected_policy_id = policy_labels[selected_label]
        selected_policy = get_access_policy(selected_policy_id)

        if selected_policy:
            pc1, pc2, pc3 = st.columns(3)
            with pc1:
                if st.button(
                    "✅ Apply / re-apply",
                    key="access_apply",
                    disabled=not (is_admin_user and windows_admin),
                    use_container_width=True,
                ):
                    ok, message = access_control.apply_policy(selected_policy)
                    set_access_policy_result(
                        selected_policy_id,
                        access_control.rule_name(selected_policy_id),
                        "" if ok else message,
                    )
                    if ok:
                        set_access_policy_enabled(selected_policy_id, True)
                    log_event(
                        "info" if ok else "error",
                        "access",
                        f"Policy #{selected_policy_id} applied: {'ok' if ok else message}",
                        str(selected_policy.get("mac_address", "")),
                        str(selected_policy.get("ip_address", "")),
                        selected_policy.get("port"),
                    )
                    st.rerun()
            with pc2:
                if st.button(
                    "🟢 Disable & remove",
                    key="access_disable",
                    disabled=not (is_admin_user and windows_admin),
                    use_container_width=True,
                ):
                    ok, message = access_control.remove_policy(selected_policy_id)
                    set_access_policy_enabled(selected_policy_id, False)
                    set_access_policy_result(
                        selected_policy_id, "", "" if ok else message
                    )
                    log_event(
                        "info" if ok else "error",
                        "access",
                        f"Policy #{selected_policy_id} removed: {'ok' if ok else message}",
                        str(selected_policy.get("mac_address", "")),
                        str(selected_policy.get("ip_address", "")),
                        selected_policy.get("port"),
                    )
                    st.rerun()
            with pc3:
                if st.button(
                    "🗑️ Delete policy",
                    key="access_delete",
                    disabled=not (is_admin_user and windows_admin),
                    use_container_width=True,
                ):
                    ok, message = access_control.remove_policy(selected_policy_id)
                    if not ok:
                        st.error(f"Firewall rule was not removed; policy kept. {message}")
                    else:
                        delete_access_policy(selected_policy_id)
                        log_event(
                            "info",
                            "access",
                            f"Policy #{selected_policy_id} deleted.",
                            str(selected_policy.get("mac_address", "")),
                            str(selected_policy.get("ip_address", "")),
                            selected_policy.get("port"),
                        )
                        st.rerun()

    st.markdown("---")
    st.markdown("#### Maintenance")
    mc1, mc2 = st.columns(2)
    with mc1:
        if st.button(
            "🔄 Reconcile all enabled policies",
            disabled=not (is_admin_user and windows_admin),
            use_container_width=True,
        ):
            applied = 0
            failed = 0
            device_index = get_device_index()
            for policy in get_enabled_access_policies():
                mac = str(policy.get("mac_address") or "")
                if mac:
                    current_ip = device_index.get("by_mac", {}).get(mac, {}).get("current_ip")
                    if current_ip and current_ip != policy.get("ip_address"):
                        update_access_policy_ip(int(policy["id"]), current_ip)
                        policy["ip_address"] = current_ip
                ok, message = access_control.apply_policy(policy)
                set_access_policy_result(
                    int(policy["id"]),
                    access_control.rule_name(int(policy["id"])),
                    "" if ok else message,
                )
                applied += 1 if ok else 0
                failed += 0 if ok else 1
            log_event("info", "access", f"Reconcile complete: {applied} applied, {failed} failed.")
            if failed:
                st.warning(f"Applied {applied} policy(ies); {failed} failed. Check the table.")
            else:
                st.success(f"Applied {applied} policy(ies).")
            st.rerun()
    with mc2:
        confirm_remove = st.checkbox("I understand this removes every NetInv firewall rule.", key="confirm_remove_all")
        if st.button(
            "🧹 Remove all NetInv rules",
            disabled=not (is_admin_user and windows_admin and confirm_remove),
            use_container_width=True,
        ):
            ok, message = access_control.remove_all_managed_rules()
            if ok:
                for policy in get_enabled_access_policies():
                    set_access_policy_enabled(int(policy["id"]), False)
                log_event("warning", "access", "Removed all NetInv firewall rules.")
                st.success("All NetInv firewall rules removed.")
            else:
                st.error(message)
            st.rerun()

    with st.expander("🛡️ Managed Windows Firewall rules"):
        managed = access_control.list_managed_rules()
        if managed:
            st.write(managed)
        else:
            st.caption("No NetInv rules are currently present (or the app is not elevated).")

    st.markdown("---")
    st.markdown("#### Audit log")
    df_events = get_recent_events(50)
    if df_events.empty:
        st.caption("No events recorded yet.")
    else:
        st.dataframe(
            df_events.rename(
                columns={
                    "ts": "Time",
                    "level": "Level",
                    "category": "Category",
                    "message": "Message",
                    "mac_address": "MAC",
                    "ip_address": "IP",
                    "port": "Port",
                }
            ),
            use_container_width=True,
            hide_index=True,
        )


# ----------------- TAB 4: REPORTS & MAINTENANCE -----------------
with tab_maintenance:
    st.subheader("📊 Executive Reports & Maintenance")

    st.markdown("#### 📥 Export Network Inventory")
    include_credentials = False
    if is_admin_user:
        include_credentials = st.checkbox(
            "🔑 Include plaintext passwords in exports",
            value=False,
            help="Leave this off unless you really need the credentials in the exported file.",
        )
    else:
        st.caption("Passwords are always redacted for viewer accounts.")

    exp_col1, exp_col2, exp_col3 = st.columns(3)

    with exp_col1:
        # Microsoft Word (.docx) Landscape
        word_buf = generate_word_report(
            df_cached,
            subnets_input.replace("\n", ", "),
            include_credentials=include_credentials,
        )
        st.download_button(
            label="📄 Export Word (.docx Landscape)",
            data=word_buf,
            file_name=f"network_inventory_{datetime.now().strftime('%Y%m%d_%H%M%S')}.docx",
            mime="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            use_container_width=True,
        )

    with exp_col2:
        # Microsoft Excel (.xlsx) Formatted
        excel_buf = generate_excel_report(
            df_cached,
            df_free,
            subnets_input.replace("\n", ", "),
            include_credentials=include_credentials,
        )
        st.download_button(
            label="📊 Export Excel (.xlsx Styled)",
            data=excel_buf,
            file_name=f"network_inventory_{datetime.now().strftime('%Y%m%d_%H%M%S')}.xlsx",
            mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            use_container_width=True,
        )

    with exp_col3:
        # CSV Export
        export_df = df_cached.copy()
        if not include_credentials and "remote_password" in export_df.columns:
            export_df["remote_password"] = "••••••••"
        dev_csv = export_df.to_csv(index=False).encode("utf-8")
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
        if st.button(
            "🗑️ Prune Stale Devices",
            type="secondary",
            disabled=not is_admin_user,
        ):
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
            if st.button(
                "❌ Delete Selected Device",
                type="secondary",
                disabled=not is_admin_user,
            ):
                selected_mac = selected_dev_to_delete.split(" - ")[0]
                delete_devices([selected_mac])
                st.success(f"Device {selected_mac} deleted.")
                st.rerun()

    st.markdown("---")
    st.markdown("#### 👥 Local Users")
    if not is_admin_user:
        st.info("Only administrators can manage local user accounts.")
    else:
        users = auth.list_users()
        if users:
            st.dataframe(pd.DataFrame(users), use_container_width=True, hide_index=True)
        else:
            st.caption("No users found.")

        with st.expander("➕ Create user"):
            with st.form("create_user_form"):
                new_username = st.text_input("Username", key="new_user_name")
                new_password = st.text_input("Password", type="password", key="new_user_password")
                new_role = st.selectbox("Role", ["viewer", "admin"], key="new_user_role")
                create_submit = st.form_submit_button("Create user", type="primary")
            if create_submit:
                ok, message = auth.create_user(new_username, new_password, new_role)
                if ok:
                    st.success(f"User '{new_username.strip().lower()}' created.")
                    st.rerun()
                else:
                    st.error(message)

        if users:
            with st.expander("🔑 Reset password / enable or disable"):
                usernames = [str(user["username"]) for user in users]
                selected_username = st.selectbox("Account", usernames, key="manage_user_select")
                reset_password = st.text_input(
                    "New password", type="password", key="reset_user_password"
                )
                user_record = next(
                    (user for user in users if user["username"] == selected_username), {}
                )
                uc1, uc2 = st.columns(2)
                with uc1:
                    if st.button("Reset password", key="reset_user_button", use_container_width=True):
                        ok, message = auth.admin_reset_password(
                            selected_username, reset_password
                        )
                        if ok:
                            st.success(f"Password reset for '{selected_username}'.")
                        else:
                            st.error(message)
                with uc2:
                    toggle_label = (
                        "Enable account" if int(user_record.get("disabled") or 0) else "Disable account"
                    )
                    if st.button(
                        toggle_label,
                        key="toggle_user_button",
                        use_container_width=True,
                        disabled=selected_username == current_user.get("username"),
                    ):
                        ok, message = auth.set_user_disabled(
                            selected_username, not bool(int(user_record.get("disabled") or 0))
                        )
                        if ok:
                            st.success(message or "Account updated.")
                            st.rerun()
                        else:
                            st.error(message)

        with st.expander("🔒 Change my password"):
            with st.form("change_my_password_form"):
                current_password = st.text_input(
                    "Current password", type="password", key="current_password"
                )
                new_password_1 = st.text_input(
                    "New password", type="password", key="change_password_1"
                )
                new_password_2 = st.text_input(
                    "Confirm new password", type="password", key="change_password_2"
                )
                change_submit = st.form_submit_button("Change password", type="primary")
            if change_submit:
                if new_password_1 != new_password_2:
                    st.error("New passwords do not match.")
                else:
                    ok, message = auth.change_password(
                        str(current_user.get("username", "")),
                        current_password,
                        new_password_1,
                    )
                    if ok:
                        st.success("Password changed.")
                    else:
                        st.error(message)
