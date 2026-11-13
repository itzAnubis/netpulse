import asyncio
import ipaddress
from datetime import datetime
import secrets
import time
import winsound
import altair as alt
import numpy as np
import pandas as pd
import streamlit as st
from streamlit_autorefresh import st_autorefresh

import access_control
import auth
from config import BASE_DIR, DEFAULT_CIDRS, SERVICE_CLIENT_PERSIST_SECONDS, SESSION_REFRESH_SECONDS
from db import (
    append_device_tags,
    compute_scan_diff,
    confirm_device,
    create_access_policy,
    delete_access_policy,
    delete_devices,
    detect_ip_conflicts,
    get_access_policy,
    get_all_devices,
    get_cached_free_ips,
    get_device_detail,
    get_device_index,
    get_enabled_access_policies,
    get_inventory_summary,
    get_known_service_clients,
    get_latest_latency_snapshot,
    get_login_attempts,
    get_policy_summary,
    get_recent_discoveries,
    get_recent_events,
    get_service_activity,
    get_setting,
    get_setting_int,
    get_status_history,
    get_subnet_utilization,
    get_unconfirmed_devices,
    import_devices_from_df,
    init_db,
    list_access_policies,
    list_backups,
    log_event,
    backup_database,
    prune_events,
    prune_offline_devices,
    record_device_status_history,
    record_service_clients,
    restore_database,
    save_free_ips,
    save_latency_samples,
    set_access_policy_enabled,
    set_access_policy_result,
    set_setting,
    update_access_policy_ip,
    update_device_credentials,
    upsert_devices,
)
from exporter import generate_excel_report, generate_word_report
import proximity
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


def _device_label(row) -> str:
    """Compact one-line label for an inventory picker."""
    name = row.get("custom_name") or row.get("hostname") or row.get("mac_address")
    return f"{row.get('current_ip') or 'no IP'} | {name} [{row.get('status', '')}]"


def _device_pick_options(df: pd.DataFrame, require_ip: bool = False):
    """
    Returns (labels, label -> row dict) pickers built from a devices frame.
    Used by the device inspector, bulk actions, and the tools tab pre-fill.
    """
    if df is None or df.empty:
        return [], {}
    view = df[df["current_ip"] != ""] if require_ip else df
    labels = [_device_label(r) for _, r in view.iterrows()]
    mapping = dict(zip(labels, view.to_dict("records")))
    return labels, mapping


# ----------------- SIDEBAR -----------------
with st.sidebar:
    st.caption(f"👤 **{current_user.get('username', '')}** — {current_user.get('role', '')}")
    if st.button("🚪 Log out", width="stretch"):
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
        width="stretch",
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

            # 0. Diff the results against the stored inventory BEFORE overwriting it
            scan_diff = compute_scan_diff(active_records, set(subnet_hosts))
            diff_ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            for mac, ip in scan_diff["new_devices"]:
                log_event("warning", "inventory", "New device discovered", mac, ip)
            for mac, ip in scan_diff["came_online"]:
                log_event("info", "inventory", "Device came back online", mac, ip)
            for mac, ip in scan_diff["went_offline"]:
                log_event("warning", "inventory", "Device went offline during scan", mac, ip)
            for mac, old_ip, new_ip in scan_diff["ip_changed"]:
                log_event("info", "inventory", f"Device IP changed {old_ip} → {new_ip}", mac, new_ip)
            for mac, old_name, new_name in scan_diff["hostname_changed"]:
                log_event("info", "inventory", f"Hostname changed '{old_name}' → '{new_name}'", mac, "")
            st.session_state["last_scan_diff"] = {
                "ts": diff_ts,
                "new_devices": scan_diff["new_devices"],
                "came_online": scan_diff["came_online"],
                "went_offline": scan_diff["went_offline"],
                "ip_changed": scan_diff["ip_changed"],
                "hostname_changed": scan_diff["hostname_changed"],
            }

            # 1. Update devices inventory & active status
            upsert_devices(active_records, set(subnet_hosts))

            # 2. Persist clean subnet-mapped free IPs
            save_free_ips(free_records, target_cidrs)

            # 3. Snapshot per-device status for history/uptime trends
            record_device_status_history()

            st.toast(
                f"✅ Scan finished! {len(active_records)} active devices discovered.",
                icon="📡",
            )

            # Optional alert when unknown devices appear (Settings toggle, default off)
            if scan_diff["new_devices"] and get_setting("notify_new_devices", "off").lower() in ("on", "true", "1"):
                try:
                    winsound.Beep(880, 300)
                except Exception:
                    pass
                st.toast(
                    f"🚨 {len(scan_diff['new_devices'])} new device(s) joined the network!",
                    icon="🚨",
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
        st.dataframe(pd.DataFrame(listener_rows), width="stretch", hide_index=True)
    else:
        st.info("No matching listeners found.")

    st.markdown("**Clients currently connected to local services**")
    client_rows = _client_rows({"clients": clients})
    if not client_rows:
        st.info("No remote clients are connected right now.")
        return

    st.dataframe(pd.DataFrame(client_rows), width="stretch", hide_index=True)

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
tab_dashboard, tab_devices, tab_services, tab_free, tab_proximity, tab_tools, tab_access, tab_maintenance = st.tabs([
    "📊 Overview",
    "🖥️ Device Inventory & Remote Access",
    "🔌 Services & Clients",
    "🟢 Available (Free) IPs",
    "🗺️ Proximity Map",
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
    unconfirmed_df = get_unconfirmed_devices()
    last_scan_diff = st.session_state.get("last_scan_diff")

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

    # Changes detected by the most recent scan (read-only; stored in session state)
    if last_scan_diff:
        diff_counts = {
            key: len(last_scan_diff.get(key, []))
            for key in ("new_devices", "came_online", "went_offline", "ip_changed", "hostname_changed")
        }
        if any(diff_counts.values()):
            badge_parts = []
            if diff_counts["new_devices"]:
                badge_parts.append(f"{diff_counts['new_devices']} new")
            if diff_counts["came_online"]:
                badge_parts.append(f"{diff_counts['came_online']} back online")
            if diff_counts["went_offline"]:
                badge_parts.append(f"{diff_counts['went_offline']} offline")
            if diff_counts["ip_changed"]:
                badge_parts.append(f"{diff_counts['ip_changed']} IP changed")
            if diff_counts["hostname_changed"]:
                badge_parts.append(f"{diff_counts['hostname_changed']} renamed")
            with st.expander(
                f"🔁 Changes at last scan ({last_scan_diff.get('ts', '')}): " + " · ".join(badge_parts),
                expanded=False,
            ):
                diff_col1, diff_col2 = st.columns(2)
                with diff_col1:
                    for mac, ip in last_scan_diff.get("new_devices", []):
                        st.markdown(f"🆕 `{ip}` — new device `{mac}`")
                    for mac, ip in last_scan_diff.get("came_online", []):
                        st.markdown(f"🟢 `{ip}` — back online `{mac}`")
                    for mac, ip in last_scan_diff.get("went_offline", []):
                        st.markdown(f"🔴 `{ip}` — went offline `{mac}`")
                with diff_col2:
                    for mac, old_ip, new_ip in last_scan_diff.get("ip_changed", []):
                        st.markdown(f"🔀 `{mac}`: `{old_ip}` → `{new_ip}`")
                    for mac, old_name, new_name in last_scan_diff.get("hostname_changed", []):
                        st.markdown(f"🏷️ `{mac}`: '{old_name}' → '{new_name}'")
                st.caption("Every change is also recorded in the audit event log.")
        else:
            st.caption(f"🔁 Last scan ({last_scan_diff.get('ts', '')}): no inventory changes detected.")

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

    k9, k10, _, _ = st.columns(4)
    k9.metric(
        "🆔 Unrecognized Devices",
        len(unconfirmed_df),
        delta="confirm in Device Inventory" if len(unconfirmed_df) else "All confirmed",
        delta_color="inverse" if len(unconfirmed_df) else "off",
    )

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
            st.markdown("**New devices per day (last 30 days)**")
            _fs = pd.to_datetime(df_cached["first_seen"], errors="coerce").dropna()
            _cutoff = pd.Timestamp.now() - pd.Timedelta(days=30)
            _recent = _fs[_fs >= _cutoff]
            if _recent.empty:
                st.caption("No devices were discovered in the last 30 days.")
            else:
                _per_day = _recent.dt.strftime("%Y-%m-%d").value_counts().sort_index()
                st.bar_chart(_per_day.rename("New devices"), height=160)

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
        "Devices not yet confirmed as known",
        len(unconfirmed_df),
        "🖥️ Device Inventory → Confirm known devices",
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

        # Unrecognized devices: never confirmed by a human, no custom name
        if is_admin_user:
            unconfirmed_now = get_unconfirmed_devices()
            if not unconfirmed_now.empty:
                with st.expander("🆔 Confirm known devices", expanded=False):
                    st.caption(
                        "These devices were never confirmed by a person and have no custom name. "
                        "Confirm the ones you recognize so unknown joiners stand out on the dashboard."
                    )
                    conf_labels, conf_map = _device_pick_options(unconfirmed_now)
                    conf_pick = st.multiselect("Devices to confirm:", conf_labels, key="confirm_pick")
                    if st.button("✅ Confirm selected", key="confirm_btn", disabled=not conf_pick):
                        for label in conf_pick:
                            confirm_device(conf_map[label]["mac_address"])
                            log_event(
                                "info", "inventory", "Device confirmed as known",
                                conf_map[label]["mac_address"], conf_map[label]["current_ip"],
                            )
                        st.success(f"Confirmed {len(conf_pick)} device(s).")
                        st.rerun()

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
            "💡 **Tip:** Double click on **Custom Display Name**, **Remote User**, **Remote Password**, **Notes**, or **Tags** to edit. Click **Save Changes** below to persist."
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
                "tags": st.column_config.TextColumn("Tags (comma separated)"),
                "mac_address": st.column_config.TextColumn("MAC Address", disabled=True),
                "ip_addresses": st.column_config.TextColumn("Historical IP(s)", disabled=True),
                "ip_count": None,
                "first_seen": st.column_config.TextColumn("First Seen", disabled=True),
                "last_seen": st.column_config.TextColumn("Last Active", disabled=True),
            },
            hide_index=True,
            width="stretch",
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
                    tags=str(row.get("tags", "") or ""),
                )
                updated_count += 1
            st.success(f"✅ Successfully saved details for {updated_count} devices!")
            st.rerun()

        # ----------------- DEVICE INSPECTOR -----------------
        st.markdown("---")
        with st.expander("🔎 Device Inspector", expanded=False):
            insp_labels, insp_map = _device_pick_options(filtered_df)
            if not insp_labels:
                st.info("No devices match the current filters.")
            else:
                insp_pick = st.selectbox("Pick a device to inspect:", insp_labels, key="inspector_pick")
                detail = get_device_detail(insp_map[insp_pick]["mac_address"])
                if detail is None:
                    st.error("Device not found in the database.")
                else:
                    dev = detail["device"]
                    latest_ip = ""
                    if not detail["ip_history"].empty:
                        latest_ip = str(detail["ip_history"].iloc[0]["ip_address"] or "")

                    m1, m2, m3, m4 = st.columns(4)
                    m1.metric("Status", dev["status"])
                    m2.metric("Active IP", latest_ip or "—")
                    m3.metric("Vendor", dev["vendor"] or "Generic Device")
                    m4.metric("Last Active", _humanize_age(dev["last_seen"]))
                    st.caption(
                        f"MAC: `{dev['mac_address']}` · First seen {dev['first_seen']} · "
                        f"Tags: {dev['tags'] or 'none'}"
                    )

                    status_hist = get_status_history(dev["mac_address"], limit=30)
                    if not status_hist.empty:
                        cells = "".join(
                            "🟩" if s == "Online" else "🟥"
                            for s in status_hist["status"].iloc[::-1]
                        )
                        online_scans = int((status_hist["status"] == "Online").sum())
                        uptime_pct = round(online_scans / len(status_hist) * 100)
                        st.caption(
                            f"Last {len(status_hist)} scan(s) ({uptime_pct}% online): {cells}"
                        )

                    st.markdown("**IP history**")
                    if detail["ip_history"].empty:
                        st.caption("No IP records yet.")
                    else:
                        st.dataframe(
                            detail["ip_history"].rename(
                                columns={"ip_address": "IP Address", "last_seen": "Last Seen"}
                            ),
                            hide_index=True,
                            width="stretch",
                        )

                    st.markdown("**Recent events for this device**")
                    if detail["events"].empty:
                        st.caption("No audit events recorded for this device.")
                    else:
                        st.dataframe(
                            detail["events"].rename(
                                columns={
                                    "ts": "Time",
                                    "level": "Level",
                                    "category": "Category",
                                    "message": "Message",
                                    "ip_address": "IP",
                                    "port": "Port",
                                }
                            ),
                            hide_index=True,
                            width="stretch",
                        )

                    st.markdown("**Quick actions**")
                    ping_count = get_setting_int("ping_count", 4)
                    wol_port = get_setting_int("wol_port", 9)
                    act_col1, act_col2, act_col3 = st.columns(3)
                    with act_col1:
                        if st.button("📶 Ping device", key="insp_ping", disabled=not latest_ip, width="stretch"):
                            with st.spinner(f"Pinging {latest_ip} ({ping_count} pings)…"):
                                res = run_live_ping(latest_ip, count=ping_count)
                            if res["alive"]:
                                st.success(f"{latest_ip} is ONLINE & responding.")
                            else:
                                st.error(f"{latest_ip} did not reply.")
                            st.code(res["output"], language=None)
                    with act_col2:
                        if st.button("⚡ Wake device", key="insp_wol", width="stretch"):
                            if send_wake_on_lan(dev["mac_address"], port=wol_port):
                                log_event("info", "wol", "WOL magic packet sent from device inspector", dev["mac_address"], latest_ip)
                                st.success("Magic packet broadcast successfully!")
                            else:
                                st.error("Invalid MAC address format.")
                    with act_col3:
                        if st.button("🔍 Audit ports", key="insp_audit", disabled=not latest_ip, width="stretch"):
                            with st.spinner(f"Probing administrative ports on {latest_ip}…"):
                                port_results = asyncio.run(audit_host_ports(latest_ip))
                            audit_rows = [
                                {"Port": p_num, "Service": p_name, "State": "🟢 OPEN" if is_open else "🔴 Closed"}
                                for p_num, (p_name, is_open) in port_results.items()
                            ]
                            st.dataframe(pd.DataFrame(audit_rows), hide_index=True, width="stretch")

                    if is_admin_user:
                        st.markdown("**Credentials**")
                        cred_col1, cred_col2 = st.columns(2)
                        with cred_col1:
                            reveal_pwd = st.toggle("🔓 Reveal stored password", key=f"insp_reveal_{dev['mac_address']}")
                            if reveal_pwd:
                                if dev["remote_password"]:
                                    st.code(dev["remote_password"], language=None)
                                else:
                                    st.caption("No password stored for this device.")
                        with cred_col2:
                            if st.button("🎲 Generate strong password", key="insp_gen_pwd"):
                                st.session_state["generated_password"] = secrets.token_urlsafe(18)
                            generated_pwd = st.session_state.get("generated_password", "")
                            if generated_pwd:
                                st.code(generated_pwd, language=None)
                                if st.button("✅ Apply to this device", key="insp_apply_pwd"):
                                    update_device_credentials(
                                        mac=dev["mac_address"],
                                        custom_name=dev["custom_name"] or "",
                                        remote_user=dev["remote_user"] or "",
                                        remote_password=generated_pwd,
                                        notes=dev["notes"] or "",
                                        tags=dev["tags"] or "",
                                    )
                                    log_event(
                                        "info", "credentials",
                                        "Generated password applied from device inspector",
                                        dev["mac_address"], latest_ip,
                                    )
                                    st.session_state["generated_password"] = ""
                                    st.success("New password saved for this device.")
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
                        width="stretch",
                    )
                with act_col2:
                    st.link_button(
                        f"🌐 Open HTTP Web Admin (:{target_ip})",
                        f"http://{target_ip}",
                        width="stretch",
                    )
                with act_col3:
                    st.link_button(
                        f"🔒 Open HTTPS Web Admin (:{target_ip})",
                        f"https://{target_ip}",
                        width="stretch",
                    )

        # ----------------- BULK ACTIONS -----------------
        st.markdown("---")
        with st.expander("🧰 Bulk actions", expanded=False):
            bulk_labels, bulk_map = _device_pick_options(filtered_df)
            if not bulk_labels:
                st.info("No devices match the current filters.")
            else:
                picked = st.multiselect(
                    "Devices (from the current filter):", bulk_labels, key="bulk_pick"
                )
                picked_macs = [bulk_map[label]["mac_address"] for label in picked]
                wol_port = get_setting_int("wol_port", 9)
                bulk_col1, bulk_col2, bulk_col3 = st.columns(3)
                with bulk_col1:
                    if st.button("⚡ Wake selected", key="bulk_wake", disabled=not picked_macs, width="stretch"):
                        woke = sum(
                            1 for mac in picked_macs if send_wake_on_lan(mac, port=wol_port)
                        )
                        log_event(
                            "info", "wol",
                            f"Bulk Wake-on-LAN sent to {woke}/{len(picked_macs)} devices",
                        )
                        st.success(f"Magic packets sent to {woke}/{len(picked_macs)} devices.")
                with bulk_col2:
                    if st.button("📶 Ping selected", key="bulk_ping", disabled=not picked_macs, width="stretch"):
                        with st.spinner(f"Pinging {len(picked_macs)} device(s)…"):
                            alive = 0
                            pinged = 0
                            for label in picked:
                                ip = bulk_map[label]["current_ip"]
                                if not ip:
                                    continue
                                pinged += 1
                                res = run_live_ping(ip, count=2)
                                if res["alive"]:
                                    alive += 1
                        log_event(
                            "info", "inventory",
                            f"Bulk ping: {alive}/{pinged} device(s) responded",
                        )
                        st.info(f"{alive}/{pinged} device(s) responded (devices without an IP were skipped).")
                with bulk_col3:
                    new_tag = st.text_input("Tag to append:", key="bulk_tag_input")
                    if st.button(
                        "🏷️ Append tag",
                        key="bulk_tag_btn",
                        disabled=not picked_macs or not new_tag.strip(),
                        width="stretch",
                    ):
                        updated = append_device_tags(picked_macs, new_tag)
                        log_event(
                            "info", "inventory",
                            f"Tag '{new_tag.strip()}' appended to {updated} device(s)",
                        )
                        st.success(f"Tag appended to {updated} device(s).")
                        st.rerun()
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
            st.dataframe(display_known, width="stretch", hide_index=True)
            st.download_button(
                "📥 Export client history (CSV)",
                data=df_known.to_csv(index=False).encode("utf-8"),
                file_name=f"service_clients_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv",
                mime="text/csv",
                width="stretch",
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
                width="stretch",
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
            width="stretch",
            hide_index=True,
        )
    else:
        st.info("No available IPs cached yet. Run a scan to discover and record available IP addresses.")

    st.markdown("---")
    with st.expander("🗺️ Subnet IP map", expanded=False):
        st.caption(
            "One cell per address in the subnet. Blue = tracked device, green = free/unassigned, "
            "red = gateway address with no tracked device, grey = not in the inventory or free list."
        )
        _map_subnet_labels = sorted({str(n) for n in valid_nets})
        if not df_free.empty:
            _map_subnet_labels = sorted(set(_map_subnet_labels) | set(df_free["subnet"].unique()))
        if not _map_subnet_labels:
            st.info("Add subnets in the sidebar first.")
        else:
            _map_pick = st.selectbox("Subnet to visualize:", _map_subnet_labels, key="ipmap_subnet")
            try:
                _map_net = ipaddress.ip_network(_map_pick, strict=False)
            except ValueError:
                st.error("Invalid subnet.")
                _map_net = None
            if _map_net is not None and _map_net.num_addresses > 256:
                st.warning("Only /24 or smaller subnets are visualized.")
            elif _map_net is not None:
                _free_set = set(df_free["ip_address"].astype(str)) if not df_free.empty else set()
                _device_names = {}
                if not df_cached.empty:
                    _device_names = {
                        str(ip): (custom or host or mac)
                        for ip, custom, host, mac in zip(
                            df_cached["current_ip"],
                            df_cached["custom_name"].fillna(""),
                            df_cached["hostname"].fillna(""),
                            df_cached["mac_address"],
                        )
                        if ip
                    }
                _rows = []
                _gateway = str(_map_net.network_address + 1)
                for _ip_obj in _map_net.hosts():
                    _ip = str(_ip_obj)
                    _last = int(_ip.rsplit(".", 1)[1])
                    if _ip in _device_names:
                        _status, _device = "🟦 Device", _device_names[_ip]
                    elif _ip in _free_set:
                        _status, _device = "🟩 Free", ""
                    elif _ip == _gateway:
                        _status, _device = "🟥 Gateway", ""
                    else:
                        _status, _device = "⬜ Untracked", ""
                    _rows.append(
                        {
                            "ip": _ip,
                            "status": _status,
                            "row": (_last - 1) // 16,
                            "col": (_last - 1) % 16,
                            "device": _device,
                        }
                    )
                _map_df = pd.DataFrame(_rows)
                _ipmap_chart = alt.Chart(_map_df).mark_rect(stroke="white", strokeWidth=1).encode(
                    x=alt.X("col:O", axis=alt.Axis(labels=False, ticks=False, title=None)),
                    y=alt.Y("row:O", sort="descending", axis=alt.Axis(labels=False, ticks=False, title=None)),
                    color=alt.Color(
                        "status:N",
                        legend=alt.Legend(title=None, orient="top"),
                        sort=["🟦 Device", "🟩 Free", "🟥 Gateway", "⬜ Untracked"],
                        scale=alt.Scale(
                            domain=["🟦 Device", "🟩 Free", "🟥 Gateway", "⬜ Untracked"],
                            range=["#1f77b4", "#2ca02c", "#d62728", "#d9d9d9"],
                        ),
                    ),
                    tooltip=[
                        alt.Tooltip("ip:N", title="IP"),
                        alt.Tooltip("status:N", title="Status"),
                        alt.Tooltip("device:N", title="Device"),
                    ],
                ).properties(height=430)
                st.altair_chart(_ipmap_chart, width="stretch")


# ----------------- TAB: PROXIMITY MAP -----------------
with tab_proximity:
    st.subheader("🗺️ Latency Proximity Map")
    st.caption(
        "Groups devices whose latency profile looks alike — similar RTT, jitter, and hop count. "
        "Devices sharing a group are usually behind the same switch or access point. "
        "Positions are estimated from this PC's point of view: this is a grouping view, not a floor plan."
    )

    _online_df = (
        df_cached[(df_cached["status"] == "Online") & (df_cached["current_ip"] != "")]
        if not df_cached.empty else df_cached
    )
    if _online_df.empty:
        st.info("No online devices yet. Run a scan first.")
    else:
        def _subnet_of(ip: str) -> str:
            try:
                return str(ipaddress.ip_network(f"{ip}/24", strict=False))
            except ValueError:
                return str(ip)

        _online_df = _online_df.copy()
        _online_df["subnet_label"] = _online_df["current_ip"].apply(_subnet_of)

        _scope_choices = ["All subnets"] + sorted(_online_df["subnet_label"].unique())
        _prox_scope = st.selectbox("Scope:", _scope_choices, key="prox_scope")
        _scope_df = (
            _online_df
            if _prox_scope == "All subnets"
            else _online_df[_online_df["subnet_label"] == _prox_scope]
        )

        pcol1, pcol2, pcol3, pcol4, pcol5 = st.columns(5)
        with pcol1:
            prox_count = st.number_input(
                "Pings per device:", 1, 10,
                value=get_setting_int("ping_count", 4), key="prox_count",
            )
        with pcol2:
            prox_group_mode = st.selectbox(
                "Grouping:", ["Auto (detect groups)", "Fixed number of groups"],
                key="prox_group_mode",
                help="Auto splits at the largest latency gap. Fixed forces exactly N groups.",
            )
        with pcol3:
            prox_groups = st.number_input(
                "Groups:", 2, 10, 3, key="prox_groups",
                disabled=prox_group_mode == "Auto (detect groups)",
            )
        with pcol4:
            prox_layout = st.selectbox(
                "Layout:", ["Radial (readable)", "Force-directed"],
                key="prox_layout",
                help="Radial draws a sunburst around each AP. Force-directed is a physics simulation.",
            )
        with pcol5:
            prox_k = st.slider("Neighbours per device:", 1, 8, 4, key="prox_k")

        if st.button(
            "🛰️ Run latency sweep",
            type="primary",
            disabled=not is_admin_user,
            width="stretch",
        ):
            _sweep_ips = _scope_df["current_ip"].astype(str).tolist()
            with st.spinner(f"Measuring latency to {len(_sweep_ips)} device(s) ({int(prox_count)} pings each)…"):
                _metrics_by_ip = proximity.run_latency_sweep(_sweep_ips, count=int(prox_count))
            _lat_rows = []
            for _, _r in _scope_df.iterrows():
                _m = _metrics_by_ip.get(str(_r["current_ip"]))
                if _m:
                    _lat_rows.append(
                        {
                            **_m,
                            "mac_address": _r["mac_address"],
                            "ip_address": _r["current_ip"],
                        }
                    )
            if _lat_rows:
                _saved = save_latency_samples(_lat_rows)
                log_event("info", "inventory", f"Latency sweep measured {_saved} device(s)")
                st.toast(f"Latency sweep finished: {_saved} device(s) measured.", icon="🛰️")
            else:
                st.warning("No device answered the latency pings.")
            st.rerun()

        lat_df = get_latest_latency_snapshot()
        if lat_df.empty:
            st.info("No latency data yet. Run a latency sweep to build the map.")
        else:
            lat_df = lat_df.merge(
                _online_df[
                    ["mac_address", "custom_name", "hostname", "vendor", "tags", "subnet_label"]
                ],
                on="mac_address",
                how="inner",
            )
            if _prox_scope != "All subnets":
                lat_df = lat_df[lat_df["subnet_label"] == _prox_scope]

            if lat_df.empty:
                st.info("No latency data for the selected scope yet.")
            else:
                lat_df = lat_df.reset_index(drop=True)
                _prox_metrics = [
                    {
                        "rtt_median": float(row.rtt_median or 0.0),
                        "jitter": float(row.jitter or 0.0),
                        "hops": None if pd.isna(row.hops) else int(row.hops),
                    }
                    for row in lat_df.itertuples(index=False)
                ]
                _report = proximity.build_proximity_report(
                    _prox_metrics,
                    lat_df["subnet_label"].tolist(),
                    k=int(prox_k),
                    n_groups=None if prox_group_mode == "Auto (detect groups)" else int(prox_groups),
                )
                lat_df["group_label"] = [
                    "Unlinked" if lbl < 0 else f"Group {lbl + 1}" for lbl in _report["labels"]
                ]
                lat_df["device_label"] = (
                    (lat_df["custom_name"].fillna("").where(lat_df["custom_name"].fillna("") != "",
                                                            lat_df["hostname"].fillna("")))
                    + " (" + lat_df["ip_address"] + ")"
                )

                # Node-link graph: devices -> switch/AP hubs -> subnet router.
                # Real APs/switches are detected from tags, vendor (Ubiquiti,
                # Cisco, ...) and hostname, and each gets its own hub node;
                # members attach to the nearest one by latency distance.
                _graph = proximity.build_topology_graph(
                    device_names=lat_df["device_label"].tolist(),
                    subnets=lat_df["subnet_label"].tolist(),
                    cluster_labels=_report["labels"],
                    knn=_report["neighbors"],
                    device_tags=[
                        [t.strip().lower() for t in str(tags).split(",") if t.strip()]
                        for tags in lat_df["tags"].fillna("").tolist()
                    ],
                    device_vendors=lat_df["vendor"].fillna("").tolist(),
                    device_hostnames=lat_df["hostname"].fillna("").tolist(),
                    distances=_report["distances"],
                )

                # Every known AP/switch in the inventory is listed, and the ones
                # that did not answer the ping sweep are still drawn as hub
                # nodes (marked "no ping reply") so the topology is complete.
                _lat_macs = set(lat_df["mac_address"].astype(str))
                _used_ips = set(lat_df["ip_address"].astype(str))
                _root_by_subnet = {
                    node["subnet"]: node["id"]
                    for node in _graph["nodes"]
                    if node["kind"] == "root"
                }
                _known_infra_rows = []
                _extra_id = 0
                if not df_cached.empty:
                    for _row in df_cached.itertuples(index=False):
                        _row_tags = [
                            t.strip().lower()
                            for t in str(getattr(_row, "tags", "") or "").split(",")
                            if t.strip()
                        ]
                        if not proximity.is_infrastructure(
                            vendor=getattr(_row, "vendor", ""),
                            hostname=getattr(_row, "hostname", ""),
                            tags=_row_tags,
                        ):
                            continue
                        _ip = str(getattr(_row, "current_ip", "") or "")
                        _vendor = str(getattr(_row, "vendor", "") or "").strip()
                        _short = _vendor.split(",")[0].split(" ")[0] if _vendor else "AP"
                        _shown = str(_row.mac_address) in _lat_macs
                        _status = str(getattr(_row, "status", ""))
                        # Another device already holds this IP (same box, new MAC)
                        _duplicate_ip = bool(_ip) and _ip in _used_ips
                        _known_infra_rows.append(
                            {
                                "Device": str(getattr(_row, "custom_name", "") or "")
                                or str(getattr(_row, "hostname", "") or "Unnamed"),
                                "IP": _ip or "-",
                                "Vendor": _vendor or "-",
                                "Status": _status,
                                "In graph": "yes" if _shown else (
                                    "duplicate IP" if _duplicate_ip else
                                    ("no ping reply" if _status == "Online" else "offline")
                                ),
                            }
                        )
                        if _shown or not _ip or _duplicate_ip:
                            continue
                        # Known AP/switch without latency data: still drawn as a
                        # hub node so the topology shows every switch we know of.
                        _subnet = _subnet_of(_ip)
                        _node_id = f"infra{_extra_id}"
                        _extra_id += 1
                        _suffix = "no ping reply" if _status == "Online" else "offline"
                        _graph["nodes"].append(
                            {
                                "id": _node_id,
                                "kind": "ap",
                                "label": f"{_short} ({_ip})*",
                                "note": _suffix,
                                "subnet": _subnet,
                                "group": -1,
                            }
                        )
                        _root_id = _root_by_subnet.get(_subnet)
                        if _root_id is None:
                            _root_id = f"rootx{_extra_id}"
                            _graph["nodes"].append(
                                {
                                    "id": _root_id,
                                    "kind": "root",
                                    "label": f"🌐 {_subnet}",
                                    "subnet": _subnet,
                                    "group": -1,
                                }
                            )
                            _root_by_subnet[_subnet] = _root_id
                        _graph["edges"].append(
                            {"source": _node_id, "target": _root_id, "kind": "backbone"}
                        )

                _id_to_idx = {node["id"]: i for i, node in enumerate(_graph["nodes"])}
                if prox_layout == "Radial (readable)":
                    _pos_map = proximity.radial_layout(_graph)
                    _positions = np.array(
                        [_pos_map[node["id"]] for node in _graph["nodes"]], dtype=float
                    )
                else:
                    _edge_pairs = [
                        [_id_to_idx[e["source"]], _id_to_idx[e["target"]]]
                        for e in _graph["edges"]
                        if e["source"] in _id_to_idx and e["target"] in _id_to_idx
                    ]
                    _positions = proximity.spring_layout(
                        np.array(_edge_pairs, dtype=int), n_nodes=len(_graph["nodes"]), seed=7
                    )

                # AP/switch nodes get a short, readable label (vendor + IP)
                # instead of the generic "Unknown / Non-Windows" hostname.
                for _node in _graph["nodes"]:
                    if _node["kind"] == "ap" and _node["id"].startswith("dev"):
                        _idx = int(_node["id"][3:])
                        _vendor = str(lat_df["vendor"].iloc[_idx] or "").strip()
                        _short = _vendor.split(",")[0].split(" ")[0] if _vendor else "AP"
                        _node["label"] = f"{_short} ({lat_df['ip_address'].iloc[_idx]})"

                _nodes_df = pd.DataFrame(_graph["nodes"])
                _nodes_df["note"] = _nodes_df["id"].map(
                    {node["id"]: node.get("note", "") for node in _graph["nodes"]}
                )
                _nodes_df["x"] = _positions[:, 0]
                _nodes_df["y"] = _positions[:, 1]

                # Fit the canvas to the layout (force-directed graphs are rarely
                # square) so the nodes fill the chart instead of floating in a
                # hard-coded square domain.
                def _fit_domain(values):
                    lo, hi = float(np.min(values)), float(np.max(values))
                    pad = max((hi - lo) * 0.12, 0.08)
                    return [lo - pad, hi + pad]

                _x_domain = _fit_domain(_positions[:, 0])
                _y_domain = _fit_domain(_positions[:, 1])

                _nodes_df["group_label"] = _nodes_df.apply(
                    lambda r: "Network" if r["kind"] == "root"
                    else ("Unlinked" if int(r["group"]) < 0 else f"Group {int(r['group']) + 1}"),
                    axis=1,
                )

                _edges_df = pd.DataFrame(
                    [
                        {
                            "eid": idx,
                            "kind": edge["kind"],
                            "ord": ord_,
                            # one scalar coordinate per row endpoint (ord 0 = source
                            # point, ord 1 = target point) so mark_line draws the edge
                            "x": float(_positions[_id_to_idx[edge["source" if ord_ == 0 else "target"]]][0]),
                            "y": float(_positions[_id_to_idx[edge["source" if ord_ == 0 else "target"]]][1]),
                        }
                        for idx, edge in enumerate(_graph["edges"])
                        for ord_ in (0, 1)
                    ]
                )

                # Solid lines: devices attached to their AP/switch hub or the router.
                _solid = _edges_df[_edges_df["kind"].isin(["member", "backbone"])]
                _solid_chart = (
                    alt.Chart(_solid)
                    .mark_line(color="#4a7ebb", opacity=0.55)
                    .encode(
                        # NOTE: every layer must hide its axes (axis=None) with the
                        # same fixed domain, or vega-lite 6 crashes on compile
                        # (parseAxesAndHeaders TypeError) and the chart renders blank.
                        x=alt.X("x:Q", axis=None, scale=alt.Scale(domain=_x_domain)),
                        y=alt.Y("y:Q", axis=None, scale=alt.Scale(domain=_y_domain)),
                        detail="eid:N",
                        order="ord:O",
                    )
                )
                # Dashed lines: k-NN "closest" pairs and unlinked-device fallbacks.
                _dashed = _edges_df[_edges_df["kind"].isin(["closest", "orphan"])]
                _dashed_chart = (
                    alt.Chart(_dashed)
                    .mark_line(strokeDash=[3, 3], color="#999999", opacity=0.6)
                    .encode(
                        x=alt.X("x:Q", axis=None, scale=alt.Scale(domain=_x_domain)),
                        y=alt.Y("y:Q", axis=None, scale=alt.Scale(domain=_y_domain)),
                        detail="eid:N",
                        order="ord:O",
                    )
                )

                # Device metrics are attached by node id (not positionally) so
                # filtering out AP nodes cannot misalign the values.
                _nodes_df["rtt_median"] = _nodes_df["id"].map(
                    {f"dev{i}": v for i, v in enumerate(lat_df["rtt_median"].tolist())}
                )
                _nodes_df["hops"] = _nodes_df["id"].map(
                    {f"dev{i}": v for i, v in enumerate(lat_df["hops"].tolist())}
                )
                _device_nodes = _nodes_df[_nodes_df["kind"] == "device"]
                _device_chart = (
                    alt.Chart(_device_nodes)
                    .mark_circle(size=150, opacity=0.9)
                    .encode(
                        x=alt.X("x:Q", axis=None, scale=alt.Scale(domain=_x_domain)),
                        y=alt.Y("y:Q", axis=None, scale=alt.Scale(domain=_y_domain)),
                        color=alt.Color("group_label:N", title="Group"),
                        tooltip=[
                            alt.Tooltip("label:N", title="Device"),
                            alt.Tooltip("group_label:N", title="Group"),
                            alt.Tooltip("subnet:N", title="Subnet"),
                            alt.Tooltip("rtt_median:Q", title="Median RTT (ms)"),
                            alt.Tooltip("hops:Q", title="Hops"),
                        ],
                    )
                )

                # Real APs/switches render as hubs alongside virtual group hubs
                # and the subnet routers.
                _hub_nodes = _nodes_df[_nodes_df["kind"].isin(["ap", "hub", "root"])].copy()
                _hub_nodes["kind_label"] = _hub_nodes["kind"].map(
                    {
                        "ap": "AP/switch device",
                        "hub": "Virtual group hub",
                        "root": "Router",
                    }
                )
                _hub_chart = (
                    alt.Chart(_hub_nodes)
                    .mark_circle(size=420, opacity=0.95)
                    .encode(
                        x=alt.X("x:Q", axis=None, scale=alt.Scale(domain=_x_domain)),
                        y=alt.Y("y:Q", axis=None, scale=alt.Scale(domain=_y_domain)),
                        color=alt.Color(
                            "kind_label:N",
                            title="Node type",
                            scale=alt.Scale(
                                domain=["AP/switch device", "Virtual group hub", "Router"],
                                range=["#e6550d", "#f58231", "#444444"],
                            ),
                        ),
                        tooltip=[
                            alt.Tooltip("label:N", title="Node"),
                            alt.Tooltip("kind_label:N", title="Type"),
                            alt.Tooltip("subnet:N", title="Subnet"),
                            alt.Tooltip("note:N", title="Note"),
                        ],
                    )
                )
                # Labels: real APs alternate above/below their node, virtual hubs
                # and routers sit below, so neighbouring hubs never overlap.
                _ap_label_nodes = _hub_nodes[_hub_nodes["kind"] == "ap"].copy()
                _ap_label_nodes["angle"] = np.arctan2(
                    _ap_label_nodes["y"], _ap_label_nodes["x"]
                )
                _side_by_index = {}
                _prev_angle = None
                _prev_side = None
                for _row in _ap_label_nodes.sort_values("angle").itertuples():
                    _side = "above"
                    if _prev_angle is not None and abs(float(_row.angle) - _prev_angle) < 0.45:
                        _side = "below" if _prev_side == "above" else "above"
                    _side_by_index[_row.Index] = _side
                    _prev_angle = float(_row.angle)
                    _prev_side = _side
                _ap_label_nodes["side"] = _ap_label_nodes.index.map(_side_by_index)
                _sub_label_nodes = _hub_nodes[_hub_nodes["kind"] != "ap"]
                _hub_labels = (
                    alt.Chart(_ap_label_nodes[_ap_label_nodes["side"] == "above"])
                    .mark_text(dy=-16, fontSize=10, fontWeight=600)
                    .encode(
                        x=alt.X("x:Q", axis=None, scale=alt.Scale(domain=_x_domain)),
                        y=alt.Y("y:Q", axis=None, scale=alt.Scale(domain=_y_domain)),
                        text="label:N",
                    )
                )
                _hub_labels_below = (
                    alt.Chart(_ap_label_nodes[_ap_label_nodes["side"] == "below"])
                    .mark_text(dy=22, fontSize=10, fontWeight=600)
                    .encode(
                        x=alt.X("x:Q", axis=None, scale=alt.Scale(domain=_x_domain)),
                        y=alt.Y("y:Q", axis=None, scale=alt.Scale(domain=_y_domain)),
                        text="label:N",
                    )
                )
                _sub_labels = (
                    alt.Chart(_sub_label_nodes)
                    .mark_text(dy=22, fontSize=10, fontWeight=600)
                    .encode(
                        x=alt.X("x:Q", axis=None, scale=alt.Scale(domain=_x_domain)),
                        y=alt.Y("y:Q", axis=None, scale=alt.Scale(domain=_y_domain)),
                        text="label:N",
                    )
                )

                st.altair_chart(
                    alt.layer(
                        _solid_chart, _dashed_chart, _device_chart, _hub_chart,
                        _hub_labels, _hub_labels_below, _sub_labels,
                    )
                    .resolve_scale(color="independent")
                    .properties(height=540)
                    .interactive(),
                    width="stretch",
                )
                st.caption(
                    "Legend: 🔵 device · 🟠 AP/switch device (detected by vendor, hostname or an "
                    "`ap`/`router`/`switch` tag; `*` = no latency data) · 🟠 lighter = virtual group "
                    "hub · ⚫ subnet router · solid line = attached to its nearest AP/switch in the "
                    "group · short dashed = closest-latency neighbour · long dashed grey = unlinked "
                    "device fallback to the router. Pan and zoom with the mouse; hover a node for details."
                )

                if _known_infra_rows:
                    st.markdown("**Known switches / access points**")
                    st.caption(
                        "Every AP and switch found in the inventory. Ones marked "
                        "\"no ping reply\" do not answer ICMP, so they have no latency "
                        "profile — they are drawn in the graph without attached devices. "
                        "Tag a device with `ap`/`switch`/`router` to force it in, or check "
                        "the vendor string if a switch is missing here."
                    )
                    st.dataframe(
                        pd.DataFrame(_known_infra_rows), hide_index=True, width="stretch"
                    )

                _group_summary = (
                    lat_df.groupby("group_label")
                    .agg(
                        devices=("device_label", "count"),
                        median_rtt_ms=("rtt_median", "median"),
                        median_hops=("hops", "median"),
                    )
                    .reset_index()
                    .sort_values("group_label")
                )
                st.markdown("**Groups**")
                st.dataframe(_group_summary, hide_index=True, width="stretch")

                with st.expander("👥 Group members"):
                    for _group_name, _members in lat_df.groupby("group_label"):
                        st.markdown(f"**{_group_name}**")
                        st.dataframe(
                            _members[
                                ["device_label", "rtt_median", "jitter", "hops", "vendor"]
                            ].rename(
                                columns={
                                    "device_label": "Device",
                                    "rtt_median": "Median RTT (ms)",
                                    "jitter": "Jitter (ms)",
                                    "hops": "Hops",
                                    "vendor": "Vendor",
                                }
                            ),
                            hide_index=True,
                            width="stretch",
                        )

                st.markdown("**Closest devices (k-NN by latency profile)**")
                _nn_pick = st.selectbox(
                    "Device:", lat_df["device_label"].tolist(), key="prox_nn_pick"
                )
                _nn_idx = lat_df.index[lat_df["device_label"] == _nn_pick][0]
                _nn_rows = []
                for _j in _report["neighbors"][int(_nn_idx)]:
                    _neighbor = lat_df.iloc[_j]
                    _nn_rows.append(
                        {
                            "Neighbour": _neighbor["device_label"],
                            "Group": _neighbor["group_label"],
                            "Distance": round(float(_report["distances"][int(_nn_idx)][_j]), 3),
                            "Median RTT (ms)": _neighbor["rtt_median"],
                            "Hops": _neighbor["hops"],
                        }
                    )
                st.dataframe(pd.DataFrame(_nn_rows), hide_index=True, width="stretch")


# ----------------- TAB 3: NETWORK ADMIN TOOLS -----------------
with tab_tools:
    st.subheader("🛠️ Network Diagnostic & Remote Admin Toolbox")

    tool_t1, tool_t2, tool_t3 = st.tabs([
        "🔍 Port & Service Auditor",
        "⚡ Wake-on-LAN (WOL)",
        "📶 Live ICMP Ping Test",
    ])

    tool_manual_option = "✍️ Manual entry"
    tool_labels, tool_map = _device_pick_options(df_cached, require_ip=True)

    # 1. Port Auditor
    with tool_t1:
        st.markdown("Audit common administrative ports on any device (SSH, HTTP, HTTPS, SMB, RDP, DNS, Printer).")
        audit_pick = st.selectbox(
            "Pick device from inventory:", [tool_manual_option] + tool_labels, key="audit_pick"
        )
        if audit_pick == tool_manual_option:
            target_audit_ip = st.text_input("Host IP to Audit:", value="", key="audit_manual_ip")
        else:
            target_audit_ip = str(tool_map[audit_pick]["current_ip"])
            st.caption(f"Target: **{target_audit_ip}**")
        audit_btn = st.button("Audit Ports Now", type="primary", width="stretch")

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
                st.dataframe(pd.DataFrame(res_data), width="stretch", hide_index=True)

    # 2. Wake-on-LAN
    with tool_t2:
        st.markdown("Send a Wake-on-LAN (Magic Packet) to power on sleeping computers across your network.")
        wol_labels, wol_map = _device_pick_options(df_cached)
        wol_pick = st.selectbox(
            "Pick device from inventory:", [tool_manual_option] + wol_labels, key="wol_pick"
        )
        if wol_pick == tool_manual_option:
            wol_target_mac = st.text_input(
                "Target Computer MAC Address:", placeholder="e.g. 18-03-73-45-ac-65", key="wol_manual_mac"
            )
        else:
            wol_target_mac = str(wol_map[wol_pick]["mac_address"])
            st.caption(f"Target MAC: **{wol_target_mac}**")
        wol_btn = st.button("⚡ Send Wake-on-LAN Packet", type="primary", width="stretch")

        if wol_btn and wol_target_mac:
            success = send_wake_on_lan(wol_target_mac.strip(), port=get_setting_int("wol_port", 9))
            if success:
                st.success(f"🚀 Magic Packet broadcast successfully sent to MAC `{wol_target_mac}`!")
            else:
                st.error("Invalid MAC address format. Please provide a standard 12-hex-digit MAC.")

    # 3. Live Ping
    with tool_t3:
        st.markdown("Test live connectivity and latency directly from this server to any IP address.")
        ping_pick = st.selectbox(
            "Pick device from inventory:", [tool_manual_option] + tool_labels, key="ping_pick"
        )
        if ping_pick == tool_manual_option:
            ping_ip = st.text_input("Target IP for Ping:", value="", key="ping_manual_ip")
        else:
            ping_ip = str(tool_map[ping_pick]["current_ip"])
            st.caption(f"Target: **{ping_ip}**")
        ping_btn = st.button("Ping Host", type="primary", width="stretch")

        if ping_btn and ping_ip:
            ping_count = get_setting_int("ping_count", 4)
            with st.spinner(f"Pinging {ping_ip} ({ping_count} pings)…"):
                res = run_live_ping(ping_ip.strip(), count=ping_count)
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

    # Optional one-time reconcile for this session (Settings toggle, default off).
    if (
        windows_admin
        and is_admin_user
        and not st.session_state.get("auto_reconcile_done", False)
        and get_setting("auto_reconcile", "off").lower() in ("on", "true", "1")
    ):
        st.session_state["auto_reconcile_done"] = True
        _startup_policies = get_enabled_access_policies()
        if _startup_policies:
            _startup_ok = 0
            _startup_failed = 0
            for _policy in _startup_policies:
                _ok, _message = access_control.apply_policy(_policy)
                set_access_policy_result(
                    int(_policy["id"]),
                    access_control.rule_name(int(_policy["id"])),
                    "" if _ok else _message,
                )
                _startup_ok += 1 if _ok else 0
                _startup_failed += 0 if _ok else 1
            log_event(
                "info" if _startup_failed == 0 else "warning",
                "access",
                f"Auto-reconcile on session start: {_startup_ok} applied, {_startup_failed} failed.",
            )
            if _startup_failed:
                st.warning(
                    f"Auto-reconcile applied {_startup_ok} policy(ies); {_startup_failed} failed."
                )
            else:
                st.success(f"Auto-reconcile applied {_startup_ok} policy(ies).")

    policies_df = list_access_policies()

    # Drift detection: desired policy state vs. actual firewall rules (one cached
    # PowerShell call; refresh with the button below).
    drift_states = {}
    if windows_admin and not policies_df.empty:
        if "managed_rules" not in st.session_state:
            st.session_state["managed_rules"] = access_control.list_managed_rules()
        drift_states = access_control.classify_policy_drift(
            policies_df.to_dict("records"), st.session_state.get("managed_rules", [])
        )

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

    if is_admin_user:
        with st.expander("🧩 Quick policy templates", expanded=False):
            st.caption(
                "Create blocking policies for every unconfirmed device in one step. "
                "Policies are stored and applied when the dashboard runs elevated."
            )
            template_ports = {
                "RDP (3389)": 3389,
                "SMB (445)": 445,
                "HTTP (80)": 80,
                "HTTPS (443)": 443,
                "All local ports": 0,
            }
            tpl_choice = st.selectbox("Block local port:", list(template_ports.keys()), key="tpl_port_choice")
            tpl_port_value = template_ports[tpl_choice] or None
            tpl_targets = get_unconfirmed_devices()
            if not tpl_targets.empty:
                tpl_targets = tpl_targets[tpl_targets["current_ip"] != ""]
            st.write(f"Unconfirmed devices with an IP: **{len(tpl_targets)}**")
            if st.button(
                "🚧 Create policies for unconfirmed devices",
                key="tpl_create_btn",
                disabled=tpl_targets.empty,
                type="primary",
            ):
                created = 0
                skipped = 0
                for _, row in tpl_targets.iterrows():
                    tpl_ip = str(row["current_ip"]).strip()
                    tpl_ok, tpl_msg = access_control.validate_policy(tpl_ip, tpl_port_value)
                    if not tpl_ok:
                        skipped += 1
                        continue
                    tpl_pid = create_access_policy(
                        str(row["mac_address"]),
                        tpl_ip,
                        tpl_port_value,
                        note=f"Template: block unconfirmed device ({tpl_choice})",
                    )
                    created += 1
                    if windows_admin:
                        tpl_policy = get_access_policy(tpl_pid)
                        if tpl_policy:
                            tpl_applied, tpl_apply_msg = access_control.apply_policy(tpl_policy)
                            set_access_policy_result(
                                tpl_pid,
                                access_control.rule_name(tpl_pid),
                                "" if tpl_applied else tpl_apply_msg,
                            )
                            log_event(
                                "info" if tpl_applied else "error",
                                "access",
                                f"Template policy #{tpl_pid} for {tpl_ip}: "
                                f"{'applied' if tpl_applied else tpl_apply_msg}",
                                str(row["mac_address"]),
                                tpl_ip,
                                tpl_port_value,
                            )
                    else:
                        log_event(
                            "info", "access",
                            f"Template policy #{tpl_pid} saved for {tpl_ip} (pending elevation)",
                            str(row["mac_address"]), tpl_ip, tpl_port_value,
                        )
                st.session_state.pop("managed_rules", None)
                if skipped:
                    st.warning(f"{created} policy(ies) created, {skipped} skipped (invalid IP).")
                else:
                    st.success(f"{created} policy(ies) created.")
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
        if drift_states:
            display_policies.insert(
                1,
                "State",
                policies_df["id"].map(
                    lambda pid: access_control.DRIFT_LABELS.get(drift_states.get(int(pid), ""), "")
                ),
            )
            if st.button("🔎 Refresh actual rule state", key="refresh_rules_btn"):
                st.session_state["managed_rules"] = access_control.list_managed_rules()
                st.rerun()
        st.dataframe(display_policies, width="stretch", hide_index=True)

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
                    width="stretch",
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
                    width="stretch",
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
                    width="stretch",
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
    mc1, mc2, mc3 = st.columns(3)
    with mc1:
        if st.button(
            "🔄 Reconcile all enabled policies",
            disabled=not (is_admin_user and windows_admin),
            width="stretch",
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
            width="stretch",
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

    with mc3:
        _missing_ids = [pid for pid, s in drift_states.items() if s == "missing"]
        _orphaned_ids = [pid for pid, s in drift_states.items() if s == "orphaned"]
        st.write("**Fix drift**")
        if drift_states:
            if _missing_ids or _orphaned_ids:
                st.caption(
                    f"{len(_missing_ids)} missing rule(s), {len(_orphaned_ids)} orphaned rule(s)."
                )
            else:
                st.caption("No drift: all rules match their policies.")
        if st.button(
            "🧯 Apply missing / remove orphaned",
            key="fix_drift_btn",
            disabled=not (is_admin_user and windows_admin) or not (_missing_ids or _orphaned_ids),
            width="stretch",
        ):
            _fixed = 0
            _failed = 0
            for _pid in _missing_ids:
                _policy = get_access_policy(_pid)
                if _policy:
                    _ok, _message = access_control.apply_policy(_policy)
                    set_access_policy_result(
                        _pid, access_control.rule_name(_pid), "" if _ok else _message
                    )
                    _fixed += 1 if _ok else 0
                    _failed += 0 if _ok else 1
            for _pid in _orphaned_ids:
                _ok, _message = access_control.remove_policy(_pid)
                set_access_policy_result(_pid, "", "" if _ok else _message)
                _fixed += 1 if _ok else 0
                _failed += 0 if _ok else 1
            st.session_state["managed_rules"] = access_control.list_managed_rules()
            log_event(
                "info" if _failed == 0 else "warning",
                "access",
                f"Drift fix: {_fixed} rule(s) corrected, {_failed} failed.",
            )
            if _failed:
                st.warning(f"Corrected {_fixed} rule(s); {_failed} failed. Check the table.")
            else:
                st.success(f"Corrected {_fixed} rule(s).")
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
            width="stretch",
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
            width="stretch",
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
            width="stretch",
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
            width="stretch",
        )

    st.markdown("---")
    st.markdown("#### 🧹 Database Cleanup & Maintenance")
    clean_col1, clean_col2 = st.columns(2)

    with clean_col1:
        st.write("**Prune Stale Offline Devices**")
        _prune_choices = [30, 60, 90, 180]
        _stored_prune_days = get_setting_int("prune_days", 30)
        prune_days = st.selectbox(
            "Prune devices offline for more than:",
            _prune_choices,
            index=_prune_choices.index(_stored_prune_days)
            if _stored_prune_days in _prune_choices else 0,
        )
        if st.button(
            "🗑️ Prune Stale Devices",
            type="secondary",
            disabled=not is_admin_user,
        ):
            deleted_count = prune_offline_devices(days=prune_days)
            set_setting("prune_days", int(prune_days))
            log_event("info", "inventory", f"Pruned {deleted_count} device(s) offline for more than {prune_days} days")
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
    with st.expander("⚙️ Dashboard Settings", expanded=False):
        st.caption(
            "Persisted in the local database. Used by the tools tab, device inspector, "
            "and maintenance actions."
        )
        set_ping_count = st.number_input(
            "Default pings per host (tools & inspector):",
            min_value=1, max_value=10,
            value=get_setting_int("ping_count", 4),
            key="setting_ping_count",
        )
        set_wol_port = st.number_input(
            "Wake-on-LAN UDP port:",
            min_value=1, max_value=65535,
            value=get_setting_int("wol_port", 9),
            key="setting_wol_port",
        )
        set_notify = st.toggle(
            "🔔 Beep + toast when unknown devices join the network (on each scan):",
            value=get_setting("notify_new_devices", "off").lower() in ("on", "true", "1"),
            key="setting_notify_new_devices",
        )
        set_auto_reconcile = st.toggle(
            "🛡️ Auto-reconcile firewall policies when an elevated session starts:",
            value=get_setting("auto_reconcile", "off").lower() in ("on", "true", "1"),
            key="setting_auto_reconcile",
        )
        if st.button("💾 Save settings", key="save_settings_btn", disabled=not is_admin_user):
            set_setting("ping_count", int(set_ping_count))
            set_setting("wol_port", int(set_wol_port))
            set_setting("notify_new_devices", "on" if set_notify else "off")
            set_setting("auto_reconcile", "on" if set_auto_reconcile else "off")
            st.session_state.pop("auto_reconcile_done", None)
            log_event(
                "info", "inventory",
                f"Settings updated: ping_count={int(set_ping_count)}, wol_port={int(set_wol_port)}, "
                f"notify_new_devices={'on' if set_notify else 'off'}, "
                f"auto_reconcile={'on' if set_auto_reconcile else 'off'}",
            )
            st.success("Settings saved.")
        else:
            st.caption("Saving requires an administrator account." if not is_admin_user else "")

    st.markdown("---")
    backup_col, import_col = st.columns(2)

    with backup_col:
        st.markdown("#### 💾 Database Backup & Restore")
        if st.button(
            "📦 Create backup now",
            key="backup_now_btn",
            disabled=not is_admin_user,
            width="stretch",
        ):
            backup_path = backup_database()
            if backup_path:
                log_event("info", "inventory", f"Database backed up to {backup_path.name}")
                st.success(f"Backup created: `{backup_path.name}`")
            else:
                st.error("Backup failed (check write permissions).")
        backups_df = pd.DataFrame(list_backups())
        if backups_df.empty:
            st.caption("No backups yet.")
        else:
            st.dataframe(backups_df, hide_index=True, width="stretch")
            restore_choice = st.selectbox(
                "Backup to restore:", backups_df["file"].tolist(), key="restore_choice"
            )
            restore_confirm = st.checkbox(
                "I understand restoring replaces the live inventory database.",
                key="restore_confirm",
            )
            if st.button(
                "♻️ Restore selected backup",
                key="restore_btn",
                type="primary",
                disabled=not (is_admin_user and restore_confirm),
                width="stretch",
            ):
                ok, message = restore_database(BASE_DIR / "backups" / restore_choice)
                if ok:
                    log_event("warning", "inventory", f"Database restored from {restore_choice}")
                    st.success(message + " Restart the dashboard to reload data.")
                else:
                    st.error(message)

    with import_col:
        st.markdown("#### 📥 Import devices (CSV)")
        st.caption(
            "Accepts the same format as the CSV export (mac_address column required). "
            "Rows with a known MAC are replaced by the imported values."
        )
        import_file = st.file_uploader("CSV file:", type=["csv"], key="device_import_file")
        if import_file is not None:
            try:
                import_df = pd.read_csv(import_file)
            except Exception as exc:
                st.error(f"Could not read the CSV: {exc}")
                import_df = None
            if import_df is not None:
                if "mac_address" not in import_df.columns:
                    st.error("The CSV needs a `mac_address` column.")
                elif import_df.empty:
                    st.warning("The CSV contains no rows.")
                else:
                    st.write(f"Preview ({len(import_df)} rows):")
                    st.dataframe(import_df.head(10), hide_index=True, width="stretch")
                    if st.button(
                        f"📥 Import {len(import_df)} device(s)",
                        key="import_devices_btn",
                        disabled=not is_admin_user,
                        type="primary",
                    ):
                        imported, skipped = import_devices_from_df(import_df)
                        log_event(
                            "info" if skipped == 0 else "warning",
                            "inventory",
                            f"CSV import: {imported} imported, {skipped} skipped",
                        )
                        st.success(f"Imported {imported} device(s); {skipped} skipped.")
                        st.rerun()

    st.markdown("---")
    with st.expander("🧾 Audit event log", expanded=False):
        _events_all = get_recent_events(500)
        if _events_all.empty:
            st.caption("No events recorded yet.")
        else:
            ev_col1, ev_col2, ev_col3 = st.columns(3)
            with ev_col1:
                _ev_category = st.selectbox(
                    "Category:", ["All"] + sorted(_events_all["category"].unique().tolist()),
                    key="ev_category",
                )
            with ev_col2:
                _ev_level = st.selectbox(
                    "Level:", ["All"] + sorted(_events_all["level"].unique().tolist()),
                    key="ev_level",
                )
            with ev_col3:
                _ev_search = st.text_input("Search text:", key="ev_search")
            _events_view = _events_all
            if _ev_category != "All":
                _events_view = _events_view[_events_view["category"] == _ev_category]
            if _ev_level != "All":
                _events_view = _events_view[_events_view["level"] == _ev_level]
            if _ev_search:
                _events_view = _events_view[
                    _events_view["message"].str.contains(_ev_search, case=False, na=False)
                ]
            st.dataframe(
                _events_view.rename(
                    columns={
                        "ts": "Time", "level": "Level", "category": "Category",
                        "message": "Message", "mac_address": "MAC",
                        "ip_address": "IP", "port": "Port",
                    }
                ),
                hide_index=True,
                width="stretch",
            )
            _prune_days = st.selectbox(
                "Prune events older than (days):", [30, 90, 180, 365], index=1, key="prune_events_days"
            )
            if st.button(
                "🧹 Prune old events",
                key="prune_events_btn",
                disabled=not is_admin_user,
            ):
                _deleted = prune_events(days=int(_prune_days))
                log_event("info", "inventory", f"Pruned {_deleted} audit event(s) older than {_prune_days} days")
                st.success(f"Deleted {_deleted} event(s).")
                st.rerun()

    st.markdown("---")
    st.markdown("#### 👥 Local Users")
    if not is_admin_user:
        st.info("Only administrators can manage local user accounts.")
    else:
        users = auth.list_users()
        if users:
            st.dataframe(pd.DataFrame(users), width="stretch", hide_index=True)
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
                    if st.button("Reset password", key="reset_user_button", width="stretch"):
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
                        width="stretch",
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
