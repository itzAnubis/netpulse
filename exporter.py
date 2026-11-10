from datetime import datetime
import io
import pandas as pd
from docx import Document
from docx.enum.section import WD_ORIENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement, parse_xml
from docx.oxml.ns import nsdecls, qn
from docx.shared import Inches, Pt, RGBColor
import openpyxl
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter


def _set_cell_background(cell, fill_hex: str):
    tcPr = cell._tc.get_or_add_tcPr()
    shd = parse_xml(f'<w:shd {nsdecls("w")} w:fill="{fill_hex}"/>')
    tcPr.append(shd)


def _set_cell_margins(cell, top=80, bottom=80, left=100, right=100):
    tcPr = cell._tc.get_or_add_tcPr()
    tcMar = OxmlElement("w:tcMar")
    for margin, val in (("top", top), ("bottom", bottom), ("left", left), ("right", right)):
        node = OxmlElement(f"w:{margin}")
        node.set(qn("w:w"), str(val))
        node.set(qn("w:type"), "dxa")
        tcMar.append(node)
    tcPr.append(tcMar)


def generate_word_report(df_devices: pd.DataFrame, subnet_info: str) -> io.BytesIO:
    """
    Generates a true Landscape Microsoft Word report with full credential and inventory columns.
    """
    doc = Document()

    # True Landscape layout: 11" wide x 8.5" high with 0.4" margins
    for section in doc.sections:
        section.orientation = WD_ORIENT.LANDSCAPE
        section.page_width = Inches(11.0)
        section.page_height = Inches(8.5)
        section.top_margin = Inches(0.4)
        section.bottom_margin = Inches(0.4)
        section.left_margin = Inches(0.4)
        section.right_margin = Inches(0.4)

    # Title
    title = doc.add_paragraph()
    r_title = title.add_run("Network Inventory & Credentials Report")
    r_title.bold = True
    r_title.font.size = Pt(17)
    r_title.font.color.rgb = RGBColor(31, 78, 121)
    title.alignment = WD_ALIGN_PARAGRAPH.CENTER

    # Metadata & Monitored Subnets
    total_devs = len(df_devices)
    online_count = (df_devices["status"] == "Online").sum() if not df_devices.empty else 0
    offline_count = total_devs - online_count

    meta = doc.add_paragraph()
    meta.alignment = WD_ALIGN_PARAGRAPH.CENTER
    meta_run = meta.add_run(
        f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}  |  "
        f"Subnets: {subnet_info}  |  "
        f"Total Devices: {total_devs}  |  Online: {online_count}  |  Offline: {offline_count}"
    )
    meta_run.font.size = Pt(9)
    meta_run.font.color.rgb = RGBColor(100, 100, 100)

    # Headers
    headers = [
        "MAC Address",
        "Current IP",
        "Vendor / Brand",
        "Hostname",
        "Custom Name",
        "Remote User",
        "Remote Password",
        "Notes / Location",
        "State",
        "Last Active",
    ]
    col_widths = [
        Inches(1.3), Inches(1.1), Inches(1.3), Inches(1.2),
        Inches(1.2), Inches(0.9), Inches(1.0), Inches(1.2),
        Inches(0.6), Inches(1.1),
    ]

    table = doc.add_table(rows=1, cols=len(headers))
    table.style = "Table Grid"

    hdr_cells = table.rows[0].cells
    for i, title_text in enumerate(headers):
        hdr_cells[i].text = title_text
        _set_cell_background(hdr_cells[i], "1F4E79")
        _set_cell_margins(hdr_cells[i], top=100, bottom=100, left=80, right=80)
        p = hdr_cells[i].paragraphs[0]
        run = p.runs[0]
        run.bold = True
        run.font.size = Pt(8.5)
        run.font.color.rgb = RGBColor(255, 255, 255)

    if not df_devices.empty:
        for idx, row in df_devices.iterrows():
            row_cells = table.add_row().cells

            data_entries = [
                str(row.get("mac_address", "")),
                str(row.get("current_ip", "") or row.get("ip_addresses", "")),
                str(row.get("vendor", "") or "Generic"),
                str(row.get("hostname", "")),
                str(row.get("custom_name", "")),
                str(row.get("remote_user", "")),
                str(row.get("remote_password", "")),
                str(row.get("notes", "")),
                str(row.get("status", "")),
                str(row.get("last_seen", "")),
            ]

            bg_color = "F2F5F9" if (idx % 2 == 1) else "FFFFFF"

            for c_idx, text in enumerate(data_entries):
                row_cells[c_idx].text = text
                _set_cell_background(row_cells[c_idx], bg_color)
                _set_cell_margins(row_cells[c_idx], top=50, bottom=50, left=70, right=70)
                p = row_cells[c_idx].paragraphs[0]
                run = p.runs[0]
                run.font.size = Pt(8)

                if c_idx == 8:  # State column
                    if text == "Online":
                        run.font.color.rgb = RGBColor(0, 150, 60)
                        run.bold = True
                    else:
                        run.font.color.rgb = RGBColor(180, 40, 40)

    for row in table.rows:
        for c_idx, width in enumerate(col_widths):
            row.cells[c_idx].width = width

    buffer = io.BytesIO()
    doc.save(buffer)
    buffer.seek(0)
    return buffer


def generate_excel_report(df_devices: pd.DataFrame, df_free: pd.DataFrame, subnet_info: str) -> io.BytesIO:
    """
    Generates a professionally styled Microsoft Excel (.xlsx) workbook with Device Inventory and Free IPs.
    """
    wb = openpyxl.Workbook()

    # Style definitions
    font_header = Font(name="Calibri", size=11, bold=True, color="FFFFFF")
    fill_header = PatternFill(start_color="1F4E79", end_color="1F4E79", fill_type="solid")
    font_title = Font(name="Calibri", size=14, bold=True, color="1F4E79")
    font_meta = Font(name="Calibri", size=9, italic=True, color="666666")
    fill_alt = PatternFill(start_color="F2F5F9", end_color="F2F5F9", fill_type="solid")
    font_online = Font(name="Calibri", size=10, bold=True, color="008000")
    font_offline = Font(name="Calibri", size=10, bold=True, color="CC0000")
    thin_border = Border(
        left=Side(style="thin", color="D3D3D3"),
        right=Side(style="thin", color="D3D3D3"),
        top=Side(style="thin", color="D3D3D3"),
        bottom=Side(style="thin", color="D3D3D3"),
    )

    # ---------------- SHEET 1: DEVICE INVENTORY ----------------
    ws_dev = wb.active
    ws_dev.title = "Device Inventory"

    ws_dev["A1"] = "Network Device Inventory & Remote Access"
    ws_dev["A1"].font = font_title
    ws_dev["A2"] = f"Exported: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} | Monitored Subnets: {subnet_info}"
    ws_dev["A2"].font = font_meta

    dev_headers = [
        "MAC Address",
        "Current IP",
        "All Historical IPs",
        "Hardware Vendor",
        "NetBIOS Hostname",
        "Custom Name",
        "Remote User",
        "Remote Password",
        "Notes / Location",
        "Status",
        "First Seen",
        "Last Active",
    ]

    for col_idx, h_text in enumerate(dev_headers, start=1):
        cell = ws_dev.cell(row=4, column=col_idx, value=h_text)
        cell.font = font_header
        cell.fill = fill_header
        cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)

    row_pos = 5
    if not df_devices.empty:
        for idx, r in df_devices.iterrows():
            entries = [
                r.get("mac_address", ""),
                r.get("current_ip", ""),
                r.get("ip_addresses", ""),
                r.get("vendor", ""),
                r.get("hostname", ""),
                r.get("custom_name", ""),
                r.get("remote_user", ""),
                r.get("remote_password", ""),
                r.get("notes", ""),
                r.get("status", ""),
                r.get("first_seen", ""),
                r.get("last_seen", ""),
            ]
            for col_idx, val in enumerate(entries, start=1):
                cell = ws_dev.cell(row=row_pos, column=col_idx, value=str(val) if pd.notna(val) else "")
                cell.border = thin_border
                cell.alignment = Alignment(vertical="center")
                if idx % 2 == 1:
                    cell.fill = fill_alt
                if col_idx == 10:  # Status
                    cell.alignment = Alignment(horizontal="center", vertical="center")
                    if str(val) == "Online":
                        cell.font = font_online
                    else:
                        cell.font = font_offline
            row_pos += 1

    # Freeze header and auto-filter
    ws_dev.freeze_panes = "A5"
    last_col_letter = get_column_letter(len(dev_headers))
    ws_dev.auto_filter.ref = f"A4:{last_col_letter}{max(4, row_pos - 1)}"

    for col in ws_dev.columns:
        max_len = 0
        col_letter = get_column_letter(col[0].column)
        for cell in col:
            if cell.row < 4:
                continue
            if cell.value:
                max_len = max(max_len, len(str(cell.value)))
        ws_dev.column_dimensions[col_letter].width = min(max(max_len + 3, 12), 40)

    # ---------------- SHEET 2: AVAILABLE (FREE) IPS ----------------
    ws_free = wb.create_sheet(title="Available IPs Pool")
    ws_free["A1"] = "Cached Available (Free) IP Pool"
    ws_free["A1"].font = font_title
    ws_free["A2"] = f"Total Free IPs: {len(df_free)} | Timestamp: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"
    ws_free["A2"].font = font_meta

    free_headers = ["Available IP Address", "Subnet Pool", "Last Verified"]
    for col_idx, h_text in enumerate(free_headers, start=1):
        cell = ws_free.cell(row=4, column=col_idx, value=h_text)
        cell.font = font_header
        cell.fill = fill_header
        cell.alignment = Alignment(horizontal="center", vertical="center")

    f_row_pos = 5
    if not df_free.empty:
        for idx, r in df_free.iterrows():
            entries = [r.get("ip_address", ""), r.get("subnet", ""), r.get("last_checked", "")]
            for col_idx, val in enumerate(entries, start=1):
                cell = ws_free.cell(row=f_row_pos, column=col_idx, value=str(val) if pd.notna(val) else "")
                cell.border = thin_border
                cell.alignment = Alignment(vertical="center")
                if idx % 2 == 1:
                    cell.fill = fill_alt
            f_row_pos += 1

    ws_free.freeze_panes = "A5"
    ws_free.auto_filter.ref = f"A4:C{max(4, f_row_pos - 1)}"
    for col in ws_free.columns:
        max_len = 0
        col_letter = get_column_letter(col[0].column)
        for cell in col:
            if cell.row < 4:
                continue
            if cell.value:
                max_len = max(max_len, len(str(cell.value)))
        ws_free.column_dimensions[col_letter].width = min(max(max_len + 3, 14), 35)

    buffer = io.BytesIO()
    wb.save(buffer)
    buffer.seek(0)
    return buffer



def generate_excel_report(df_devices: pd.DataFrame, df_free: pd.DataFrame, subnet_info: str) -> io.BytesIO:
    """
    Generates a professionally styled Microsoft Excel (.xlsx) workbook with Device Inventory and Free IPs.
    """
    wb = openpyxl.Workbook()

    # Style definitions
    font_header = Font(name="Calibri", size=11, bold=True, color="FFFFFF")
    fill_header = PatternFill(start_color="1F4E79", end_color="1F4E79", fill_type="solid")
    font_title = Font(name="Calibri", size=14, bold=True, color="1F4E79")
    font_meta = Font(name="Calibri", size=9, italic=True, color="666666")
    fill_alt = PatternFill(start_color="F2F5F9", end_color="F2F5F9", fill_type="solid")
    font_online = Font(name="Calibri", size=10, bold=True, color="008000")
    font_offline = Font(name="Calibri", size=10, bold=True, color="CC0000")
    thin_border = Border(
        left=Side(style="thin", color="D3D3D3"),
        right=Side(style="thin", color="D3D3D3"),
        top=Side(style="thin", color="D3D3D3"),
        bottom=Side(style="thin", color="D3D3D3"),
    )

    # ---------------- SHEET 1: DEVICE INVENTORY ----------------
    ws_dev = wb.active
    ws_dev.title = "Device Inventory"

    ws_dev["A1"] = "Network Device Inventory & Remote Access"
    ws_dev["A1"].font = font_title
    ws_dev["A2"] = f"Exported: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} | Monitored Subnets: {subnet_info}"
    ws_dev["A2"].font = font_meta

    dev_headers = [
        "MAC Address",
        "Current IP",
        "All Historical IPs",
        "Hardware Vendor",
        "NetBIOS Hostname",
        "Custom Name",
        "Remote User",
        "Remote Password",
        "Notes / Location",
        "Status",
        "First Seen",
        "Last Active",
    ]

    for col_idx, h_text in enumerate(dev_headers, start=1):
        cell = ws_dev.cell(row=4, column=col_idx, value=h_text)
        cell.font = font_header
        cell.fill = fill_header
        cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)

    row_pos = 5
    if not df_devices.empty:
        for idx, r in df_devices.iterrows():
            entries = [
                r.get("mac_address", ""),
                r.get("current_ip", ""),
                r.get("ip_addresses", ""),
                r.get("vendor", ""),
                r.get("hostname", ""),
                r.get("custom_name", ""),
                r.get("remote_user", ""),
                r.get("remote_password", ""),
                r.get("notes", ""),
                r.get("status", ""),
                r.get("first_seen", ""),
                r.get("last_seen", ""),
            ]
            for col_idx, val in enumerate(entries, start=1):
                cell = ws_dev.cell(row=row_pos, column=col_idx, value=str(val) if pd.notna(val) else "")
                cell.border = thin_border
                cell.alignment = Alignment(vertical="center")
                if idx % 2 == 1:
                    cell.fill = fill_alt
                if col_idx == 10:  # Status
                    cell.alignment = Alignment(horizontal="center", vertical="center")
                    if str(val) == "Online":
                        cell.font = font_online
                    else:
                        cell.font = font_offline
            row_pos += 1

    # Freeze header and auto-filter
    ws_dev.freeze_panes = "A5"
    last_col_letter = get_column_letter(len(dev_headers))
    ws_dev.auto_filter.ref = f"A4:{last_col_letter}{max(4, row_pos - 1)}"

    for col in ws_dev.columns:
        max_len = 0
        col_letter = get_column_letter(col[0].column)
        for cell in col:
            if cell.row < 4:
                continue
            if cell.value:
                max_len = max(max_len, len(str(cell.value)))
        ws_dev.column_dimensions[col_letter].width = min(max(max_len + 3, 12), 40)

    # ---------------- SHEET 2: AVAILABLE (FREE) IPS ----------------
    ws_free = wb.create_sheet(title="Available IPs Pool")
    ws_free["A1"] = "Cached Available (Free) IP Pool"
    ws_free["A1"].font = font_title
    ws_free["A2"] = f"Total Free IPs: {len(df_free)} | Timestamp: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"
    ws_free["A2"].font = font_meta

    free_headers = ["Available IP Address", "Subnet Pool", "Last Verified"]
    for col_idx, h_text in enumerate(free_headers, start=1):
        cell = ws_free.cell(row=4, column=col_idx, value=h_text)
        cell.font = font_header
        cell.fill = fill_header
        cell.alignment = Alignment(horizontal="center", vertical="center")

    f_row_pos = 5
    if not df_free.empty:
        for idx, r in df_free.iterrows():
            entries = [r.get("ip_address", ""), r.get("subnet", ""), r.get("last_checked", "")]
            for col_idx, val in enumerate(entries, start=1):
                cell = ws_free.cell(row=f_row_pos, column=col_idx, value=str(val) if pd.notna(val) else "")
                cell.border = thin_border
                cell.alignment = Alignment(vertical="center")
                if idx % 2 == 1:
                    cell.fill = fill_alt
            f_row_pos += 1

    ws_free.freeze_panes = "A5"
    ws_free.auto_filter.ref = f"A4:C{max(4, f_row_pos - 1)}"
    for col in ws_free.columns:
        max_len = 0
        col_letter = get_column_letter(col[0].column)
        for cell in col:
            if cell.row < 4:
                continue
            if cell.value:
                max_len = max(max_len, len(str(cell.value)))
        ws_free.column_dimensions[col_letter].width = min(max(max_len + 3, 14), 35)

    buffer = io.BytesIO()
    wb.save(buffer)
    buffer.seek(0)
    return buffer