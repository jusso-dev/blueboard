#!/usr/bin/env python3
"""
Builds blueboard's Threat Model & Trust Boundary Map using Microsoft's official Azure
Public Service Icons (V25), producing both an editable Draw.io file (.drawio) and a
publication-grade vector SVG (.svg) that converts cleanly to PNG with rsvg-convert.

    ./scripts/build-threat-map-diagram.sh

Icons are (c) Microsoft and used unmodified under the Azure architecture icon terms
(no crop, flip, rotation, colour change or distortion), each labelled with its full
service name. Non-Azure services (Microsoft Graph, Defender XDR, Purview, Okta,
ServiceNow, Jira, and adversary telemetry) are drawn as clean labelled cards.
"""
import base64
import re
import sys
from html import escape
from pathlib import Path

ICONS = {
    "users": "identity/10230-icon-service-Users.svg",
    "appreg": "identity/10232-icon-service-App-Registrations.svg",
    "ca": "security/10233-icon-service-Conditional-Access.svg",
    "mi": "identity/10227-icon-service-Managed-Identities.svg",
    "rg": "general/10007-icon-service-Resource-Groups.svg",
    "frontdoor": "networking/10073-icon-service-Front-Door-and-CDN-Profiles.svg",
    "appsvc": "web/10035-icon-service-App-Services.svg",
    "func": "compute/10029-icon-service-Function-Apps.svg",
    "vnet": "networking/10061-icon-service-Virtual-Networks.svg",
    "nsg": "networking/10067-icon-service-Network-Security-Groups.svg",
    "pe": "other/02579-icon-service-Private-Endpoints.svg",
    "postgres": "databases/10131-icon-service-Azure-Database-PostgreSQL-Server.svg",
    "kv": "security/10245-icon-service-Key-Vaults.svg",
    "storage": "storage/10086-icon-service-Storage-Accounts.svg",
    "appi": "monitor/00012-icon-service-Application-Insights.svg",
    "dcr": "other/01857-icon-service-Data-Collection-Rules.svg",
    "law": "monitor/00009-icon-service-Log-Analytics-Workspaces.svg",
    "logic": "integration/02631-icon-service-Logic-Apps.svg",
    "sentinel": "security/10248-icon-service-Azure-Sentinel.svg",
    "foundry": "ai + machine learning/035746832-icon-service-AI-Foundry.svg",
    "aca": "other/02884-icon-service-Worker-Container-App.svg",
}

# Palette (Azure Architecture Center + Threat-Zone conventions)
BLUE = "#0078D4"
BLUE_LIGHT = "#EFF6FF"
ENTRA = "#6D28D9"
ENTRA_LIGHT = "#F5F3FF"
HOSTILE = "#B91C1C"
HOSTILE_LIGHT = "#FEF2F2"
AMBER = "#B45309"
AMBER_LIGHT = "#FFFBEB"
SLATE = "#0F172A"
SLATE_MID = "#475569"
MUTED = "#475569"
BORDER = "#CBD5E1"
READ = "#0F766E"
READ_LIGHT = "#F0FDFA"
WRITE = "#B91C1C"
SYNC = "#7C3AED"
VNET_COLOR = "#0369A1"
VNET_LIGHT = "#E0F2FE"
FONT = "-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif"


def _escape_mx_rich(line: str) -> str:
    """Escape plain text while preserving intentional <b>...</b> tags for Draw.io HTML labels."""
    parts = re.split(r"(<b>.*?</b>)", line)
    out = []
    for part in parts:
        if part.startswith("<b>") and part.endswith("</b>"):
            out.append(f"<b>{escape(part[3:-4])}</b>")
        else:
            out.append(escape(part))
    return "".join(out)


class Diagram:
    def __init__(self, icon_dir: Path, width: int, height: int):
        self.icon_dir = icon_dir
        self.w = width
        self.h = height
        self.mx_cells: list[str] = []
        self.svg_groups: list[str] = []
        self.svg_cards: list[str] = []
        self.svg_edges: list[str] = []
        self.svg_badges: list[str] = []
        self.nodes: dict[str, tuple[float, float, float, float]] = {}
        self.n = 2
        self._b64_cache: dict[str, str] = {}

    def _id(self) -> str:
        self.n += 1
        return f"c{self.n}"

    def _icon_uri(self, key: str) -> str:
        if key not in self._b64_cache:
            data = (self.icon_dir / ICONS[key]).read_bytes()
            self._b64_cache[key] = "data:image/svg+xml;base64," + base64.b64encode(data).decode()
        return self._b64_cache[key]

    def _mx_img(self, key: str) -> str:
        b64 = self._icon_uri(key).split(",", 1)[1]
        return "data:image/svg+xml," + b64

    def header(self, title: str, subtitle: str, x: float, y: float):
        cid = self._id()
        val = f"<b style='font-size:22px'>{escape(title)}</b><br>{escape(subtitle)}"
        style = f"text;html=1;whiteSpace=wrap;align=left;verticalAlign=top;fontSize=12;fontColor={SLATE};"
        self.mx_cells.append(
            f'<mxCell id="{cid}" value="{escape(val)}" style="{style}" vertex="1" parent="1">'
            f'<mxGeometry x="{x}" y="{y}" width="1860" height="56" as="geometry"/></mxCell>'
        )
        self.svg_cards.append(
            f'<text x="{x}" y="{y + 23}" font-family="{FONT}" font-size="22" font-weight="700" fill="{SLATE}">{escape(title)}</text>'
            f'<text x="{x}" y="{y + 44}" font-family="{FONT}" font-size="12.4" fill="{MUTED}">{escape(subtitle)}</text>'
        )

    def group(self, label: str, x: float, y: float, w: float, h: float,
              stroke=BLUE, fill=BLUE_LIGHT, dashed=True, icon=None, sublabel=None, stroke_width=1.6):
        gid = self._id()
        mx_label = f"<b>{escape(label)}</b>" + (
            f" <font style='font-size:10px' color='{MUTED}'>— {escape(sublabel)}</font>" if sublabel else ""
        )
        style = (
            f"rounded=1;arcSize=3;whiteSpace=wrap;html=1;fillColor={fill};strokeColor={stroke};strokeWidth={stroke_width};"
            f"{'dashed=1;dashPattern=6 4;' if dashed else ''}verticalAlign=top;align=left;spacingLeft={38 if icon else 14};"
            f"spacingTop=9;fontSize=12.5;fontColor={SLATE};container=0;"
        )
        self.mx_cells.append(
            f'<mxCell id="{gid}" value="{escape(mx_label)}" style="{style}" vertex="1" parent="1">'
            f'<mxGeometry x="{x}" y="{y}" width="{w}" height="{h}" as="geometry"/></mxCell>'
        )
        dash_attr = ' stroke-dasharray="7 4"' if dashed else ""
        self.svg_groups.append(
            f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="10" ry="10" '
            f'fill="{fill}" stroke="{stroke}" stroke-width="{stroke_width}"{dash_attr}/>'
        )
        tx = x + (38 if icon else 14)
        if icon:
            self._place_icon(icon, x + 12, y + 9, 20, target_layer="group")
        if sublabel:
            self.svg_groups.append(
                f'<text x="{tx}" y="{y + 23}" font-family="{FONT}" font-size="12.6" font-weight="700" fill="{SLATE}">'
                f'{escape(label)} <tspan font-weight="400" font-size="10.8" fill="{MUTED}">— {escape(sublabel)}</tspan></text>'
            )
        else:
            self.svg_groups.append(
                f'<text x="{tx}" y="{y + 23}" font-family="{FONT}" font-size="12.6" font-weight="700" fill="{SLATE}">{escape(label)}</text>'
            )
        return gid

    def _place_icon(self, key: str, x: float, y: float, size: float, target_layer="card"):
        cid = self._id()
        style = f"shape=image;html=1;aspect=fixed;imageAspect=0;image={self._mx_img(key)};"
        self.mx_cells.append(
            f'<mxCell id="{cid}" value="" style="{style}" vertex="1" parent="1">'
            f'<mxGeometry x="{x}" y="{y}" width="{size}" height="{size}" as="geometry"/></mxCell>'
        )
        img = f'<image href="{self._icon_uri(key)}" x="{x}" y="{y}" width="{size}" height="{size}" preserveAspectRatio="xMidYMid meet"/>'
        if target_layer == "group":
            self.svg_groups.append(img)
        else:
            self.svg_cards.append(img)

    def card(self, key, title: str, lines: list[str], x: float, y: float, w: float, h: float,
             stroke=BORDER, fill="#FFFFFF", badge: str | None = None, badge_color=HOSTILE,
             badge_pos: str = "bottom", top=True):
        cid = self._id()
        self.nodes[cid] = (x, y, w, h)
        mx_sub = "<br>".join(_escape_mx_rich(l) for l in lines)
        mx_val = f"<b>{escape(title)}</b>" + (f"<br><font style='font-size:10px' color='{MUTED}'>{mx_sub}</font>" if lines else "")
        if badge:
            mx_val += f"<br><font style='font-size:9.5px' color='{badge_color}'><b>{escape(badge)}</b></font>"
        style = (
            f"rounded=1;arcSize=8;whiteSpace=wrap;html=1;fillColor={fill};strokeColor={stroke};strokeWidth=1.2;"
            f"fontSize=11.5;fontColor={SLATE};align=left;verticalAlign={'top' if top else 'middle'};"
            f"spacingLeft={56 if key else 13};spacingRight=10;{'spacingTop=10;' if top else ''}"
        )
        self.mx_cells.append(
            f'<mxCell id="{cid}" value="{escape(mx_val)}" style="{style}" vertex="1" parent="1">'
            f'<mxGeometry x="{x}" y="{y}" width="{w}" height="{h}" as="geometry"/></mxCell>'
        )
        self.svg_cards.append(
            f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="8" ry="8" '
            f'fill="{fill}" stroke="{stroke}" stroke-width="1.25" filter="url(#shadow)"/>'
        )
        if key:
            icon_size = 34
            iy = (y + 12) if top else (y + (h - icon_size) / 2)
            self._place_icon(key, x + 11, iy, icon_size, target_layer="card")
        tx = x + (54 if key else 13)
        line_h = 14.4
        block_h = 16 + len(lines) * line_h
        ty = (y + 22) if top else (y + (h - block_h) / 2 + 12)
        self.svg_cards.append(
            f'<text x="{tx}" y="{ty}" font-family="{FONT}" font-size="12.0" font-weight="700" fill="{SLATE}">{escape(title)}</text>'
        )
        for i, raw in enumerate(lines):
            ly = ty + 16 + i * line_h
            parts = re.split(r"(<b>.*?</b>)", raw)
            tspans = []
            for part in parts:
                if part.startswith("<b>") and part.endswith("</b>"):
                    tspans.append(f'<tspan font-weight="700" fill="{SLATE}">{escape(part[3:-4])}</tspan>')
                elif part:
                    tspans.append(f'<tspan>{escape(part)}</tspan>')
            self.svg_cards.append(
                f'<text x="{tx}" y="{ly}" xml:space="preserve" font-family="{FONT}" font-size="10.2" fill="{MUTED}">{"".join(tspans)}</text>'
            )
        if badge:
            bw = max(56, len(badge) * 5.7 + 16)
            if badge_pos == "bottom-left":
                bx = tx
                by = y + h - 24
            elif badge_pos == "top":
                bx = x + w - bw - 8
                by = y + 8
            else:
                bx = x + w - bw - 8
                by = y + h - 24
            self.svg_cards.append(
                f'<rect x="{bx}" y="{by}" width="{bw}" height="17" rx="8.5" fill="{badge_color}" fill-opacity="0.11" stroke="{badge_color}" stroke-width="0.9"/>'
                f'<text x="{bx + bw/2}" y="{by + 11.8}" text-anchor="middle" font-family="{FONT}" font-size="9.2" font-weight="700" fill="{badge_color}">{escape(badge)}</text>'
            )
        return cid

    def note_lines(self, lines: list[str], x: float, y: float, w: float, size=10.0, color=MUTED, line_h=15.0):
        cid = self._id()
        mx_html = "<br>".join(_escape_mx_rich(l) for l in lines)
        style = f"text;html=1;whiteSpace=wrap;align=left;verticalAlign=top;fontSize={size};fontColor={color};"
        self.mx_cells.append(
            f'<mxCell id="{cid}" value="{escape(mx_html)}" style="{style}" vertex="1" parent="1">'
            f'<mxGeometry x="{x}" y="{y}" width="{w}" height="{len(lines) * line_h + 6}" as="geometry"/></mxCell>'
        )
        for i, raw in enumerate(lines):
            ly = y + 12 + i * line_h
            parts = re.split(r"(<b>.*?</b>)", raw)
            tspans = []
            for part in parts:
                if part.startswith("<b>") and part.endswith("</b>"):
                    tspans.append(f'<tspan font-weight="700" fill="{SLATE}">{escape(part[3:-4])}</tspan>')
                elif part:
                    tspans.append(f'<tspan>{escape(part)}</tspan>')
            self.svg_cards.append(
                f'<text x="{x}" y="{ly}" xml:space="preserve" font-family="{FONT}" font-size="{size}" fill="{color}">{"".join(tspans)}</text>'
            )

    def pill_badge(self, num: str, cx: float, cy: float, color: str):
        self.svg_badges.append(
            f'<circle cx="{cx}" cy="{cy}" r="10.5" fill="{color}" stroke="#FFFFFF" stroke-width="2"/>'
            f'<text x="{cx}" y="{cy + 3.7}" text-anchor="middle" font-family="{FONT}" font-size="10.3" font-weight="700" fill="#FFFFFF">{escape(num)}</text>'
        )

    def edge(self, src: str, dst: str, num: str = "", color=SLATE, dashed=False,
             points: list[tuple[float, float]] | None = None,
             exit_pt=(1.0, 0.5), entry_pt=(0.0, 0.5), both=False, width=1.8,
             badge_pos: tuple[float, float] | None = None):
        eid = self._id()
        style = (
            f"edgeStyle=orthogonalEdgeStyle;rounded=1;html=1;endArrow=block;endFill=1;strokeColor={color};strokeWidth={width};"
            f"fontSize=11;fontStyle=1;fontColor={color};labelBackgroundColor=#FFFFFF;labelBorderColor=none;"
            f"{'dashed=1;' if dashed else ''}{'startArrow=block;startFill=1;' if both else ''}"
            f"exitX={exit_pt[0]};exitY={exit_pt[1]};exitDx=0;exitDy=0;"
            f"entryX={entry_pt[0]};entryY={entry_pt[1]};entryDx=0;entryDy=0;"
        )
        pts_xml = ""
        if points:
            pts_xml = '<Array as="points">' + "".join(f'<mxPoint x="{px}" y="{py}"/>' for px, py in points) + "</Array>"
        self.mx_cells.append(
            f'<mxCell id="{eid}" value="{escape(num)}" style="{style}" edge="1" parent="1" source="{src}" target="{dst}">'
            f'<mxGeometry relative="1" as="geometry">{pts_xml}</mxGeometry></mxCell>'
        )

        sx, sy, sw, sh = self.nodes[src]
        dx, dy, dw, dh = self.nodes[dst]
        p0 = (sx + sw * exit_pt[0], sy + sh * exit_pt[1])
        p1 = (dx + dw * entry_pt[0], dy + dh * entry_pt[1])
        poly = [p0] + (list(points) if points else []) + [p1]
        d_cmd = self._rounded_path(poly, radius=8)
        marker_id = f"arr-{color.lstrip('#')}"
        dash_attr = ' stroke-dasharray="5 4"' if dashed else ""
        start_attr = f' marker-start="url(#{marker_id}-start)"' if both else ""
        self.svg_edges.append(
            f'<path d="{d_cmd}" fill="none" stroke="{color}" stroke-width="{width}" '
            f'stroke-linejoin="round" stroke-linecap="round"{dash_attr}{start_attr} marker-end="url(#{marker_id})"/>'
        )
        if num:
            if badge_pos is None:
                mid = len(poly) // 2
                bx = (poly[mid - 1][0] + poly[mid][0]) / 2
                by = (poly[mid - 1][1] + poly[mid][1]) / 2
                badge_pos = (bx, by)
            self.pill_badge(num, badge_pos[0], badge_pos[1], color)

    @staticmethod
    def _rounded_path(pts: list[tuple[float, float]], radius=8.0) -> str:
        if len(pts) < 2:
            return ""
        out = [f"M {pts[0][0]:.1f} {pts[0][1]:.1f}"]
        for i in range(1, len(pts) - 1):
            ax, ay = pts[i - 1]
            bx, by = pts[i]
            cx, cy = pts[i + 1]
            v1x, v1y = bx - ax, by - ay
            v2x, v2y = cx - bx, cy - by
            l1 = (v1x * v1x + v1y * v1y) ** 0.5
            l2 = (v2x * v2x + v2y * v2y) ** 0.5
            if l1 < 1e-3 or l2 < 1e-3:
                continue
            r = min(radius, l1 / 2, l2 / 2)
            p_before = (bx - v1x / l1 * r, by - v1y / l1 * r)
            p_after = (bx + v2x / l2 * r, by + v2y / l2 * r)
            out.append(f"L {p_before[0]:.1f} {p_before[1]:.1f}")
            out.append(f"Q {bx:.1f} {by:.1f} {p_after[0]:.1f} {p_after[1]:.1f}")
        out.append(f"L {pts[-1][0]:.1f} {pts[-1][1]:.1f}")
        return " ".join(out)

    def legend_flows(self, title: str, x: float, y: float, w: float, h: float,
                     items: list[tuple[str, str, str, str]], footer: list[str]):
        self.group(title, x, y, w, h, stroke=BORDER, fill="#FFFFFF", dashed=False)
        cy = y + 44
        for num, color, lead, desc in items:
            self.pill_badge(num, x + 22, cy - 3.5, color)
            self.svg_cards.append(
                f'<text x="{x + 38}" y="{cy}" font-family="{FONT}" font-size="10.4" fill="{SLATE}">'
                f'<tspan font-weight="700">{escape(lead)}</tspan> '
                f'<tspan fill="{MUTED}">{escape(desc)}</tspan></text>'
            )
            cy += 23.0
        cy += 8
        for line in footer:
            self.svg_cards.append(
                f'<text x="{x + 14}" y="{cy}" font-family="{FONT}" font-size="10.1" font-weight="600" fill="{SLATE}">{escape(line)}</text>'
            )
            cy += 15.5
        mx_html = "<br>".join(f"<font color='{c}'><b>{n}</b></font> <b>{escape(l)}</b> {escape(d)}" for n, c, l, d in items)
        mx_html += "<br><br>" + "<br>".join(f"<b>{escape(f)}</b>" for f in footer)
        cid = self._id()
        style = f"text;html=1;whiteSpace=wrap;align=left;verticalAlign=top;fontSize=10.3;fontColor={SLATE};"
        self.mx_cells.append(
            f'<mxCell id="{cid}" value="{escape(mx_html)}" style="{style}" vertex="1" parent="1">'
            f'<mxGeometry x="{x + 12}" y="{y + 32}" width="{w - 24}" height="{h - 38}" as="geometry"/></mxCell>'
        )

    def to_drawio(self) -> str:
        return (
            '<mxfile host="blueboard" type="device"><diagram id="threat-map" name="blueboard Threat Model Map">'
            f'<mxGraphModel dx="{self.w}" dy="{self.h}" grid="0" gridSize="10" guides="1" tooltips="1" '
            f'connect="1" arrows="1" fold="1" page="1" pageScale="1" pageWidth="{self.w}" pageHeight="{self.h}" '
            'background="#FFFFFF" math="0" shadow="0"><root>'
            '<mxCell id="0"/><mxCell id="1" parent="0"/>'
            + "".join(self.mx_cells)
            + "</root></mxGraphModel></diagram></mxfile>"
        )

    def to_svg(self) -> str:
        colors = {BLUE, SLATE, SLATE_MID, READ, WRITE, SYNC, VNET_COLOR, AMBER, ENTRA, "#64748B"}
        markers = []
        for col in sorted(colors):
            mid = f"arr-{col.lstrip('#')}"
            markers.append(
                f'<marker id="{mid}" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto">'
                f'<path d="M 0 1 L 9 5 L 0 9 z" fill="{col}"/></marker>'
                f'<marker id="{mid}-start" viewBox="0 0 10 10" refX="1.5" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto">'
                f'<path d="M 10 1 L 1 5 L 10 9 z" fill="{col}"/></marker>'
            )
        defs = (
            "<defs>"
            '<filter id="shadow" x="-4%" y="-6%" width="108%" height="116%">'
            '<feDropShadow dx="0" dy="1.5" stdDeviation="2.2" flood-color="#0F172A" flood-opacity="0.06"/>'
            "</filter>"
            + "".join(markers)
            + "</defs>"
        )
        return (
            f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {self.w} {self.h}" width="{self.w}" height="{self.h}">'
            + defs
            + f'<rect x="0" y="0" width="{self.w}" height="{self.h}" fill="#FFFFFF"/>'
            + "".join(self.svg_groups)
            + "".join(self.svg_edges)
            + "".join(self.svg_cards)
            + "".join(self.svg_badges)
            + "</svg>"
        )


def build(icon_dir: Path) -> Diagram:
    W, H = 1980, 1370
    d = Diagram(icon_dir, W, H)

    d.header(
        "blueboard Threat Model & Trust Boundary Map on Azure (TM-01 – TM-60)",
        "Asset-centred STRIDE + Agentic SOC threat mapping across Trust Zones TZ-0 to TZ-7 · Production profile (Australia East / Southeast) · Controls traced to code & tests",
        30, 16,
    )

    # ── Band 1: TZ-7 Operators, Identity Plane & Release Pipeline ────────────
    d.group(
        "TZ-7 · Operators, Entra Identity Plane & Release Pipeline",
        30, 82, 1920, 140,
        stroke=ENTRA, fill=ENTRA_LIGHT, dashed=True,
        sublabel="Platform-admin trust boundary (A6) · Entra SSO, Conditional Access, Managed Identities & attested releases",
    )
    appreg = d.card(
        "appreg", "Microsoft Entra App Registration",
        ["blueboard-<env> · Single-tenant · Auth Code + PKCE",
         "No client secret · 5 app roles · role changes audited"],
        48, 118, 456, 90, stroke="#DDD6FE", badge="TM-15 · TM-42", badge_color=ENTRA, badge_pos="bottom-left",
    )
    ca = d.card(
        "ca", "Microsoft Entra Conditional Access & PIM",
        ["Phishing-resistant MFA · compliant device · 4h sign-in",
         "Report-only until enforced (A2) · PIM for Approvers/Admins"],
        522, 118, 456, 90, stroke="#DDD6FE", badge="TM-08 · TM-28 · TM-29 · TM-41", badge_color=ENTRA, badge_pos="bottom-left",
    )
    mi = d.card(
        "mi", "User-Assigned Managed Identities",
        ["blueboard-id-api: Graph/MDE/Sentinel + schema admin",
         "blueboard-id-db: least-privilege runtime DB role only"],
        996, 118, 468, 90, stroke="#DDD6FE", badge="TM-16 · TM-31 · TM-32", badge_color=ENTRA, badge_pos="bottom-left",
    )
    rg = d.card(
        "rg", "Azure Resource Group & Release Pipeline",
        ["SHA-256 + Sigstore provenance (BB_RELEASE) · SHA-pinned CI",
         "scm locked to DEPLOYER_IP_RANGES · Australian region lock"],
        1482, 118, 450, 90, stroke="#DDD6FE", badge="TM-23 · TM-27 · TM-36", badge_color=ENTRA, badge_pos="bottom-left",
    )

    # ── Left Column: TZ-0 (Hostile), TZ-1 (People), TZ-2 (Agents), Residuals ─
    d.group(
        "TZ-0 · Adversary Data",
        30, 240, 310, 200,
        stroke=HOSTILE, fill=HOSTILE_LIGHT, dashed=True, sublabel="Hostile · Data only",
    )
    tz0 = d.card(
        None, "Attacker-Controlled Telemetry",
        ["Email subjects, command lines, URLs,",
         "OAuth app names, ticket comments,",
         "external TI advisories (quoted data)",
         "<b>Guards:</b> BiDi strip · no raw HTML ·",
         "CSV formula guard · secret filter"],
        46, 278, 278, 148, stroke="#FCA5A5", badge="TM-01 · 03 · 13 · 17 · 18 · 54", badge_color=HOSTILE, badge_pos="bottom-left",
    )

    d.group(
        "TZ-1 · People (SPA)",
        30, 456, 310, 224,
        stroke=BLUE, fill=BLUE_LIGHT, dashed=False, sublabel="Accountable · PKCE",
    )
    tz1 = d.card(
        "users", "SOC Analysts, Approvers & Admins",
        ["Analysts: Post · Hunt · Request",
         "Approvers: human-only Approve",
         "Admins: separate · 2-admin loosen",
         "<b>Controls:</b> 15m idle sign-out ·",
         "confirm_target · no self-approval",
         "inactivity disable · export audit"],
        46, 494, 278, 172, stroke="#93C5FD", badge="TM-08 · 09 · 29 · 30 · 38 · 44", badge_color=BLUE, badge_pos="bottom-left",
    )

    d.group(
        "TZ-2 · Agents & External MCP",
        30, 696, 310, 344,
        stroke=AMBER, fill=AMBER_LIGHT, dashed=True, sublabel="Untrusted intent",
    )
    tz2_ag = d.card(
        "aca", "AI Agents (Entra Agent ID / ACA)",
        ["App-only JWT · Approve stripped",
         "Zero Microsoft write credentials",
         "Per-principal budgets, risk & traces",
         "Disable releases claims & webhooks"],
        46, 734, 278, 138, stroke="#FCD34D", badge="TM-01 · 12 · 19 · 25 · 47–51", badge_color=AMBER, badge_pos="bottom-left",
    )
    tz2_llm = d.card(
        "foundry", "Microsoft Foundry & External MCP",
        ["Sentinel MCP · Perception · LLMs",
         "Cross-MCP outputs untrusted",
         "<b>Residual:</b> model data residency",
         "is consumer-owned (A5)"],
        46, 886, 278, 140, stroke="#FCD34D", badge="TM-02 · TM-26 · TM-43", badge_color=AMBER, badge_pos="bottom-left",
    )

    d.group(
        "Top Residual Risks (Production)",
        30, 1056, 310, 264,
        stroke=HOSTILE, fill="#FFFFFF", dashed=False, sublabel="§8 Summary",
    )
    d.note_lines(
        [
            "<b>1. TM-26 (12 Med):</b> Agent LLM provider egress",
            "   Board cannot control model residency (A5).",
            "<b>2. TM-23 / 27 (10 Med):</b> NuGet lock files;",
            "   sign in to gh for Sigstore provenance.",
            "<b>3. TM-32 (10 Med):</b> Split migration & MS MI.",
            "<b>4. TM-04 (10 Med):</b> Complete protected_* lists.",
            "<b>5. TM-09 (9 Med):</b> Approver fatigue (confirm).",
            "<b>6. TM-08 / 28 / 29 (8 Med):</b> Enforce CA (A2);",
            "   disable on board for immediate cut-off.",
            "<b>mvp profile:</b> adds TM-35 (8) & no Sentinel",
            "   audit export (TM-24) — evaluation only.",
        ],
        46, 1094, 280, size=9.8, color=MUTED, line_h=19.2,
    )

    # ── Centre Column: TZ-3 (Edge/Web), TZ-4 (TCB), TZ-5 (Private Data/Audit) ─
    CX = 386
    CW = 876

    d.group(
        "TZ-3 · Edge WAF & Static Web Host",
        CX, 240, CW, 148,
        stroke=SLATE_MID, fill="#F8FAFC", dashed=True,
        sublabel="Public HTTPS · Zero managed identity, zero secrets, zero board data",
    )
    fd = d.card(
        "frontdoor", "Azure Front Door & WAF (Optional)",
        ["OWASP DRS 2.1 · Bot Manager · per-IP rate limit",
         "Locks origins by X-Azure-FDID · country allow-list"],
        CX + 18, 278, 412, 96, stroke="#94A3B8", badge="TM-19 · TM-34 · TM-36", badge_color=SLATE_MID, badge_pos="bottom-left",
    )
    web = d.card(
        "appsvc", "Azure App Service Web App",
        ["React SPA + .NET 10 host · /config.json (public only)",
         "Strict CSP · HSTS · TLS 1.3 · DEV_AUTH refused in Azure"],
        CX + 446, 278, 412, 96, stroke=BLUE, badge="TM-15 · TM-17 · TM-34", badge_color=BLUE, badge_pos="bottom-left",
    )

    d.group(
        "TZ-4 · Board Trusted Computing Base (TCB)",
        CX, 406, CW, 248,
        stroke=BLUE, fill=BLUE_LIGHT, dashed=False, stroke_width=2.2,
        sublabel="Single policy, approval & Microsoft credential boundary · Australia East / Southeast",
    )
    api = d.card(
        "func", "Azure Functions · blueboard-api (Flex Consumption FC1 · .NET 10)",
        ["<b>AuthN/Z Gate:</b> Entra JWT (JWKS/iss/aud/tid/exp) · Board.Access scope · strips Approve/Admin from agents (TM-08, TM-15)",
         "<b>PolicyEngine:</b> alias-aware protected_users/devices/apps/indicators (Entra/MDE/Intune/Okta) · 2-admin loosen (TM-04–07, 44, 55, 60)",
         "<b>Approval & Broker:</b> decided_by <> requested_by · confirm_target · 2-approver · re-check · atomic claim · auto-revert (TM-07–09, 21, 43, 46)",
         "<b>Query & Egress Guards:</b> lexical KQL + back-test SHA-256 (TM-10, 57–59) · OutboundGuard SSRF/DNS rebind (TM-11) · Purview/secret guard (TM-14)",
         "<b>Abuse & Observability:</b> Postgres token buckets · trace redactor · risk score · MCP & REST budget caps (TM-19, 47–50)",
         "<b>Graph & Webhook Integrity:</b> timeline/graph computed on read (claims marked) · inbound ticket HMAC + nonce replay guard (TM-51, 53, 54)"],
        CX + 18, 444, 840, 194, stroke=BLUE, badge="TCB · Dry-Run Default", badge_color=BLUE, badge_pos="top",
    )

    d.group(
        "TZ-5 · Private Data, Secrets & Audit Tier",
        CX, 672, CW, 648,
        stroke=VNET_COLOR, fill=VNET_LIGHT, dashed=True, icon="vnet",
        sublabel="BB_PROFILE=production · VNet + NSGs + Private Endpoints + TLS 1.3",
    )
    nsg = d.card(
        "nsg", "Azure Network Security Groups",
        ["Deny Internet inbound · VNet 5432/443",
         "NAT Gateway static egress"],
        CX + 18, 712, 290, 92, stroke=VNET_COLOR, badge="TM-35", badge_color=VNET_COLOR, badge_pos="bottom-left",
    )
    pe = d.card(
        "pe", "Azure Private Endpoints + Private DNS",
        ["Private link to PostgreSQL, Key Vault & Storage (blob/queue/table)",
         "publicNetworkAccess: Disabled · AllowAzureServices removed (mvp: TM-35)"],
        CX + 324, 712, 534, 92, stroke=VNET_COLOR, badge="TM-33 · TM-35", badge_color=VNET_COLOR, badge_pos="bottom-left",
    )
    pg = d.card(
        "postgres", "Azure Database for PostgreSQL Flexible Server 16",
        ["Entra-only auth (passwordAuth: Disabled) · PG_SSL_MODE=VerifyFull (TLS 1.3) · parameterised Npgsql",
         "Runtime role blueboard_app: no DDL · append-only audit_log triggers refuse UPDATE/DELETE/TRUNCATE for all roles",
         "pgaudit (ddl,role,misc_set) · policy_overrides capped by policy.json · retention >= 30d (audit_log never purged)"],
        CX + 18, 822, 840, 114, stroke=VNET_COLOR, badge="TM-16 · TM-24 · TM-31 · TM-33 · TM-37 · TM-45", badge_color=VNET_COLOR, badge_pos="bottom-left",
    )
    kv = d.card(
        "kv", "Azure Key Vault (RBAC + Purge Protection)",
        ["policy.json · webhook & ticket HMAC secrets",
         "Okta non-exportable RSA signing key (Crypto User)"],
        CX + 18, 954, 412, 96, stroke=VNET_COLOR, badge="TM-22 · TM-52 · TM-53 · TM-56", badge_color=VNET_COLOR, badge_pos="bottom-left",
    )
    storage = d.card(
        "storage", "Azure Storage Account (RBAC Only)",
        ["Functions host & deployment package only (no board data)",
         "allowSharedKeyAccess: false · TLS 1.2 · Private Endpoints"],
        CX + 446, 954, 412, 96, stroke=VNET_COLOR, badge="TM-34 · TM-35", badge_color=VNET_COLOR, badge_pos="bottom-left",
    )
    appi = d.card(
        "appi", "Application Insights",
        ["Workspace-based telemetry",
         "Local auth disabled (Entra)",
         "HTTP read audit transfer"],
        CX + 18, 1068, 266, 116, stroke=BORDER, badge="TM-40", badge_color=SLATE_MID, badge_pos="bottom-left",
    )
    dcr = d.card(
        "dcr", "Data Collection Rule",
        ["1-min audit_log export",
         "Custom-BlueboardAudit_CL",
         "High-water mark (no skip)"],
        CX + 300, 1068, 272, 116, stroke=SYNC, badge="TM-24 (Prod)", badge_color=SYNC, badge_pos="bottom-left",
    )
    law = d.card(
        "law", "Log Analytics Workspace",
        ["BlueboardAudit_CL (365d)",
         "pgaudit DDL & WAF logs",
         "External tamper detection"],
        CX + 588, 1068, 270, 116, stroke=SYNC, badge="TM-24 · TM-31", badge_color=SYNC, badge_pos="bottom-left",
    )
    d.note_lines(
        [
            "<b>Tamper-evident audit (TM-24 / TM-31):</b> Every audit_log row ships outside PostgreSQL to BlueboardAudit_CL (365d); pgaudit logs DDL/trigger edits.",
            "<b>mvp profile boundary (TM-35):</b> Public PostgreSQL (AllowAzureServices), @secure() app settings, TLS 1.2, no VNet/NSGs, no Sentinel audit export.",
            "<b>Data residency:</b> All TZ-3 / TZ-4 / TZ-5 resources are locked to australiaeast or australiasoutheast in infra/main.bicep.",
        ],
        CX + 18, 1204, 840, size=9.9, color=MUTED, line_h=17.5,
    )

    # ── Right Column: TZ-6 (Microsoft Security Plane & Connectors) + Legend ──
    RX = 1326
    RW = 624

    d.group(
        "TZ-6 · Microsoft Security Plane & Connectors",
        RX, 240, RW, 598,
        stroke=READ, fill=READ_LIGHT, dashed=True,
        sublabel="Origin-locked MsClient · OutboundGuard SSRF",
    )
    ms_graph = d.card(
        None, "Microsoft Graph Security, Defender XDR, Intune & Purview",
        ["Read: incidents, alerts_v2, hunting, entity & Purview labels/processContent",
         "Write (approved only): isolate/scan/forensics, disable user/SP, purge mail",
         "Intune actions resolve MDE ↔ Intune ↔ Entra device aliases fail-closed"],
        RX + 18, 276, 588, 106, stroke=READ, badge="TM-04 · 06 · 10 · 14 · 60", badge_color=READ, badge_pos="bottom-left",
    )
    sentinel = d.card(
        "sentinel", "Microsoft Sentinel (SIEM · TI · Detections · Analytics)",
        ["publish_ti_indicator requires independent second-principal malicious IOC",
         "create_detection_rule requires board-run back-test SHA-256 (<= 500/day)",
         "9 scheduled board-integrity rules watch BlueboardAudit_CL"],
        RX + 18, 396, 588, 106, stroke=BLUE, badge="TM-20 · TM-31 · TM-57 · TM-58 · TM-59", badge_color=BLUE, badge_pos="bottom-left",
    )
    logic = d.card(
        "logic", "Sentinel Automation Rule (Azure Logic App)",
        ["System Managed Identity (Board.Post) → POST /api/incidents/{id}/sync",
         "Board fetches authoritative incident from Graph server-side (no body trust)"],
        RX + 18, 516, 588, 88, stroke=SYNC, badge="TM-01 · TM-15", badge_color=SYNC, badge_pos="bottom-left",
    )
    connectors = d.card(
        None, "Optional Connectors: Okta, ServiceNow & Jira",
        ["Okta: Key Vault private_key_jwt + cross-IdP alias conflict check (no secondEmail)",
         "ServiceNow / Jira inbound: HMAC + 5m single-use nonce · quoted untrusted chat",
         "Outbound ticket sync sends structured enums only (no justifications or IOCs)"],
        RX + 18, 618, 588, 104, stroke="#94A3B8", badge="TM-52 · TM-53 · TM-54 · TM-55 · TM-56", badge_color=SLATE_MID, badge_pos="bottom-left",
    )
    sinks = d.card(
        None, "Opt-In Public TI Feeds & Notification Sinks",
        ["TiFetcher (token-free, 25 MB, exact hosts) · Teams/Email/ntfy (no justifications)",
         "OutboundGuard blocks private IPs, IPv6 transition ranges & DNS rebinding"],
        RX + 18, 736, 588, 86, stroke="#94A3B8", badge="TM-03 · TM-11 · TM-39", badge_color=SLATE_MID, badge_pos="bottom-left",
    )

    d.legend_flows(
        "Trust-Boundary Crossings & Control Legend",
        RX, 854, RW, 466,
        items=[
            ("1", HOSTILE, "TZ-0 → TZ-6 / TZ-4 Hostile Input:", "Telemetry & tickets treated as data only (TM-01, 03, 17, 54)"),
            ("2", BLUE, "TZ-1 → TZ-3 / TZ-4 Human Auth:", "PKCE + CA + idle sign-out + 2-approver gate (TM-08, 09, 28–30)"),
            ("3", AMBER, "TZ-2 ↔ TZ-4 Agent MCP:", "App-only JWT (Approve stripped), caps & traces (TM-01, 12, 19, 47–51)"),
            ("4", VNET_COLOR, "TZ-4 ↔ TZ-5 Private Data:", "VNet + Private Endpoints + VerifyFull TLS 1.3 (TM-16, 33, 35, 45)"),
            ("5", READ, "TZ-4 ↔ TZ-6 Guarded Reads:", "Origin-locked Graph/MDE/Purview + lexical KQL guard (TM-10, 14, 57–59)"),
            ("6", WRITE, "TZ-4 → TZ-6 Brokered Writes:", "Policy re-checked + human approval; dry-run default (TM-04–07, 20, 60)"),
            ("7", SYNC, "TZ-5 → TZ-6 Audit Export:", "1-min DCE/DCR to BlueboardAudit_CL + 9 Sentinel rules (TM-24, 31)"),
            ("8", ENTRA, "TZ-7 → TZ-4 / TZ-5 Operators:", "Entra CA/PIM, attested releases, scm IP lock (TM-23, 27, 32, 36)"),
        ],
        footer=[
            "Coverage: all 60 threats (TM-01–TM-60; TM-22 closed) mapped across TZ-0 through TZ-7.",
            "Security invariant: agents hold zero Microsoft write credentials; every destructive write",
            "passes alias-aware policy checks and independent human approval (decided_by <> requested_by).",
        ],
    )

    # ── Orthogonal Routed Edges (dedicated non-overlapping gutters) ──────────
    # Left gutter: x = 352..378
    # 1: Adversary telemetry -> Graph/Defender via top corridor (y = 229)
    d.edge(tz0, ms_graph, "1", color=HOSTILE, dashed=True,
           exit_pt=(0.5, 0), entry_pt=(0.25, 0),
           points=[(185, 228), (1495, 228)], badge_pos=(825, 228))
    # 2: People -> Web/Front Door and directly to API (x = 358)
    d.edge(tz1, fd, "2", color=BLUE,
           exit_pt=(1, 0.25), entry_pt=(0, 0.5),
           points=[(356, 537), (356, 326)], badge_pos=(356, 420))
    d.edge(tz1, api, "", color=BLUE,
           exit_pt=(1, 0.58), entry_pt=(0, 0.26),
           points=[(370, 594), (370, 493)])
    # Front Door -> Web App
    d.edge(fd, web, "", color=SLATE_MID, exit_pt=(1, 0.5), entry_pt=(0, 0.5))
    # 3: Agents <-> API (x = 370)
    d.edge(tz2_ag, api, "3", color=AMBER, both=True,
           exit_pt=(1, 0.36), entry_pt=(0, 0.62),
           points=[(370, 784), (370, 560)], badge_pos=(370, 678))
    # Agents <-> Foundry/External MCP
    d.edge(tz2_ag, tz2_llm, "", color=AMBER, both=True, dashed=True,
           exit_pt=(0.5, 1), entry_pt=(0.5, 0))

    # 4: API -> Private Endpoints (clean drop at x = 1130, completely right of TZ-5 sublabel)
    d.edge(api, pe, "4", color=VNET_COLOR,
           exit_pt=(0.86, 1), entry_pt=(0.78, 0),
           points=[(1127, 662), (1127, 662)], badge_pos=(1127, 662))
    d.edge(pe, nsg, "", color=VNET_COLOR, dashed=True, exit_pt=(0, 0.5), entry_pt=(1, 0.5))
    d.edge(pe, pg, "", color=VNET_COLOR, exit_pt=(0.5, 1), entry_pt=(0.68, 0))
    d.edge(pg, kv, "", color=VNET_COLOR, dashed=True, exit_pt=(0.24, 1), entry_pt=(0.5, 0))
    d.edge(pg, storage, "", color=VNET_COLOR, dashed=True, exit_pt=(0.76, 1), entry_pt=(0.5, 0))

    # 7: Observability & Audit Export (DCR -> LAW -> Sentinel)
    d.edge(dcr, law, "7", color=SYNC, exit_pt=(1, 0.5), entry_pt=(0, 0.5), badge_pos=(966, 1126))

    # Right gutter: x = 1278..1314
    # 5: Guarded Read-Only Ingest & Hunts (x = 1280)
    d.edge(api, ms_graph, "5", color=READ, both=True,
           exit_pt=(1, 0.20), entry_pt=(0, 0.35),
           points=[(1280, 483), (1280, 313)], badge_pos=(1280, 386))
    d.edge(api, sentinel, "", color=READ,
           exit_pt=(1, 0.52), entry_pt=(0, 0.30),
           points=[(1280, 545), (1280, 428)])
    d.edge(api, sinks, "", color=SLATE_MID, dashed=True,
           exit_pt=(1, 0.88), entry_pt=(0, 0.5),
           points=[(1280, 615), (1280, 779)])

    # 6: Policy-Gated Brokered Writes (x = 1298)
    d.edge(api, ms_graph, "6", color=WRITE, width=2.4,
           exit_pt=(1, 0.36), entry_pt=(0, 0.72),
           points=[(1298, 514), (1298, 352)], badge_pos=(1298, 436))
    d.edge(api, sentinel, "", color=WRITE, width=2.0, dashed=True,
           exit_pt=(1, 0.62), entry_pt=(0, 0.68),
           points=[(1298, 564), (1298, 468)])
    d.edge(api, connectors, "", color=WRITE, width=1.8, both=True,
           exit_pt=(1, 0.74), entry_pt=(0, 0.5),
           points=[(1298, 588), (1298, 670)])

    # Sentinel Logic App -> API real-time sync (x = 1314)
    d.edge(logic, api, "", color=SYNC,
           exit_pt=(0, 0.5), entry_pt=(1, 0.82),
           points=[(1314, 560), (1314, 603)])
    # LAW -> Sentinel rules (x = 1314, bottom-up)
    d.edge(law, sentinel, "", color=SYNC, dashed=True,
           exit_pt=(1, 0.5), entry_pt=(0, 0.88),
           points=[(1314, 1126), (1314, 489)])

    # 8: TZ-7 Managed Identities / Operators -> TZ-4 TCB (clean lane at x = 1268)
    d.edge(mi, api, "8", color=ENTRA, dashed=True,
           exit_pt=(0.5, 1), entry_pt=(0.94, 0),
           points=[(1230, 228), (1268, 228), (1268, 396), (1194, 396)], badge_pos=(1268, 314))

    d.note_lines(
        [
            "Official Azure architecture icons (c) Microsoft, used unmodified under the Azure architecture icon terms. "
            "Microsoft Graph, Defender XDR, Purview, Okta, ServiceNow, Jira and adversary telemetry have no official Azure icon and are drawn as plain labelled cards.",
        ],
        30, H - 24, W - 60, size=9.6, color=MUTED,
    )
    return d


if __name__ == "__main__":
    if len(sys.argv) not in (3, 4):
        sys.exit(__doc__)
    icon_dir = Path(sys.argv[1])
    drawio_out = Path(sys.argv[2])
    svg_out = Path(sys.argv[3]) if len(sys.argv) == 4 else drawio_out.with_suffix(".svg")
    missing = [p for p in ICONS.values() if not (icon_dir / p).exists()]
    if missing:
        sys.exit(f"missing icons: {missing}")
    diagram = build(icon_dir)
    drawio_out.write_text(diagram.to_drawio(), encoding="utf-8")
    svg_out.write_text(diagram.to_svg(), encoding="utf-8")
    print(f"wrote {drawio_out} and {svg_out}")
