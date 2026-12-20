#!/usr/bin/env python3
"""
ren.py — CLI OSINT toolkit v2.8.0
Fitur:
  - Menu interaktif kalau dipanggil tanpa argumen (termasuk combo C1-C7)
  - Setiap fitur auto-save output ke output/<fitur>/ (termasuk error)
  - Panduan lengkap tiap fitur di menu
  - Fallback subdomain: crt.sh → crt.name → Cert Spotter
  - Error selalu disimpan ke output/errors/
  - Auto-load .env (UNWIRED_TOKEN, VT_API_KEY, HIBP_API_KEY)
  - GPS parser DMS + decimal + Composite:GPSPosition
  - Phone lookup multi-sumber + normalize 08 -> +62
  - Social Instagram: URL + scrape publik + optional Apify
  - Email footprint: Gravatar, Keybase, GitHub, HIBP
  - Fitur: userrecon, holehe, phoneinfoga, whois, dns, ssl, crtsh,
    ipinfo, geo-batch, ports, tempmail, hibp
  - Combo pipeline: C1 domain, C2 ip, C3 phone, C4 email,
    C5 user, C6 media, C7 network
"""

import argparse
import csv
import hashlib
import ipaddress
import json
import os
import re
import shlex
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import defaultdict
from pathlib import Path

try:
    from rich.console import Console
    from rich.table import Table
    from rich.panel import Panel
    from rich import box
except ImportError:
    print("[!] rich belum terinstall. Jalankan: python -m pip install rich", file=sys.stderr)
    raise SystemExit(1)

console = Console()
VERSION = "2.8.0"
AUTHOR = "ren"
OUTPUT_ROOT = Path("output")
ASCII_ART = r"""
  ___  ____ ___ _   _ _____
 / _ \/ ___|_ _| \ | |_   _|
| | | \___ \| ||  \| | | |
| |_| |___) | || |\  | | |
 \___/|____/___|_| \_| |_|
"""


def load_dotenv(path=".env"):
    env_path = Path(path)
    if not env_path.exists():
        return
    try:
        for line in env_path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            key = key.strip()
            value = value.strip().strip('"').strip("'")
            if key and key not in os.environ:
                os.environ[key] = value
    except Exception:
        pass


load_dotenv()


def print_header():
    console.print(f"[bold cyan]{ASCII_ART}[/bold cyan]")
    console.print(f"[dim]by: {AUTHOR}  v{VERSION}[/dim]\n")


def die(message, code=1, feature="error", target="unknown"):
    console.print(f"[red]{message}[/red]")
    try:
        folder = OUTPUT_ROOT / "errors"
        folder.mkdir(parents=True, exist_ok=True)
        stamp = time.strftime("%Y%m%d_%H%M%S")
        path = folder / f"{stamp}_{feature}_{re.sub(r'[^A-Za-z0-9._-]+', '_', str(target))[:40]}.txt"
        path.write_text(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {feature} | {target}\n{message}\n", encoding="utf-8")
        console.print(f"[dim]Error disimpan: {path}[/dim]")
    except Exception:
        pass
    raise SystemExit(code)


# ------------------------------ OUTPUT SAVER -------------------------

def _slug(text, max_len=40):
    text = re.sub(r"[^A-Za-z0-9._-]+", "_", str(text)).strip("_")
    return text[:max_len] or "result"


def save_output(feature, target, data, text_repr=None):
    folder = OUTPUT_ROOT / feature
    folder.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%d_%H%M%S")
    base = folder / f"{stamp}_{_slug(target)}"
    json_path = base.with_suffix(".json")
    txt_path = base.with_suffix(".txt")
    try:
        json_path.write_text(json.dumps(data, ensure_ascii=False, indent=2, default=str), encoding="utf-8")
    except Exception as exc:
        console.print(f"[yellow]Gagal simpan JSON: {exc}[/yellow]")
    try:
        if text_repr is None:
            text_repr = json.dumps(data, ensure_ascii=False, indent=2, default=str)
        txt_path.write_text(str(text_repr), encoding="utf-8")
    except Exception as exc:
        console.print(f"[yellow]Gagal simpan TXT: {exc}[/yellow]")
    console.print(f"[green]Tersimpan:[/green] {json_path}  |  {txt_path}")
    return json_path, txt_path


# ------------------------------ TABLE HELPER -------------------------

def make_table(title, columns, rows, ratio=None, show_header=True):
    table = Table(title=title, box=box.ROUNDED, show_header=show_header,
                  show_lines=False, expand=True, pad_edge=False)
    for i, col in enumerate(columns):
        table.add_column(col, overflow="fold", no_wrap=False,
                         ratio=(ratio[i] if ratio and i < len(ratio) else 1))
    for row in rows:
        table.add_row(*[str(c) for c in row])
    return table


# ------------------------------ HTTP ---------------------------------

def http_get(url, headers=None, timeout=15):
    req = urllib.request.Request(url, headers=headers or {"User-Agent": f"ren.py/{VERSION}"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace"), None
    except urllib.error.HTTPError as exc:
        return exc.code, None, f"HTTP {exc.code}"
    except Exception as exc:
        return None, None, str(exc)


def http_json(url, headers=None, timeout=20):
    status, body, err = http_get(url, headers=headers, timeout=timeout)
    if err or status != 200 or body is None:
        return None, err or f"HTTP {status}"
    try:
        return json.loads(body), None
    except json.JSONDecodeError as exc:
        return None, f"JSON tidak valid: {exc}"


def print_json(data):
    console.print_json(json.dumps(data, ensure_ascii=False, indent=2, default=str))


# ------------------------------ FILES / EXIF --------------------------

PRIORITY_FIELDS = [
    "File Name", "File Size", "File Type", "MIME Type", "Image Width",
    "Image Height", "Make", "Model", "Software", "Create Date",
    "Modify Date", "DateTime Original", "GPS Latitude", "GPS Longitude",
    "GPS Position", "Author", "Creator", "Producer", "Title", "Subject",
    "Copyright", "Owner Name", "Serial Number",
]
DOC_EXTS = {".pdf", ".docx", ".xlsx", ".pptx", ".doc", ".xls", ".ppt", ".odt", ".ods"}


def check_exiftool():
    try:
        subprocess.run(["exiftool", "-ver"], capture_output=True, text=True, check=True)
        return True
    except (FileNotFoundError, subprocess.CalledProcessError):
        return False


def collect_files(target):
    if target.is_file():
        return [target]
    if target.is_dir():
        return sorted(p for p in target.rglob("*") if p.is_file())
    return []


def run_exiftool(files):
    cmd = ["exiftool", "-json", "-G1", "--"] + [str(f) for f in files]
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode not in (0, 1):
        die(f"exiftool error: {result.stderr.strip()}", feature="exif", target=str(files[0]) if files else "?")
    try:
        return json.loads(result.stdout or "[]")
    except json.JSONDecodeError:
        die("Gagal membaca output JSON exiftool.", feature="exif", target=str(files[0]) if files else "?")


def flatten_entry(entry):
    out = {}
    for key, value in entry.items():
        if key == "SourceFile":
            out["File"] = value
        else:
            tag = key.split(":")[-1]
            out.setdefault(tag, value)
    return out


def validate_target_path(value):
    target = Path(value).expanduser()
    if not target.exists():
        die(f"Path tidak ditemukan: {target}", feature="file", target=value)
    return target


def cmd_exif(args):
    data = []
    try:
        if not check_exiftool():
            die("exiftool tidak ditemukan. Jalankan: sudo apt-get install libimage-exiftool-perl",
                feature="exif", target=args.target)
        files = collect_files(validate_target_path(args.target))
        if not files:
            die("Tidak ada file untuk diproses.", feature="exif", target=args.target)
        console.print(f"[cyan]{len(files)} file akan diproses...[/cyan]")
        if args.raw:
            result = subprocess.run(["exiftool", "--"] + [str(f) for f in files], capture_output=True, text=True)
            console.print(result.stdout)
            return
        data = run_exiftool(files)
        if args.json:
            print_json(data)
            return
        for entry in data:
            flat = flatten_entry(entry)
            keys = list(flat) if args.all else [k for k in PRIORITY_FIELDS if k in flat]
            if not keys:
                console.print(f"[yellow]{flat.get('File', '?')}: tidak ada metadata prioritas.[/yellow]")
                continue
            rows = [[key, str(flat[key]) if not isinstance(flat[key], list)
                     else ", ".join(map(str, flat[key]))] for key in keys]
            console.print(make_table(f"Metadata: {flat.get('File', '?')}",
                                     ["Field", "Value"], rows, ratio=[1, 3]))
        if args.csv:
            rows = [flatten_entry(e) for e in data]
            keys = sorted({k for row in rows for k in row})
            with Path(args.csv).expanduser().open("w", newline="", encoding="utf-8") as stream:
                writer = csv.DictWriter(stream, fieldnames=keys)
                writer.writeheader()
                writer.writerows(rows)
            console.print(f"[green]CSV tersimpan: {args.csv}[/green]")
    finally:
        save_output("exif", args.target, data if data else {"error": "no data"})


def dms_to_decimal(value, ref=None):
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    ref = str(ref).strip().upper()[:1] if ref is not None else ""
    match = re.match(r"\s*(\d+(?:\.\d+)?)\s*deg\s*(\d+)?'?\s*([\d.]+)?\"?\s*([NSEW])?", text)
    if match:
        deg = float(match.group(1))
        minute = float(match.group(2) or 0)
        sec = float(match.group(3) or 0)
        hemi = match.group(4) or ref
        decimal = deg + (minute / 60.0) + (sec / 3600.0)
        if hemi in ("S", "W"):
            decimal = -decimal
        return round(decimal, 6)
    try:
        num = float(text.replace(",", "."))
        if ref in ("S", "W") and num > 0:
            num = -num
        return round(num, 6)
    except ValueError:
        return None


def _lookup_tag(flat, names):
    lower_map = {k.lower().replace(" ", "").replace("_", ""): v for k, v in flat.items()}
    for name in names:
        key = name.lower().replace(" ", "").replace("_", "")
        if key in lower_map and lower_map[key] not in (None, ""):
            return lower_map[key]
    return None


def extract_gps(flat):
    lat_raw = _lookup_tag(flat, ["GPSLatitude", "GPS Latitude", "Latitude"])
    lon_raw = _lookup_tag(flat, ["GPSLongitude", "GPS Longitude", "Longitude"])
    lat_ref = _lookup_tag(flat, ["GPSLatitudeRef", "GPS Latitude Ref"])
    lon_ref = _lookup_tag(flat, ["GPSLongitudeRef", "GPS Longitude Ref"])
    lat = dms_to_decimal(lat_raw, lat_ref)
    lon = dms_to_decimal(lon_raw, lon_ref)
    if lat is None or lon is None:
        pos = _lookup_tag(flat, ["GPSPosition", "GPS Position"])
        if pos and "," in str(pos):
            left, right = str(pos).split(",", 1)
            lat = lat or dms_to_decimal(left)
            lon = lon or dms_to_decimal(right)
    if lat is None or lon is None:
        return None
    return lat, lon


def cmd_gps(args):
    results = []
    try:
        if not check_exiftool():
            die("exiftool tidak ditemukan.", feature="gps", target=args.target)
        files = collect_files(validate_target_path(args.target))
        if not files:
            die("Tidak ada file.", feature="gps", target=args.target)
        for entry in run_exiftool(files):
            flat = flatten_entry(entry)
            gps = extract_gps(flat)
            lat, lon = gps if gps else (None, None)
            results.append({"file": flat.get("File", "?"), "lat": lat, "lon": lon,
                            "link": f"https://www.google.com/maps?q={lat},{lon}" if gps else None})
        if args.json:
            print_json(results)
            return
        rows = [[r["file"], str(r["lat"] or "-"), str(r["lon"] or "-"), r["link"] or "-"] for r in results]
        console.print(make_table("GPS dari Metadata", ["File", "Latitude", "Longitude", "Maps"],
                                 rows, ratio=[2, 1, 1, 3]))
    finally:
        save_output("gps", args.target, results if results else {"error": "no data"})


# ------------------------------ GEOLOCATION ---------------------------

def nominatim_reverse(lat, lon):
    url = "https://nominatim.openstreetmap.org/reverse?" + urllib.parse.urlencode({
        "lat": lat, "lon": lon, "format": "jsonv2", "addressdetails": 1})
    return http_json(url, headers={"User-Agent": f"ren.py/{VERSION} (contact: configure-your-email)"})


def parse_coords(value):
    try:
        lat_text, lon_text = value.split(",", 1)
        lat, lon = float(lat_text.strip()), float(lon_text.strip())
    except (ValueError, TypeError):
        die("Format koordinat harus lat,lon; contoh: -6.2088,106.8456", feature="geo", target=value)
    if not (-90 <= lat <= 90 and -180 <= lon <= 180):
        die("Koordinat di luar rentang yang valid.", feature="geo", target=value)
    return lat, lon


def cmd_geo(args):
    data = {}
    try:
        lat, lon = parse_coords(args.coords)
        data, err = nominatim_reverse(lat, lon)
        if err:
            die(f"Reverse geocode gagal: {err}", feature="geo", target=args.coords)
        if args.json:
            print_json(data)
            return
        rows = [["Display Name", data.get("display_name", "-")]]
        for key, value in data.get("address", {}).items():
            rows.append([key, str(value)])
        console.print(make_table(f"Alamat untuk {lat},{lon}", ["Field", "Value"], rows, ratio=[1, 3]))
        if args.csv:
            with Path(args.csv).expanduser().open("w", newline="", encoding="utf-8") as stream:
                writer = csv.writer(stream)
                writer.writerow(["field", "value"])
                writer.writerow(["display_name", data.get("display_name", "-")])
                writer.writerows(data.get("address", {}).items())
    finally:
        save_output("geo", args.coords, data if data else {"error": "no data"})


def unwired_post(payload):
    token = payload.get("token")
    if not token:
        return None, "Token Unwired Labs tidak tersedia."
    request = urllib.request.Request("https://us1.unwiredlabs.com/v2/process",
                                     data=json.dumps(payload).encode(),
                                     headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            return json.loads(response.read().decode()), None
    except Exception as exc:
        return None, str(exc)


def get_unwired_token(args, feature="cell", target="?"):
    token = getattr(args, "token", None) or os.environ.get("UNWIRED_TOKEN")
    if not token:
        die("Token diperlukan. Set UNWIRED_TOKEN atau gunakan --token. Daftar gratis: https://unwiredlabs.com",
            feature=feature, target=target)
    return token


def print_unwired(data, title):
    rows = [[k, str(data[k])] for k in ("status", "lat", "lon", "accuracy", "address", "source") if k in data]
    console.print(make_table(title, ["Field", "Value"], rows or [["-", "-"]], ratio=[1, 3]))


def cmd_cell(args):
    target = f"{args.mcc}_{args.mnc}_{args.lac}_{args.cid}"
    data = {}
    try:
        token = get_unwired_token(args, feature="cell", target=target)
        payload = {"token": token, "radio": args.radio, "mcc": args.mcc, "mnc": args.mnc,
                   "cells": [{"lac": args.lac, "cid": args.cid}], "address": int(args.address)}
        data, err = unwired_post(payload)
        if err:
            die(f"Permintaan cell gagal: {err}", feature="cell", target=target)
        if args.json:
            print_json(data)
        else:
            print_unwired(data, "Cell tower lookup")
    finally:
        save_output("cell", target, data if data else {"error": "no data"})


def cmd_wifi(args):
    data = {}
    try:
        token = get_unwired_token(args, feature="wifi", target=args.bssid)
        if not re.fullmatch(r"(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}", args.bssid):
            die("Format BSSID tidak valid.", feature="wifi", target=args.bssid)
        payload = {"token": token, "wifi": [{"bssid": args.bssid, "signal": args.signal}],
                   "address": int(args.address)}
        data, err = unwired_post(payload)
        if err:
            die(f"Permintaan WiFi gagal: {err}", feature="wifi", target=args.bssid)
        if args.json:
            print_json(data)
        else:
            print_unwired(data, "WiFi BSSID lookup")
    finally:
        save_output("wifi", args.bssid, data if data else {"error": "no data"})


# ------------------------------ PHONE LOOKUP ---------------------------

def lookup_spamcalls(number):
    clean = re.sub(r"\D", "", number)
    status, html, err = http_get(f"https://www.spamcalls.net/en/number/{clean}")
    if err or status != 200 or not html:
        return {"source": "spamcalls", "error": err or f"HTTP {status}"}
    result = {"source": "spamcalls", "found": False}
    match = re.search(r"<h1[^>]*>(.*?)</h1>", html, re.DOTALL)
    if match:
        name = re.sub(r"<[^>]+>", "", match.group(1)).strip()
        if name and "unknown" not in name.lower():
            result.update(name=name, found=True)
    lowered = html.lower()
    if "spam" in lowered:
        result["spam"] = True
    elif "not spam" in lowered or "safe" in lowered:
        result["spam"] = False
    return result


def lookup_syncme(number):
    clean = re.sub(r"\D", "", number)
    status, html, err = http_get(f"https://sync.me/search/?number=%2B{clean}")
    if err or status != 200 or not html:
        return {"source": "sync.me", "error": err or f"HTTP {status}"}
    result = {"source": "sync.me", "found": False}
    match = re.search(r"<title>(.*?)</title>", html, re.DOTALL)
    if match:
        title = match.group(1).strip()
        if title and "sync" not in title.lower():
            result.update(name=title, found=True)
    return result


def lookup_telguarder(number):
    clean = re.sub(r"\D", "", number)
    status, html, err = http_get(f"https://www.telguarder.com/id/{clean}")
    if err or status != 200 or not html:
        return {"source": "telguarder", "error": err or f"HTTP {status}"}
    result = {"source": "telguarder", "found": False}
    lowered = html.lower()
    if "spam" in lowered or "penipuan" in lowered or "peretasan" in lowered:
        result["spam"] = True
        result["found"] = True
    match = re.search(r"<title[^>]*>(.*?)</title>", html, re.DOTALL | re.IGNORECASE)
    if match:
        title = re.sub(r"<[^>]+>", "", match.group(1)).strip()
        if title and "telguarder" not in title.lower() and "number" not in title.lower():
            result["name"] = title
    return result


def lookup_kredibel(number):
    clean = re.sub(r"\D", "", number)
    status, html, err = http_get(f"https://kredibel.com/search?q={clean}")
    if err or status != 200 or not html:
        return {"source": "kredibel", "error": err or f"HTTP {status}"}
    result = {"source": "kredibel", "found": False}
    if clean in html:
        result["found"] = True
        lowered = html.lower()
        if "penipuan" in lowered or "laporan" in lowered:
            result["spam"] = True
    return result


def lookup_aduannomor(number):
    clean = re.sub(r"\D", "", number)
    status, html, err = http_get(f"https://aduannomor.id/?s={clean}")
    if err or status != 200 or not html:
        return {"source": "aduannomor.id", "error": err or f"HTTP {status}"}
    result = {"source": "aduannomor.id", "found": clean in html}
    if result["found"]:
        lowered = html.lower()
        if "penipuan" in lowered or "laporan" in lowered:
            result["spam"] = True
    return result


def normalize_phone(value):
    value = value.strip()
    if not re.fullmatch(r"\+?\d[\d\s().-]{6,18}\d", value):
        die("Format nomor telepon tidak valid.", feature="phone", target=value)
    digits = re.sub(r"\D", "", value)
    if digits.startswith("0"):
        digits = "62" + digits[1:]
    elif digits.startswith("8"):
        digits = "62" + digits
    return "+" + digits


def phone_results(number):
    sources = [
        lookup_telguarder(number),
        lookup_kredibel(number),
        lookup_aduannomor(number),
        lookup_spamcalls(number),
        lookup_syncme(number),
    ]
    return [r for r in sources if "error" not in r or r.get("found")]


def render_phone(number, results):
    rows = [[item["source"], item.get("name", "-"), str(item.get("spam", "-")),
             item.get("error", "found" if item.get("found") else "tidak ditemukan")]
            for item in results]
    console.print(make_table(f"Lookup nomor {number}",
                             ["Source", "Name", "Spam", "Note"], rows,
                             ratio=[2, 2, 1, 3]))
    console.print("[yellow]Data direktori publik bisa tidak lengkap, keliru, atau kedaluwarsa; verifikasi independen diperlukan.[/yellow]")


def cmd_phone(args):
    results = []
    try:
        number = normalize_phone(args.number)
        results = phone_results(number)
        if args.json:
            print_json(results)
        else:
            render_phone(number, results)
    finally:
        save_output("phone", getattr(args, "number", "unknown"), results if results else {"error": "no data"})


# ------------------------------ HASH ----------------------------------

def compute_hashes(path):
    md5, sha1, sha256, size = hashlib.md5(), hashlib.sha1(), hashlib.sha256(), 0
    with path.open("rb") as stream:
        while True:
            chunk = stream.read(65536)
            if not chunk:
                break
            md5.update(chunk); sha1.update(chunk); sha256.update(chunk); size += len(chunk)
    return {"file": str(path), "size": size, "md5": md5.hexdigest(),
            "sha1": sha1.hexdigest(), "sha256": sha256.hexdigest()}


def virustotal_lookup(sha256, api_key):
    data, err = http_json(f"https://www.virustotal.com/api/v3/files/{sha256}",
                          headers={"x-apikey": api_key})
    if err:
        return None, err
    return data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {}), None


def cmd_hash(args):
    results = []
    try:
        files = collect_files(validate_target_path(args.target))
        if not files:
            die("Tidak ada file.", feature="hash", target=args.target)
        results = [compute_hashes(path) for path in files]
        key = args.virustotal or os.environ.get("VT_API_KEY")
        if key:
            for item in results:
                stats, err = virustotal_lookup(item["sha256"], key)
                item["virustotal"] = {"error": err} if err else stats
        if args.json:
            print_json(results)
            return
        rows = [[i["file"], f"{i['size']} B", i["md5"], i["sha256"]] for i in results]
        console.print(make_table("Hash File", ["File", "Size", "MD5", "SHA256"], rows,
                                 ratio=[2, 1, 2, 3]))
        if key:
            console.print("[dim]Hasil VirusTotal disertakan pada output JSON; hash lookup tidak mengunggah isi file.[/dim]")
    finally:
        save_output("hash", args.target, results if results else {"error": "no data"})


# ------------------------------ STRIP METADATA ------------------------

def cmd_strip(args):
    results = []
    try:
        if not check_exiftool():
            die("exiftool tidak ditemukan.", feature="strip", target=args.target)
        files = collect_files(validate_target_path(args.target))
        if not files:
            die("Tidak ada file.", feature="strip", target=args.target)
        if not args.yes:
            console.print(f"[yellow]{len(files)} file akan diubah secara permanen.[/yellow]")
            console.print("[red]Buat salinan cadangan terlebih dahulu. Operasi ini tidak dapat dibatalkan.[/red]")
            if console.input("Lanjut? (y/N): ").strip().lower() != "y":
                console.print("Dibatalkan.")
                return
        for path in files:
            command = ["exiftool"]
            if not args.backup:
                command.append("-overwrite_original")
            if args.gps_only:
                command.append("-GPS:all=")
            else:
                command.append("-all=")
            command += ["--", str(path)]
            result = subprocess.run(command, capture_output=True, text=True)
            ok = result.returncode == 0
            if ok:
                console.print(f"[green]OK[/green] {path}")
            else:
                console.print(f"[red]Gagal[/red] {path}: {result.stderr.strip()}")
            results.append({"file": str(path), "ok": ok, "stderr": result.stderr.strip()})
    finally:
        save_output("strip", args.target, results if results else {"error": "no data"})


# ------------------------------ LAN INVENTORY -------------------------

OUI_VENDORS = {
    "00:1A:2B": "Apple", "3C:5A:B4": "Apple", "A4:5E:60": "Apple",
    "F4:F5:D8": "Google", "1C:F2:9A": "Google",
    "B8:27:EB": "Raspberry Pi", "DC:A6:32": "Raspberry Pi",
    "44:65:0D": "Amazon", "68:37:E9": "Amazon",
    "00:0C:29": "VMware", "00:50:56": "VMware",
    "00:15:5D": "Microsoft Hyper-V",
}


def get_my_ip():
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("8.8.8.8", 80))
            return sock.getsockname()[0]
    except OSError:
        return None


def get_default_route():
    try:
        output = subprocess.run(["ip", "route"], capture_output=True, text=True, timeout=5).stdout
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return None, None
    gateway = interface = None
    for line in output.splitlines():
        if line.startswith("default"):
            gw = re.search(r"\bvia\s+(\S+)", line)
            dev = re.search(r"\bdev\s+(\S+)", line)
            gateway = gw.group(1) if gw else None
            interface = dev.group(1) if dev else None
            break
    return gateway, interface


def guess_subnet(ip):
    return str(ipaddress.ip_interface(f"{ip}/24").network)


def arp_table():
    entries = {}
    try:
        output = subprocess.run(["ip", "neigh"], capture_output=True, text=True, timeout=5).stdout
        for line in output.splitlines():
            parts = line.split()
            if len(parts) >= 3 and "lladdr" in parts:
                entries[parts[0]] = parts[parts.index("lladdr") + 1]
    except (FileNotFoundError, subprocess.TimeoutExpired):
        pass
    if not entries:
        try:
            with open("/proc/net/arp") as f:
                next(f)
                for line in f:
                    parts = line.split()
                    if len(parts) >= 4 and parts[3] != "00:00:00:00:00:00":
                        entries[parts[0]] = parts[3]
        except Exception:
            pass
    if not entries:
        try:
            output = subprocess.run(["arp", "-n"], capture_output=True, text=True, timeout=5).stdout
            for line in output.splitlines():
                m = re.search(r"(\d+\.\d+\.\d+\.\d+).*?([0-9a-fA-F:]{17})", line)
                if m:
                    entries[m.group(1)] = m.group(2).lower()
        except Exception:
            pass
    return entries


def ping_sweep(network):
    net = ipaddress.ip_network(network, strict=False)
    if net.version != 4 or net.num_addresses > 1024:
        die("Scan dibatasi ke IPv4 dengan maksimal 1024 alamat per eksekusi.", feature="scan", target=network)
    processes = []
    for address in net.hosts():
        try:
            processes.append(subprocess.Popen(["ping", "-c", "1", "-W", "1", str(address)],
                                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        except FileNotFoundError:
            die("Perintah ping tidak ditemukan.", feature="scan", target=network)
    for process in processes:
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            process.kill()


def cmd_scan(args):
    rows = []
    subnet_used = getattr(args, "subnet", None) or "auto"
    try:
        my_ip = get_my_ip()
        gateway, _ = get_default_route()
        subnet = args.subnet or (guess_subnet(my_ip) if my_ip else None)
        if not subnet:
            die("Subnet tidak terdeteksi; gunakan --subnet 192.168.1.0/24.", feature="scan", target="auto")
        subnet_used = subnet
        try:
            network = ipaddress.ip_network(subnet, strict=False)
        except ValueError as exc:
            die(f"Subnet tidak valid: {exc}", feature="scan", target=subnet)
        if not args.authorized:
            die("Scan jaringan memerlukan --authorized sebagai konfirmasi bahwa kamu berwenang.",
                feature="scan", target=subnet)
        console.print(f"[cyan]Inventaris jaringan {network}...[/cyan]")
        ping_sweep(str(network))
        for ip, mac in sorted(arp_table().items(), key=lambda item: ipaddress.ip_address(item[0])):
            hostname = "-"
            if args.resolve:
                try:
                    hostname = socket.gethostbyaddr(ip)[0]
                except OSError:
                    pass
            rows.append({"ip": ip, "mac": mac, "vendor": OUI_VENDORS.get(mac.upper()[:8], "unknown"),
                         "hostname": hostname,
                         "note": "gateway/router" if ip == gateway else ("this device" if ip == my_ip else "")})
        if args.json:
            print_json(rows)
            return
        trows = [[r["ip"], r["mac"], r["vendor"], r["hostname"], r["note"] or "-"] for r in rows]
        console.print(make_table(f"Perangkat LAN ({len(rows)})",
                                 ["IP", "MAC", "Vendor", "Hostname", "Note"],
                                 trows or [["-", "-", "-", "-", "-"]], ratio=[2, 2, 2, 2, 2]))
        if args.csv:
            with Path(args.csv).expanduser().open("w", newline="", encoding="utf-8") as stream:
                writer = csv.DictWriter(stream, fieldnames=["ip", "mac", "vendor", "hostname", "note"])
                writer.writeheader(); writer.writerows(rows)
    finally:
        save_output("scan", subnet_used, rows if rows else {"error": "no devices found", "subnet": subnet_used})


# ------------------------------ TRAFFIC METADATA ----------------------

def cmd_sniff(args):
    iface = args.interface or "auto"
    result = {}
    try:
        if not args.authorized:
            die("Capture traffic memerlukan --authorized sebagai konfirmasi izin.", feature="sniff", target=iface)
        if not hasattr(os, "geteuid") or os.geteuid() != 0:
            die("Capture memerlukan hak root; jalankan dengan sudo.", feature="sniff", target=iface)
        if args.duration < 1 or args.duration > 300:
            die("Durasi harus 1–300 detik.", feature="sniff", target=iface)
        interface = args.interface
        if not interface:
            _, interface = get_default_route()
        if not interface:
            die("Interface tidak terdeteksi; gunakan -i.", feature="sniff", target="auto")
        iface = interface
        try:
            subprocess.run(["tcpdump", "--version"], capture_output=True, timeout=5)
        except (FileNotFoundError, subprocess.TimeoutExpired):
            die("tcpdump tidak ditemukan.", feature="sniff", target=iface)
        command = ["tcpdump", "-i", interface, "-nn", "-l", "-s", "200",
                   "port 53 or (tcp port 443) or (tcp port 80)"]
        console.print(f"[cyan]Mengambil metadata jaringan selama {args.duration} detik pada {interface}.[/cyan]")
        console.print("[yellow]Jangan gunakan untuk memantau orang/perangkat tanpa izin. Payload terenkripsi tidak dibaca.[/yellow]")
        counts = defaultdict(int)
        process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, bufsize=1)
        try:
            deadline = time.monotonic() + args.duration
            while time.monotonic() < deadline:
                line = process.stdout.readline()
                if not line:
                    break
                for domain in re.findall(r"(?i)\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b", line):
                    if not domain.endswith(".local"):
                        counts[domain.lower()] += 1
        except KeyboardInterrupt:
            pass
        finally:
            process.terminate()
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                process.kill()
        result = dict(sorted(counts.items(), key=lambda item: -item[1])[:args.top])
        if args.json:
            print_json(result)
        else:
            rows = [[d, str(c)] for d, c in result.items()]
            console.print(make_table("Domain terdeteksi", ["Domain", "Hits"],
                                     rows or [["-", "-"]], ratio=[3, 1]))
    finally:
        save_output("sniff", iface, result if result else {"error": "no domains captured"})


# ------------------------------ ANALYZE --------------------------------

BSSID_RE = re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b")


def find_bssids(flat):
    found = set()
    for value in flat.values():
        if value is not None:
            found.update(m.group(0).upper() for m in BSSID_RE.finditer(str(value)))
    return sorted(found)


def find_cell_info(flat):
    joined = "\n".join(f"{k}: {v}" for k, v in flat.items() if v is not None)
    patterns = {"mcc": r"\bmcc\b[^\d]{0,5}(\d{2,3})", "mnc": r"\bmnc\b[^\d]{0,5}(\d{1,3})",
                "lac": r"\blac\b[^\d]{0,5}(\d{1,6})", "cid": r"\bcid\b[^\d]{0,5}(\d{1,9})"}
    found = {}
    for key, pattern in patterns.items():
        match = re.search(pattern, joined, re.I)
        if match:
            found[key] = int(match.group(1))
    for key, value in flat.items():
        lowered = key.lower()
        for field in patterns:
            if field in lowered and field not in found and str(value).isdigit():
                found[field] = int(value)
    return found if all(k in found for k in ("mcc", "mnc", "lac", "cid")) else None


def cmd_analyze(args):
    results = []
    try:
        if not check_exiftool():
            die("exiftool tidak ditemukan.", feature="analyze", target=args.target)
        files = collect_files(validate_target_path(args.target))
        if not files:
            die("Tidak ada file.", feature="analyze", target=args.target)
        token = args.token or os.environ.get("UNWIRED_TOKEN")
        for index, path in enumerate(files, 1):
            console.print(f"[dim]({index}/{len(files)}) {path}[/dim]")
            entries = run_exiftool([path])
            if not entries:
                continue
            flat = flatten_entry(entries[0])
            gps, bssids, cell = extract_gps(flat), find_bssids(flat), find_cell_info(flat)
            item = {"file": str(path), "gps": None, "geo": None, "wifi": [], "cell": None,
                    "metadata_count": len(flat)}
            if gps:
                lat, lon = gps
                item["gps"] = {"lat": lat, "lon": lon, "link": f"https://www.google.com/maps?q={lat},{lon}"}
                if not args.no_geo:
                    geo, err = nominatim_reverse(lat, lon)
                    item["geo"] = {"error": err} if err else {"display_name": geo.get("display_name"),
                                                             "address": geo.get("address", {})}
                    time.sleep(1.1)
            if bssids and token:
                for bssid in bssids:
                    data, err = unwired_post({"token": token, "wifi": [{"bssid": bssid, "signal": -50}],
                                              "address": int(args.address)})
                    item["wifi"].append({"bssid": bssid, "error": err or data.get("status")} if err or
                                        data.get("status") != "ok" else {"bssid": bssid, "lat": data.get("lat"),
                                                                         "lon": data.get("lon"),
                                                                         "accuracy": data.get("accuracy"),
                                                                         "address": data.get("address")})
            if cell and token:
                data, err = unwired_post({"token": token, "radio": "gsm", "mcc": cell["mcc"],
                                          "mnc": cell["mnc"], "cells": [{"lac": cell["lac"], "cid": cell["cid"]}],
                                          "address": int(args.address)})
                item["cell"] = {"input": cell, "error": err or data.get("status")} if err or data.get("status") != "ok" else {
                    "input": cell, "lat": data.get("lat"), "lon": data.get("lon"),
                    "accuracy": data.get("accuracy"), "address": data.get("address")}
            results.append(item)
        if args.json:
            print_json(results)
            return
        for item in results:
            lines = [f"[cyan]File[/cyan]: {item['file']}", f"[cyan]GPS[/cyan]: {item['gps'] or '-'}",
                     f"[cyan]Alamat[/cyan]: {(item['geo'] or {}).get('display_name', (item['geo'] or {}).get('error', '-'))}"]
            console.print(Panel.fit("\n".join(lines), box=box.ROUNDED))
            if item["wifi"]:
                print_json(item["wifi"])
            if item["cell"]:
                print_json(item["cell"])
    finally:
        save_output("analyze", args.target, results if results else {"error": "no data"})


# ------------------------------ TRACE ---------------------------------

EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
DOMAIN_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z]{2,})+$")
PHONE_RE = re.compile(r"^\+?\d{8,15}$")


def detect_target_type(value):
    value = value.strip()
    if EMAIL_RE.fullmatch(value): return "email"
    if IPV4_RE.fullmatch(value):
        try: ipaddress.ip_address(value); return "ip"
        except ValueError: pass
    if PHONE_RE.fullmatch(value): return "phone"
    if DOMAIN_RE.fullmatch(value): return "domain"
    return "username"


def trace_email(email, hibp_key=None):
    domain = email.split("@", 1)[1]
    result = {"email": email, "valid_format": bool(EMAIL_RE.fullmatch(email)), "domain": domain}
    try: result["domain_ip"] = socket.gethostbyname(domain)
    except OSError as exc: result["domain_ip"] = None; result["domain_error"] = str(exc)
    digest = hashlib.sha256(email.strip().lower().encode()).hexdigest()
    status, _, err = http_get(f"https://www.gravatar.com/avatar/{digest}?d=404",
                              headers={"User-Agent": f"ren.py/{VERSION}"})
    result["gravatar"] = {"hash": digest, "exists": status == 200, "error": err}
    if not hibp_key:
        result["hibp"] = {"skipped": "HIBP_API_KEY tidak dikonfigurasi"}
    else:
        url = f"https://haveibeenpwned.com/api/v3/breachedaccount/{urllib.parse.quote(email)}"
        req = urllib.request.Request(url, headers={"hibp-api-key": hibp_key, "User-Agent": "ren.py"})
        try:
            with urllib.request.urlopen(req, timeout=20) as response:
                breaches = json.loads(response.read().decode())
            result["hibp"] = {"breached": True, "breaches": [row.get("Name") for row in breaches]}
        except urllib.error.HTTPError as exc:
            result["hibp"] = {"breached": False} if exc.code == 404 else {"error": f"HTTP {exc.code}"}
        except Exception as exc: result["hibp"] = {"error": str(exc)}
    return result


def trace_username(username, limit=20):
    result = {"username": username, "github": None, "sites": []}
    status, body, err = http_get(f"https://api.github.com/users/{urllib.parse.quote(username)}",
                                headers={"User-Agent": f"ren.py/{VERSION}", "Accept": "application/vnd.github+json"})
    if status == 200 and body:
        data = json.loads(body)
        result["github"] = {k: data.get(k) for k in ("login", "name", "bio", "public_repos", "followers", "html_url")}
        result["github"]["exists"] = True
    elif status == 404: result["github"] = {"exists": False}
    else: result["github"] = {"error": err or f"HTTP {status}"}
    data, err = http_json("https://raw.githubusercontent.com/WebBreacher/WhatsMyName/main/wmn-data.json")
    if err:
        result["wmn_error"] = err; return result
    sites = data.get("sites", [])
    checked = 0
    for site in sites:
        if checked >= max(0, min(limit, 100)): break
        template = site.get("uri_check")
        if not template: continue
        url = template.replace("{account}", urllib.parse.quote(username))
        status, body, request_error = http_get(url, timeout=8)
        if request_error and status is None: continue
        checked += 1
        if status == site.get("e_code", 200) and (not site.get("e_string") or (body and site["e_string"] in body)):
            result["sites"].append({"name": site.get("name"), "url": url, "status": status})
        time.sleep(0.15)
    result["sites_checked"], result["sites_total"] = checked, len(sites)
    return result


def trace_domain(domain):
    result = {"domain": domain}
    try: result["ips"] = sorted({row[4][0] for row in socket.getaddrinfo(domain, None)})
    except OSError as exc: result["ips"] = []; result["dns_error"] = str(exc)
    try:
        import whois
        info = whois.whois(domain)
        result["whois"] = {k: v for k, v in info.items() if k in ("registrar", "creation_date", "expiration_date",
                                                                  "name_servers", "country", "org")}
    except ImportError: result["whois"] = {"skipped": "Install python-whois untuk WHOIS"}
    except Exception as exc: result["whois"] = {"error": str(exc)}
    try:
        import dns.resolver
        result["mx"] = [str(row.exchange) for row in dns.resolver.resolve(domain, "MX")]
    except ImportError: result["mx"] = None
    except Exception as exc: result["mx"] = {"error": str(exc)}
    return result


def trace_ip(ip):
    info, err = http_json(f"https://ipinfo.io/{ip}/json")
    result = {"ip": ip, "ipinfo": info if not err else {"error": err}}
    try: result["reverse_dns"] = socket.gethostbyaddr(ip)[0]
    except OSError: result["reverse_dns"] = None
    return result


def cmd_trace(args):
    result = {"target": args.target, "type": "unknown"}
    try:
        target = args.target.strip()
        kind = args.type or detect_target_type(target)
        result = {"target": target, "type": kind}
        if kind == "email":
            result["data"] = trace_email(target, args.hibp_key or os.environ.get("HIBP_API_KEY"))
        elif kind == "username":
            result["data"] = trace_username(target, args.limit)
        elif kind == "domain":
            result["data"] = trace_domain(target)
        elif kind == "ip":
            result["data"] = trace_ip(str(ipaddress.ip_address(target)))
        elif kind == "phone":
            result["data"] = {"phone": normalize_phone(target), "results": phone_results(normalize_phone(target))}
        else:
            die("Jenis target tidak didukung.", feature="trace", target=target)
        if args.json:
            print_json(result)
            return
        console.print(Panel.fit(json.dumps(result["data"], ensure_ascii=False, indent=2, default=str),
                                title=f"Trace {kind}", box=box.ROUNDED))
    finally:
        save_output("trace", f"{result.get('type', 'unknown')}_{args.target}", result if result.get("data") else {"error": "no data"})


# ------------------------------ DORK ----------------------------------

DORK_TEMPLATES = {
    "domain": ['site:{target} filetype:pdf', 'site:{target} filetype:docx',
               'site:{target} filetype:xlsx', 'site:{target} inurl:login', 'site:{target} "contact"'],
    "phone": ['"{target}" penipuan', '"{target}" scam', '"{target}" laporan'],
    "email": ['"{target}"', '"{target}" site:github.com'],
    "username": ['"{target}"', '"{target}" site:github.com',
                 '"{target}" site:instagram.com', '"{target}" site:tiktok.com'],
}


def cmd_dork(args):
    results = []
    try:
        kind = args.type or detect_target_type(args.target)
        if kind not in DORK_TEMPLATES:
            die("Tipe target tidak didukung untuk dork.", feature="dork", target=args.target)
        results = [{"query": template.format(target=args.target),
                    "url": "https://www.google.com/search?q=" + urllib.parse.quote(template.format(target=args.target))}
                   for template in DORK_TEMPLATES[kind]]
        if args.json:
            print_json(results)
            return
        rows = [[r["query"], r["url"]] for r in results]
        console.print(make_table(f"Search query untuk {args.target}",
                                 ["Query", "URL"], rows, ratio=[2, 3]))
    finally:
        save_output("dork", args.target, results if results else {"error": "no data"})


# ------------------------------ ARCHIVE --------------------------------

def archive_check(url):
    data, err = http_json("https://archive.org/wayback/available?" + urllib.parse.urlencode({"url": url}))
    if err: return {"url": url, "error": err}
    snapshot = data.get("archived_snapshots", {}).get("closest")
    if not snapshot: return {"url": url, "archived": False}
    return {"url": url, "archived": True, "timestamp": snapshot.get("timestamp"),
            "archive_url": snapshot.get("url"), "status": snapshot.get("status")}


def archive_list(url, limit):
    endpoint = "https://web.archive.org/cdx/search/cdx?" + urllib.parse.urlencode({
        "url": url, "output": "json", "limit": max(1, min(limit, 100)),
        "fl": "timestamp,original,statuscode,mimetype", "collapse": "digest"})
    data, err = http_json(endpoint)
    if err: return None, err
    return [{"timestamp": row[0], "original": row[1], "statuscode": row[2], "mimetype": row[3]}
            for row in data[1:] if len(row) >= 4], None


def cmd_archive(args):
    result = {}
    try:
        if not re.match(r"^https?://", args.url, re.I):
            die("URL harus diawali http:// atau https://", feature="archive", target=args.url)
        if args.list:
            rows, err = archive_list(args.url, args.limit)
            if err: die(err, feature="archive", target=args.url)
            result = rows
        else:
            result = archive_check(args.url)
        if args.json:
            print_json(result)
            return
        console.print(Panel.fit(json.dumps(result, ensure_ascii=False, indent=2), title="Wayback Machine"))
    finally:
        save_output("archive", args.url, result if result else {"error": "no data"})


# ------------------------------ SUBDOMAIN ------------------------------

def subdomain_crtsh(domain, timeout=30):
    url = f"https://crt.sh/?q=%25.{urllib.parse.quote(domain)}&output=json"
    data, err = http_json(url, headers={"User-Agent": f"ren.py/{VERSION}"}, timeout=timeout)
    if err: return None, err
    names = set()
    for row in data or []:
        for name in str(row.get("name_value", "")).splitlines():
            name = name.strip().lower()
            if name.endswith("." + domain.lower()) and "*" not in name:
                names.add(name)
    return sorted(names), None


def subdomain_crtname(domain, timeout=30):
    url = f"https://crt.name/v1/find?apex={urllib.parse.quote(domain)}"
    data, err = http_json(url, headers={"User-Agent": f"ren.py/{VERSION}"}, timeout=timeout)
    if err: return None, err
    names = set()
    rows = data if isinstance(data, list) else (data or {}).get("results", data or {}).get("subdomains", [])
    for row in rows:
        if isinstance(row, dict):
            val = row.get("name_value") or row.get("dns_names") or row.get("name") or row.get("fqdn") or ""
        else:
            val = str(row)
        for name in str(val).splitlines():
            name = name.strip().lower()
            if name.endswith("." + domain.lower()) and "*" not in name:
                names.add(name)
    return sorted(names), None


def subdomain_certspotter(domain, timeout=30):
    url = ("https://api.certspotter.com/v1/issuances?" +
           urllib.parse.urlencode({"domain": domain, "include_subdomains": "true", "expand": "dns_names"}))
    data, err = http_json(url, headers={"User-Agent": f"ren.py/{VERSION}"}, timeout=timeout)
    if err: return None, err
    names = set()
    for row in data or []:
        for name in row.get("dns_names", []):
            name = str(name).strip().lower()
            if name.endswith("." + domain.lower()) and "*" not in name:
                names.add(name)
    return sorted(names), None


def cmd_subdomain(args):
    domain = args.domain.strip().lower().rstrip(".")
    names = []
    errors = []
    try:
        if not DOMAIN_RE.fullmatch(domain):
            die("Format domain tidak valid.", feature="subdomain", target=domain)
        for label, fn in [("crt.sh", subdomain_crtsh),
                          ("crt.name", subdomain_crtname),
                          ("certspotter", subdomain_certspotter)]:
            console.print(f"[cyan]Mencoba {label}...[/cyan]")
            n, err = fn(domain, args.timeout)
            if n is not None and not err:
                names = n
                console.print(f"[green]{label} OK: {len(n)} subdomain[/green]")
                break
            errors.append(f"{label}: {err}")
            console.print(f"[yellow]{label} gagal ({err})[/yellow]")
        if not names and errors:
            die("Semua sumber gagal:\n  " + "\n  ".join(errors), feature="subdomain", target=domain)
        if args.json:
            print_json({"domain": domain, "subdomains": names})
            return
        rows = [[str(i), n] for i, n in enumerate(names, 1)]
        console.print(make_table(f"Subdomain {domain} ({len(names)})",
                                 ["#", "Subdomain"], rows or [["-", "-"]], ratio=[1, 4]))
    finally:
        save_output("subdomain", domain, {"domain": domain, "subdomains": names, "errors": errors}
                    if names else {"domain": domain, "error": "; ".join(errors) or "no data"})


# ------------------------------ DOCUMENT METADATA ---------------------

def cmd_doc(args):
    data = []
    try:
        if not check_exiftool():
            die("exiftool tidak ditemukan.", feature="doc", target=args.target)
        target = validate_target_path(args.target)
        files = [target] if target.is_file() else sorted(
            p for p in target.rglob("*") if p.is_file() and p.suffix.lower() in DOC_EXTS)
        if not files:
            die("Tidak ada dokumen yang cocok.", feature="doc", target=args.target)
        data = run_exiftool(files)
        if args.json:
            print_json(data)
            return
        interesting = ["File Size", "File Type", "MIME Type", "PDF Version", "Author", "Creator", "Producer",
                       "Title", "Subject", "Keywords", "Create Date", "Modify Date", "Application", "Company",
                       "Last Modified By", "Revision Number", "Page Count", "Word Count", "Sheet Count"]
        for entry in data:
            flat = flatten_entry(entry)
            keys = [key for key in interesting if key in flat] or list(flat)[:20]
            rows = [[key, str(flat[key])] for key in keys]
            console.print(make_table(f"Dokumen: {flat.get('File', '?')}",
                                     ["Field", "Value"], rows, ratio=[1, 3]))
        if args.csv:
            rows = [flatten_entry(entry) for entry in data]
            keys = sorted({key for row in rows for key in row})
            with Path(args.csv).expanduser().open("w", newline="", encoding="utf-8") as stream:
                writer = csv.DictWriter(stream, fieldnames=keys)
                writer.writeheader(); writer.writerows(rows)
    finally:
        save_output("doc", args.target, data if data else {"error": "no data"})


# ------------------------------ FRAUD EVIDENCE REPORT -----------------

def lookup_cekrekening(bank, account):
    url = f"https://cekrekening.id/rekening/{urllib.parse.quote(bank)}/{urllib.parse.quote(account)}"
    status, body, err = http_get(url)
    if err or status != 200 or not body:
        return {"source": "cekrekening.id", "error": err or f"HTTP {status}", "url": url}
    lowered = body.lower()
    result = {"source": "cekrekening.id",
              "found": any(word in lowered for word in ("laporan", "reported", "penipuan")), "url": url}
    match = re.search(r"(\d+)\s*(laporan|reports?)", lowered)
    if match: result["reports"] = int(match.group(1))
    return result


def cmd_report(args):
    report = {}
    lines = []
    try:
        number = normalize_phone(args.number)
        report = {"generated": time.strftime("%Y-%m-%d %H:%M:%S"), "target_number": number,
                  "bank": args.bank, "rekening": args.rekening, "nominal": args.nominal,
                  "kronologi": args.kronologi or "", "phone_lookup": phone_results(number),
                  "rekening_lookup": lookup_cekrekening(args.bank, args.rekening) if args.bank and args.rekening else None}
        lines = ["# Catatan Dugaan Penipuan", "", f"- **Dibuat:** {report['generated']}",
                 f"- **Nomor yang dilaporkan:** {number}"]
        if args.bank: lines.append(f"- **Bank/e-wallet:** {args.bank}")
        if args.rekening: lines.append(f"- **Rekening:** {args.rekening}")
        if args.nominal: lines.append(f"- **Nominal kerugian:** Rp {args.nominal}")
        lines += ["", "## Kronologi", "", args.kronologi or "-", "", "## Hasil pencarian sumber publik", ""]
        for item in report["phone_lookup"]:
            lines.append(f"- **{item['source']}**: {json.dumps(item, ensure_ascii=False)}")
        if report["rekening_lookup"]:
            lines += ["", "## Pencarian rekening", "", json.dumps(report["rekening_lookup"], ensure_ascii=False)]
        lines += ["", "## Bukti yang perlu dilampirkan", "", "- Bukti transfer asli dari bank/e-wallet.",
                  "- Percakapan lengkap beserta tanggal dan waktu.",
                  "- URL/profil terkait dan tangkapan layar asli.",
                  "- Jangan mengubah atau menyebarkan data pribadi yang tidak relevan.",
                  "", "## Kanal pelaporan untuk diverifikasi", "", "- https://patrolisiber.id",
                  "- https://cekrekening.id", "- Hubungi bank/e-wallet melalui kanal resmi untuk meminta penanganan.",
                  "", "> Hasil lookup otomatis bukan bukti bahwa seseorang melakukan penipuan. Verifikasi melalui kanal resmi."]
        output = Path(args.output or f"laporan_{re.sub(r'[^0-9]', '', number)}.md").expanduser()
        output.write_text("\n".join(lines), encoding="utf-8")
        console.print(f"[green]Laporan tersimpan: {output}[/green]")
        if args.json: print_json(report)
    finally:
        save_output("report", getattr(args, "number", "unknown"), report if report else {"error": "no data"},
                    text_repr="\n".join(lines) if lines else None)


# ------------------------------ SOCIAL PUBLIC PROFILE -----------------

IG_HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36",
    "Accept-Language": "en-US,en;q=0.9",
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
}

IG_PATTERNS = {
    "full_name": r'"full_name":"(.*?)"',
    "biography": r'"biography":"(.*?)"',
    "external_url": r'"external_url":"(.*?)"',
    "business_email": r'"business_email":"(.*?)"',
    "business_phone_number": r'"business_phone_number":"(.*?)"',
    "public_email": r'"public_email":"(.*?)"',
    "public_phone_number": r'"public_phone_number":"(.*?)"',
    "follower_count": r'"edge_followed_by":\{"count":(\d+)\}',
    "following_count": r'"edge_follow":\{"count":(\d+)\}',
    "post_count": r'"edge_owner_to_timeline_media":\{"count":(\d+)',
    "is_private": r'"is_private":(true|false)',
    "is_verified": r'"is_verified":(true|false)',
    "category": r'"category_name":"(.*?)"',
}


def _unescape_ig(val):
    if val is None:
        return None
    try:
        return val.encode("utf-8").decode("unicode_escape")
    except Exception:
        return val


def social_instagram_scrape(username):
    url = f"https://www.instagram.com/{urllib.parse.quote(username)}/"
    req = urllib.request.Request(url, headers=IG_HEADERS)
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            status = resp.status
            html = resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        return {"url": url, "error": f"HTTP {exc.code}"}
    except Exception as exc:
        return {"url": url, "error": str(exc)}
    result = {"url": url, "status": status, "found": False}
    if "Page Not Found" in html or '"entry_data":{}' in html:
        result["note"] = "Profil tidak ditemukan atau diblokir guest session."
        return result
    for key, pat in IG_PATTERNS.items():
        m = re.search(pat, html)
        if not m:
            continue
        val = m.group(1)
        if key.endswith("_count"):
            try: val = int(val)
            except ValueError: pass
        elif key in ("is_private", "is_verified"):
            val = (val == "true")
        else:
            val = _unescape_ig(val)
        if val not in (None, "", "0"):
            result[key] = val
    result["found"] = bool(result.get("full_name") or result.get("biography") or result.get("follower_count"))
    if result.get("external_url"):
        result["external_url_clean"] = result["external_url"].replace("\\u0026", "&")
    return result


def social_apify_scrape(username, token):
    endpoint = "https://api.apify.com/v2/acts/apify~instagram-scraper/run-sync-get-dataset-items"
    payload = {"directUrls": [f"https://www.instagram.com/{username}/"],
               "resultsType": "details", "resultsLimit": 1, "addParentData": False}
    req = urllib.request.Request(endpoint, data=json.dumps(payload).encode(),
                                 headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
                                 method="POST")
    try:
        with urllib.request.urlopen(req, timeout=120) as resp:
            data = json.loads(resp.read().decode())
    except Exception as exc:
        return {"error": str(exc)}
    if isinstance(data, list) and data:
        d = data[0]
        return {"full_name": d.get("fullName"), "biography": d.get("biography"),
                "follower_count": d.get("followersCount"), "following_count": d.get("followsCount"),
                "post_count": d.get("postsCount"), "is_private": d.get("private"),
                "is_verified": d.get("verified"), "external_url": d.get("externalUrl"),
                "business_email": d.get("businessEmail"), "business_phone": d.get("businessPhoneNumber"),
                "public_email": d.get("publicEmail"), "public_phone": d.get("publicPhoneNumber"),
                "category": d.get("categoryName")}
    return {"error": "Apify tidak balikin data"}


def cmd_social(args):
    result = {}
    try:
        if args.platform != "instagram":
            die("Versi ini hanya menyediakan profil publik Instagram; TikTok/Facebook belum didukung.",
                feature="social", target=args.target)
        username = args.target.lstrip("@").strip()
        if not re.fullmatch(r"[A-Za-z0-9._]{1,30}", username):
            die("Username Instagram tidak valid.", feature="social", target=args.target)
        result = {"platform": "instagram", "username": username,
                  "profile_url": f"https://www.instagram.com/{urllib.parse.quote(username)}/",
                  "note": "Tool hanya mengambil data profil publik. Data privat tidak diakses."}
        if args.scrape:
            result["scrape"] = social_instagram_scrape(username)
            if args.apify_token:
                result["apify"] = social_apify_scrape(username, args.apify_token)
        if args.json:
            print_json(result)
        else:
            console.print(Panel.fit(json.dumps(result, ensure_ascii=False, indent=2), title="Profil publik"))
    finally:
        save_output("social", args.target, result if result else {"error": "no data"})


# ------------------------------ EMAIL LOOKUP --------------------------

def cmd_email(args):
    email = args.address.strip().lower()
    if not EMAIL_RE.fullmatch(email):
        die("Format email tidak valid.", feature="email", target=email)
    digest = hashlib.md5(email.encode()).hexdigest()
    result = {"email": email, "md5": digest, "services": {}}

    status, _, err = http_get(f"https://www.gravatar.com/avatar/{digest}?d=404",
                              headers={"User-Agent": f"ren.py/{VERSION}"})
    result["services"]["gravatar"] = {"found": status == 200, "error": err}

    data, err = http_json(f"https://keybase.io/_/api/1.0/user/lookup.json?emails={urllib.parse.quote(email)}")
    if data and data.get("status", {}).get("code") == 0:
        them = (data.get("them") or [{}])[0]
        result["services"]["keybase"] = {"found": True,
                                        "username": (them.get("basics") or {}).get("username")}
    else:
        result["services"]["keybase"] = {"found": False, "error": err}

    data, err = http_json(f"https://api.github.com/search/users?q={urllib.parse.quote(email)}+in:email",
                          headers={"User-Agent": f"ren.py/{VERSION}", "Accept": "application/vnd.github+json"})
    if data and data.get("total_count", 0) > 0:
        result["services"]["github"] = {"found": True, "count": data.get("total_count"),
                                       "usernames": [i.get("login") for i in data.get("items", [])[:5]]}
    else:
        result["services"]["github"] = {"found": False, "error": err}

    hibp_key = args.hibp_key or os.environ.get("HIBP_API_KEY")
    if hibp_key:
        url = f"https://haveibeenpwned.com/api/v3/breachedaccount/{urllib.parse.quote(email)}"
        req = urllib.request.Request(url, headers={"hibp-api-key": hibp_key, "User-Agent": "ren.py"})
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                breaches = json.loads(resp.read().decode())
            result["hibp"] = {"breached": True, "breaches": [b.get("Name") for b in breaches]}
        except urllib.error.HTTPError as exc:
            result["hibp"] = {"breached": False} if exc.code == 404 else {"error": f"HTTP {exc.code}"}
        except Exception as exc:
            result["hibp"] = {"error": str(exc)}
    else:
        result["hibp"] = {"skipped": "HIBP_API_KEY tidak diset"}

    if args.json:
        print_json(result)
    else:
        rows = []
        for svc, info in result["services"].items():
            detail = info.get("username") or (", ".join(info.get("usernames", [])) if info.get("usernames") else "-")
            rows.append([svc, "YES" if info.get("found") else "NO", detail])
        console.print(make_table(f"Email lookup: {email}", ["Service", "Found", "Detail"], rows, ratio=[1, 1, 3]))
        if "hibp" in result:
            h = result["hibp"]
            if h.get("breached"):
                console.print(f"[red]HIBP: {len(h.get('breaches', []))} breach — {', '.join(h.get('breaches', []))}[/red]")
            elif h.get("error"):
                console.print(f"[yellow]HIBP error: {h['error']}[/yellow]")
            else:
                console.print("[green]HIBP: tidak ada breach[/green]")
    save_output("email", email, result)


# ------------------------------ USERNAME MULTI-PLATFORM --------------

def cmd_userrecon(args):
    username = args.username.strip().lstrip("@")
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,40}", username):
        die("Username tidak valid.", feature="userrecon", target=username)
    sites_filter = None
    if args.sites:
        sites_filter = {s.strip().lower() for s in args.sites.split(",") if s.strip()}
    result = {"username": username, "found": [], "checked": 0}

    if args.sherlock:
        try:
            out = subprocess.run(["sherlock", username, "--print-found", "--no-color"],
                                 capture_output=True, text=True, timeout=180)
            if out.returncode == 0:
                for line in out.stdout.splitlines():
                    m = re.match(r"\[\+\]\s+(\S+):\s+(https?://\S+)", line)
                    if m:
                        result["found"].append({"site": m.group(1), "url": m.group(2)})
                result["source"] = "sherlock"
                if args.json:
                    print_json(result)
                else:
                    rows = [[r["site"], r["url"]] for r in result["found"]] or [["(none)", "-"]]
                    console.print(make_table(f"Userrecon: {username}", ["Site", "URL"], rows, ratio=[1, 3]))
                save_output("userrecon", username, result)
                return
        except (FileNotFoundError, subprocess.TimeoutExpired):
            pass

    data, err = http_json("https://raw.githubusercontent.com/WebBreacher/WhatsMyName/main/wmn-data.json")
    if err:
        die(f"WhatsMyName gagal: {err}", feature="userrecon", target=username)
    for site in data.get("sites", []):
        name = (site.get("name") or "").lower()
        if sites_filter and name not in sites_filter:
            continue
        template = site.get("uri_check")
        if not template:
            continue
        url = template.replace("{account}", urllib.parse.quote(username))
        status, body, rerr = http_get(url, timeout=6)
        result["checked"] += 1
        if status == site.get("e_code", 200) and (not site.get("e_string") or (body and site["e_string"] in body)):
            result["found"].append({"site": site.get("name"), "url": url})
        if args.limit and result["checked"] >= args.limit:
            break
    if args.json:
        print_json(result)
    else:
        rows = [[r["site"], r["url"]] for r in result["found"]] or [["(none)", "-"]]
        console.print(make_table(f"Userrecon: {username} (checked {result['checked']})",
                                 ["Site", "URL"], rows, ratio=[1, 3]))
    save_output("userrecon", username, result)


# ------------------------------ HOLEHE ------------------------------

def cmd_holehe(args):
    email = args.email.strip().lower()
    if not EMAIL_RE.fullmatch(email):
        die("Format email tidak valid.", feature="holehe", target=email)
    result = {"email": email, "hits": [], "source": "internal"}

    try:
        out = subprocess.run(["holehe", email, "--only-used", "--no-color"],
                             capture_output=True, text=True, timeout=120)
        if out.returncode == 0:
            for line in out.stdout.splitlines():
                m = re.match(r"\[\+\]\s+(\S+)", line)
                if m:
                    result["hits"].append({"site": m.group(1), "url": ""})
            result["source"] = "holehe"
    except (FileNotFoundError, subprocess.TimeoutExpired):
        pass

    if not result["hits"]:
        digest = hashlib.md5(email.encode()).hexdigest()
        status, _, _ = http_get(f"https://www.gravatar.com/avatar/{digest}?d=404")
        if status == 200:
            result["hits"].append({"site": "Gravatar", "url": f"https://www.gravatar.com/{digest}"})
        d, _ = http_json(f"https://keybase.io/_/api/1.0/user/lookup.json?emails={urllib.parse.quote(email)}")
        if d and d.get("status", {}).get("code") == 0:
            result["hits"].append({"site": "Keybase", "url": "https://keybase.io/"})

    if args.json:
        print_json(result)
    else:
        rows = [[h["site"], h["url"] or "-"] for h in result["hits"]] or [["(none)", "-"]]
        console.print(make_table(f"Holehe: {email}", ["Site", "URL"], rows, ratio=[1, 3]))
    save_output("holehe", email, result)


# ------------------------------ PHONEINFOGA ------------------------

def cmd_phoneinfoga(args):
    number = normalize_phone(args.number)
    result = {"number": number, "dorks": [], "source": "internal"}
    try:
        out = subprocess.run(["phoneinfoga", "scan", "-n", number],
                             capture_output=True, text=True, timeout=90)
        if out.returncode == 0:
            result["raw"] = out.stdout[:4000]
            result["source"] = "phoneinfoga"
    except (FileNotFoundError, subprocess.TimeoutExpired):
        pass
    dorks = [f'"{number}" penipuan', f'"{number}" scam', f'"{number}" laporan',
             f'site:facebook.com "{number}"', f'site:olx.co.id "{number}"']
    for d in dorks:
        result["dorks"].append({"query": d,
                                "url": "https://www.google.com/search?q=" + urllib.parse.quote(d)})
    if args.json:
        print_json(result)
    else:
        rows = [[d["query"], d["url"]] for d in result["dorks"]]
        console.print(make_table(f"Phone footprint: {number}", ["Query", "URL"], rows, ratio=[1, 3]))
    save_output("phoneinfoga", number, result)


# ------------------------------ WHOIS ------------------------------

def cmd_whois(args):
    domain = args.domain.strip().lower().rstrip(".")
    if not DOMAIN_RE.fullmatch(domain):
        die("Format domain tidak valid.", feature="whois", target=domain)
    data = {"domain": domain}
    try:
        import whois
        w = whois.whois(domain)
        for k, v in w.items():
            if v is not None:
                data[k] = str(v) if not isinstance(v, (list, dict)) else v
    except ImportError:
        die("Install python-whois: pip install python-whois", feature="whois", target=domain)
    except Exception as exc:
        die(f"WHOIS gagal: {exc}", feature="whois", target=domain)
    if args.json:
        print_json(data)
    else:
        keys = ["registrar", "org", "country", "creation_date", "expiration_date",
                "updated_date", "name_servers", "status"]
        rows = [[k, str(data.get(k, "-"))[:200]] for k in keys]
        console.print(make_table(f"WHOIS: {domain}", ["Field", "Value"], rows, ratio=[1, 4]))
    save_output("whois", domain, data)


# ------------------------------ DNS --------------------------------

def cmd_dns(args):
    domain = args.domain.strip().lower().rstrip(".")
    if not DOMAIN_RE.fullmatch(domain):
        die("Format domain tidak valid.", feature="dns", target=domain)
    result = {"domain": domain, "records": {}}
    try:
        import dns.resolver
    except ImportError:
        die("Install dnspython: pip install dnspython", feature="dns", target=domain)
    for rtype in ("A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"):
        try:
            answers = dns.resolver.resolve(domain, rtype, lifetime=8)
            result["records"][rtype] = [str(r) for r in answers]
        except Exception as exc:
            result["records"][rtype] = {"error": str(exc)}
    if args.json:
        print_json(result)
    else:
        rows = []
        for rtype, vals in result["records"].items():
            if isinstance(vals, list):
                rows.append([rtype, "\n".join(vals) or "-"])
            else:
                rows.append([rtype, str(vals.get("error", "-"))[:200]])
        console.print(make_table(f"DNS: {domain}", ["Type", "Value"], rows, ratio=[1, 4]))
    save_output("dns", domain, result)


# ------------------------------ SSL --------------------------------

def cmd_ssl(args):
    domain = args.domain.strip().lower().rstrip(".")
    if not DOMAIN_RE.fullmatch(domain):
        die("Format domain tidak valid.", feature="ssl", target=domain)
    result = {"domain": domain}
    try:
        import ssl, socket as _socket, datetime
        ctx = ssl.create_default_context()
        with _socket.create_connection((domain, 443), timeout=10) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
        result["subject"] = dict(x[0] for x in cert.get("subject", []))
        result["issuer"] = dict(x[0] for x in cert.get("issuer", []))
        result["notBefore"] = cert.get("notBefore")
        result["notAfter"] = cert.get("notAfter")
        result["san"] = [x[1] for x in cert.get("subjectAltName", [])]
        result["serialNumber"] = cert.get("serialNumber")
        exp = datetime.datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
        result["days_until_expiry"] = (exp - datetime.datetime.utcnow()).days
    except Exception as exc:
        die(f"SSL gagal: {exc}", feature="ssl", target=domain)
    if args.json:
        print_json(result)
    else:
        rows = [["Subject CN", result["subject"].get("commonName", "-")],
                ["Issuer", result["issuer"].get("organizationName", "-")],
                ["Valid From", result["notBefore"]],
                ["Valid Until", result["notAfter"]],
                ["Days Left", result["days_until_expiry"]],
                ["SAN", "\n".join(result["san"]) or "-"]]
        console.print(make_table(f"SSL: {domain}", ["Field", "Value"], rows, ratio=[1, 4]))
    save_output("ssl", domain, result)


# ------------------------------ CRTSH ------------------------------

def cmd_crtsh(args):
    domain = args.domain.strip().lower().rstrip(".")
    url = f"https://crt.sh/?q=%25.{urllib.parse.quote(domain)}&output=json"
    data, err = http_json(url, timeout=args.timeout)
    if err:
        die(f"crt.sh gagal: {err}", feature="crtsh", target=domain)
    rows = []
    since = None
    if args.since:
        try:
            import datetime
            since = datetime.datetime.strptime(args.since, "%Y-%m-%d")
        except ValueError:
            die("--since harus YYYY-MM-DD", feature="crtsh", target=domain)
    for row in data or []:
        name = str(row.get("name_value", ""))
        if not name.endswith(domain):
            continue
        if since:
            try:
                import datetime
                issued = datetime.datetime.strptime(str(row.get("not_before", ""))[:10], "%Y-%m-%d")
                if issued < since:
                    continue
            except Exception:
                pass
        rows.append([str(row.get("not_before", "-"))[:10], name, str(row.get("issuer_name", "-"))[:80]])
    result = {"domain": domain, "certificates": rows}
    if args.json:
        print_json(result)
    else:
        console.print(make_table(f"crt.sh: {domain} ({len(rows)} cert)",
                                 ["Not Before", "Name", "Issuer"], rows[:args.limit] or [["-", "-", "-"]],
                                 ratio=[1, 2, 2]))
    save_output("crtsh", domain, result)


# ------------------------------ IPINFO -----------------------------

def cmd_ipinfo(args):
    ip = args.ip.strip()
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        die("Format IP tidak valid.", feature="ipinfo", target=ip)
    result = {"ip": ip}
    if args.geo or not (args.rdns or args.ports):
        data, err = http_json(f"https://ipinfo.io/{ip}/json")
        result["geo"] = data if not err else {"error": err}
    if args.rdns:
        try:
            result["rdns"] = socket.gethostbyaddr(ip)
        except OSError as exc:
            result["rdns"] = {"error": str(exc)}
    if args.ports:
        open_ports = []
        for port in [22, 25, 80, 110, 143, 443, 445, 3306, 3389, 5432, 6379, 8080, 8443]:
            try:
                s = socket.socket(); s.settimeout(1.5)
                if s.connect_ex((ip, port)) == 0:
                    open_ports.append(port)
                s.close()
            except Exception:
                pass
        result["open_ports"] = open_ports
    if args.json:
        print_json(result)
    else:
        rows = []
        if "geo" in result and isinstance(result["geo"], dict):
            for k in ("city", "region", "country", "loc", "org", "hostname"):
                if result["geo"].get(k):
                    rows.append([k, str(result["geo"][k])])
        if "open_ports" in result:
            rows.append(["open_ports", ", ".join(map(str, result["open_ports"])) or "-"])
        console.print(make_table(f"IP info: {ip}", ["Field", "Value"], rows or [["-", "-"]], ratio=[1, 3]))
    save_output("ipinfo", ip, result)


# ------------------------------ GEO BATCH --------------------------

def cmd_geo_batch(args):
    path = Path(args.batch).expanduser()
    if not path.exists():
        die(f"File tidak ditemukan: {path}", feature="geo", target=args.batch)
    results = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or "," not in line:
            continue
        try:
            lat, lon = parse_coords(line)
        except SystemExit:
            continue
        data, err = nominatim_reverse(lat, lon)
        results.append({"lat": lat, "lon": lon, "geo": data if not err else {"error": err}})
        time.sleep(1.1)
    if args.geojson:
        fc = {"type": "FeatureCollection", "features": []}
        for r in results:
            fc["features"].append({
                "type": "Feature",
                "geometry": {"type": "Point", "coordinates": [r["lon"], r["lat"]]},
                "properties": {"display_name": (r["geo"] or {}).get("display_name", "")},
            })
        out = Path(args.out or "geo_batch.geojson")
        out.write_text(json.dumps(fc, ensure_ascii=False, indent=2), encoding="utf-8")
        console.print(f"[green]GeoJSON tersimpan: {out}[/green]")
    else:
        rows = [[f"{r['lat']},{r['lon']}",
                 (r["geo"] or {}).get("display_name", (r["geo"] or {}).get("error", "-"))[:120]]
                for r in results]
        console.print(make_table("Geo batch", ["Coords", "Address"], rows or [["-", "-"]], ratio=[1, 3]))
    save_output("geo", path.name, results)


# ------------------------------ PORTS ------------------------------

def cmd_scan_ports(args):
    target = args.target.strip()
    try:
        ip = socket.gethostbyname(target)
    except OSError as exc:
        die(f"Resolve gagal: {exc}", feature="scan_ports", target=target)
    ports = args.ports or "21,22,23,25,53,80,110,143,443,445,3306,3389,5432,6379,8080,8443"
    port_list = [int(x.strip()) for x in ports.split(",") if x.strip().isdigit()]
    result = {"target": target, "ip": ip, "open_ports": []}
    for port in port_list:
        try:
            s = socket.socket(); s.settimeout(1.5)
            if s.connect_ex((ip, port)) == 0:
                result["open_ports"].append(port)
            s.close()
        except Exception:
            pass
    if args.json:
        print_json(result)
    else:
        console.print(make_table(f"Port scan: {ip}", ["Port", "State"],
                                 [[p, "OPEN"] for p in result["open_ports"]] or [["-", "none"]],
                                 ratio=[1, 2]))
    save_output("scan_ports", target, result)


# ------------------------------ TEMPMAIL ---------------------------

def cmd_tempmail(args):
    if args.create:
        data, err = http_json("https://api.mail.tm/domains")
        if err or not data.get("hydra:member"):
            die(f"Mail.tm domain gagal: {err}", feature="tempmail", target="create")
        domain = data["hydra:member"][0]["domain"]
        import secrets, string
        user = "".join(secrets.choice(string.ascii_lowercase + string.digits) for _ in range(10))
        email = f"{user}@{domain}"
        password = secrets.token_urlsafe(12)
        req = urllib.request.Request("https://api.mail.tm/accounts",
                                     data=json.dumps({"address": email, "password": password}).encode(),
                                     headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                json.loads(resp.read().decode())
        except Exception as exc:
            die(f"Gagal buat akun: {exc}", feature="tempmail", target=email)
        req2 = urllib.request.Request("https://api.mail.tm/token",
                                      data=json.dumps({"address": email, "password": password}).encode(),
                                      headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req2, timeout=20) as resp:
            tok = json.loads(resp.read().decode()).get("token")
        result = {"email": email, "password": password, "token": tok}
        if args.json:
            print_json(result)
        else:
            console.print(Panel.fit(json.dumps(result, ensure_ascii=False, indent=2), title="Temp mail dibuat"))
        save_output("tempmail", email, result)
    elif args.inbox:
        req = urllib.request.Request("https://api.mail.tm/messages",
                                     headers={"Authorization": f"Bearer {args.inbox}"})
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                msgs = json.loads(resp.read().decode())
        except Exception as exc:
            die(f"Gagal ambil inbox: {exc}", feature="tempmail", target="inbox")
        if args.json:
            print_json(msgs)
        else:
            rows = [[m.get("from", {}).get("address", "-"), m.get("subject", "-"), m.get("createdAt", "-")]
                    for m in msgs.get("hydra:member", [])]
            console.print(make_table("Inbox", ["From", "Subject", "Date"],
                                     rows or [["-", "-", "-"]], ratio=[2, 2, 1]))
        save_output("tempmail", "inbox", msgs)
    else:
        die("Gunakan --create atau --inbox TOKEN", feature="tempmail", target="?")


# ------------------------------ HIBP -------------------------------

def cmd_hibp(args):
    target = args.target.strip()
    key = args.hibp_key or os.environ.get("HIBP_API_KEY")
    result = {"target": target}
    if "@" in target:
        if not key:
            die("HIBP_API_KEY wajib buat email breach check.", feature="hibp", target=target)
        url = f"https://haveibeenpwned.com/api/v3/breachedaccount/{urllib.parse.quote(target)}"
        req = urllib.request.Request(url, headers={"hibp-api-key": key, "User-Agent": "ren.py"})
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                breaches = json.loads(resp.read().decode())
            result["breaches"] = [b.get("Name") for b in breaches]
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                result["breaches"] = []
            else:
                die(f"HIBP gagal: HTTP {exc.code}", feature="hibp", target=target)
    else:
        url = f"https://haveibeenpwned.com/api/v3/breaches?domain={urllib.parse.quote(target)}"
        data, err = http_json(url, timeout=20)
        if err:
            die(f"HIBP domain gagal: {err}", feature="hibp", target=target)
        result["breaches"] = [b.get("Name") for b in data or []]
    if args.json:
        print_json(result)
    else:
        console.print(make_table(f"HIBP: {target}", ["Breach"],
                                 [[b] for b in result["breaches"]] or [["(none)"]], ratio=[1]))
    save_output("hibp", target, result)


# ------------------------------ COMBO PIPELINES ----------------------

def _run_subparser(cmd_name, arg_list):
    try:
        parser = build_parser()
        args = parser.parse_args([cmd_name] + arg_list)
        args.func(args)
    except SystemExit:
        pass
    except Exception as exc:
        console.print(f"[yellow]combo {cmd_name} gagal: {exc}[/yellow]")


def cmd_combo(args):
    kind = args.kind.lower()
    target = args.target.strip()

    if kind == "domain":
        console.print("[bold cyan]═══ COMBO: DOMAIN FULL ═══[/bold cyan]")
        _run_subparser("trace", [target, "--type", "domain"])
        _run_subparser("whois", [target])
        _run_subparser("dns", [target])
        _run_subparser("ssl", [target])
        _run_subparser("crtsh", [target, "--limit", "50"])

    elif kind == "ip":
        console.print("[bold cyan]═══ COMBO: IP FULL ═══[/bold cyan]")
        _run_subparser("trace", [target, "--type", "ip"])
        _run_subparser("ipinfo", [target, "--geo", "--rdns", "--ports"])

    elif kind == "phone":
        console.print("[bold cyan]═══ COMBO: PHONE FULL ═══[/bold cyan]")
        _run_subparser("phone", [target])
        _run_subparser("phoneinfoga", [target])
        _run_subparser("dork", [target, "--type", "phone"])

    elif kind == "email":
        console.print("[bold cyan]═══ COMBO: EMAIL FULL ═══[/bold cyan]")
        _run_subparser("email", [target])
        _run_subparser("holehe", [target])
        _run_subparser("hibp", [target])

    elif kind == "user":
        console.print("[bold cyan]═══ COMBO: USERNAME FULL ═══[/bold cyan]")
        _run_subparser("userrecon", [target, "--limit", "50"])
        _run_subparser("social", ["--target", target, "--scrape"])

    elif kind == "media":
        console.print("[bold cyan]═══ COMBO: MEDIA FULL ═══[/bold cyan]")
        _run_subparser("exif", [target])
        _run_subparser("gps", [target])
        _run_subparser("analyze", [target])

    elif kind == "network":
        console.print("[bold cyan]═══ COMBO: NETWORK FULL ═══[/bold cyan]")
        _run_subparser("scan", ["--authorized", "--resolve"])
        gateway, _ = get_default_route()
        if gateway:
            _run_subparser("ports", [gateway])

    else:
        die("Combo tidak dikenal. Pilih: domain | ip | phone | email | user | media | network",
            feature="combo", target=kind)

    console.print("\n[green]Combo selesai. Semua output tersimpan di folder output masing-masing.[/green]")


# ------------------------------ ARGUMENT PARSER -----------------------

def add_json(parser):
    parser.add_argument("--json", action="store_true", help="output JSON")


def build_parser():
    parser = argparse.ArgumentParser(
        prog="ren.py",
        description="CLI OSINT untuk pemeriksaan sumber publik dan aset/jaringan yang diotorisasi.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("trace", help="deteksi tipe target dan kumpulkan informasi publik")
    p.add_argument("target"); p.add_argument("--type", choices=["username", "email", "domain", "ip", "phone"])
    p.add_argument("--limit", type=int, default=20); p.add_argument("--hibp-key"); add_json(p); p.set_defaults(func=cmd_trace)

    p = sub.add_parser("exif", help="baca metadata file")
    p.add_argument("target"); p.add_argument("--csv"); p.add_argument("--raw", action="store_true")
    p.add_argument("--all", action="store_true"); add_json(p); p.set_defaults(func=cmd_exif)

    p = sub.add_parser("gps", help="ekstrak GPS dari metadata file")
    p.add_argument("target"); add_json(p); p.set_defaults(func=cmd_gps)

    p = sub.add_parser("geo", help="reverse geocode koordinat")
    p.add_argument("coords"); p.add_argument("--csv"); add_json(p); p.set_defaults(func=cmd_geo)

    p = sub.add_parser("cell", help="lookup lokasi perkiraan dari data cell tower")
    p.add_argument("--radio", choices=["gsm", "umts", "lte"], default="gsm")
    for name in ("mcc", "mnc", "lac", "cid"): p.add_argument(f"--{name}", type=int, required=True)
    p.add_argument("--address", action="store_true"); p.add_argument("--token"); add_json(p); p.set_defaults(func=cmd_cell)

    p = sub.add_parser("wifi", help="lookup lokasi perkiraan dari BSSID yang diketahui")
    p.add_argument("--bssid", required=True); p.add_argument("--signal", type=int, default=-50)
    p.add_argument("--address", action="store_true"); p.add_argument("--token"); add_json(p); p.set_defaults(func=cmd_wifi)

    p = sub.add_parser("phone", help="lookup nomor di direktori publik")
    p.add_argument("number"); add_json(p); p.set_defaults(func=cmd_phone)

    p = sub.add_parser("hash", help="hitung hash file dan lookup hash VirusTotal opsional")
    p.add_argument("target"); p.add_argument("--virustotal"); add_json(p); p.set_defaults(func=cmd_hash)

    p = sub.add_parser("strip", help="hapus metadata file; buat backup sebelum menjalankan")
    p.add_argument("target"); p.add_argument("--gps-only", action="store_true")
    p.add_argument("--backup", action="store_true", help="pertahankan salinan .original dari exiftool")
    p.add_argument("--yes", action="store_true"); p.set_defaults(func=cmd_strip)

    p = sub.add_parser("scan", help="inventaris perangkat di LAN milik/yang diizinkan")
    p.add_argument("--subnet"); p.add_argument("--resolve", action="store_true")
    p.add_argument("--authorized", action="store_true", help="konfirmasi izin scan")
    p.add_argument("--csv"); add_json(p); p.set_defaults(func=cmd_scan)

    p = sub.add_parser("sniff", help="hitung metadata domain dari traffic jaringan yang diizinkan")
    p.add_argument("-i", "--interface"); p.add_argument("--duration", type=int, default=30)
    p.add_argument("--top", type=int, default=20); p.add_argument("--authorized", action="store_true")
    add_json(p); p.set_defaults(func=cmd_sniff)

    p = sub.add_parser("analyze", help="analisis metadata, GPS, BSSID dan cell info dari file")
    p.add_argument("target"); p.add_argument("--no-geo", action="store_true")
    p.add_argument("--address", action="store_true"); p.add_argument("--token")
    add_json(p); p.set_defaults(func=cmd_analyze)

    p = sub.add_parser("dork", help="buat URL pencarian terarah")
    p.add_argument("target"); p.add_argument("--type", choices=list(DORK_TEMPLATES)); add_json(p); p.set_defaults(func=cmd_dork)

    p = sub.add_parser("archive", help="cek snapshot Wayback Machine")
    p.add_argument("url"); p.add_argument("--list", action="store_true")
    p.add_argument("--limit", type=int, default=20); add_json(p); p.set_defaults(func=cmd_archive)

    p = sub.add_parser("subdomain", help="temukan nama subdomain dari Certificate Transparency")
    p.add_argument("domain"); p.add_argument("--timeout", type=int, default=30)
    add_json(p); p.set_defaults(func=cmd_subdomain)

    p = sub.add_parser("doc", help="baca metadata dokumen")
    p.add_argument("target"); p.add_argument("--csv"); add_json(p); p.set_defaults(func=cmd_doc)

    p = sub.add_parser("report", help="buat catatan dugaan penipuan dalam Markdown")
    p.add_argument("number"); p.add_argument("--bank"); p.add_argument("--rekening")
    p.add_argument("--nominal"); p.add_argument("--kronologi"); p.add_argument("--output")
    add_json(p); p.set_defaults(func=cmd_report)

    p = sub.add_parser("social", help="profil publik Instagram + scrape + apify")
    p.add_argument("--platform", choices=["instagram", "tiktok", "facebook"], default="instagram")
    p.add_argument("--target", required=True)
    p.add_argument("--scrape", action="store_true")
    p.add_argument("--apify-token")
    add_json(p); p.set_defaults(func=cmd_social)

    p = sub.add_parser("email", help="lookup email di layanan publik + HIBP")
    p.add_argument("address"); p.add_argument("--hibp-key"); add_json(p); p.set_defaults(func=cmd_email)

    p = sub.add_parser("userrecon", help="multi-platform username check")
    p.add_argument("username"); p.add_argument("--limit", type=int, default=0)
    p.add_argument("--sites"); p.add_argument("--sherlock", action="store_true")
    add_json(p); p.set_defaults(func=cmd_userrecon)

    p = sub.add_parser("holehe", help="email footprint")
    p.add_argument("email"); add_json(p); p.set_defaults(func=cmd_holehe)

    p = sub.add_parser("phoneinfoga", help="phone footprint + dork")
    p.add_argument("number"); add_json(p); p.set_defaults(func=cmd_phoneinfoga)

    p = sub.add_parser("whois", help="WHOIS standalone")
    p.add_argument("domain"); add_json(p); p.set_defaults(func=cmd_whois)

    p = sub.add_parser("dns", help="DNS record lengkap")
    p.add_argument("domain"); add_json(p); p.set_defaults(func=cmd_dns)

    p = sub.add_parser("ssl", help="cek SSL/TLS")
    p.add_argument("domain"); add_json(p); p.set_defaults(func=cmd_ssl)

    p = sub.add_parser("crtsh", help="CT logs crt.sh")
    p.add_argument("domain"); p.add_argument("--since"); p.add_argument("--limit", type=int, default=100)
    p.add_argument("--timeout", type=int, default=30); add_json(p); p.set_defaults(func=cmd_crtsh)

    p = sub.add_parser("ipinfo", help="IP intelligence")
    p.add_argument("ip"); p.add_argument("--geo", action="store_true")
    p.add_argument("--rdns", action="store_true"); p.add_argument("--ports", action="store_true")
    add_json(p); p.set_defaults(func=cmd_ipinfo)

    p = sub.add_parser("geo-batch", help="batch reverse geocode")
    p.add_argument("batch"); p.add_argument("--out"); p.add_argument("--geojson", action="store_true")
    add_json(p); p.set_defaults(func=cmd_geo_batch)

    p = sub.add_parser("ports", help="quick TCP port scan")
    p.add_argument("target"); p.add_argument("--ports"); add_json(p); p.set_defaults(func=cmd_scan_ports)

    p = sub.add_parser("tempmail", help="temp email via mail.tm")
    p.add_argument("--create", action="store_true"); p.add_argument("--inbox")
    add_json(p); p.set_defaults(func=cmd_tempmail)

    p = sub.add_parser("hibp", help="HIBP email/domain breach check")
    p.add_argument("target"); p.add_argument("--hibp-key"); add_json(p); p.set_defaults(func=cmd_hibp)

    p = sub.add_parser("combo", help="pipeline gabungan beberapa fitur sekaligus")
    p.add_argument("kind", choices=["domain", "ip", "phone", "email", "user", "media", "network"])
    p.add_argument("target"); add_json(p); p.set_defaults(func=cmd_combo)

    return parser


# ------------------------------ INTERACTIVE MENU + GUIDES -------------

MENU_ITEMS = [
    ("C1", "combo:domain",  "FULL domain: trace+whois+dns+ssl+crtsh"),
    ("C2", "combo:ip",      "FULL IP: trace+ipinfo(geo+rdns+ports)"),
    ("C3", "combo:phone",   "FULL phone: phone+phoneinfoga+dork"),
    ("C4", "combo:email",   "FULL email: email+holehe+hibp"),
    ("C5", "combo:user",    "FULL user: userrecon+social scrape"),
    ("C6", "combo:media",   "FULL media: exif+gps+analyze"),
    ("C7", "combo:network", "FULL LAN: scan+ports gateway"),
    ("1",  "trace",     "Auto-detect target (email/username/domain/ip/phone)"),
    ("2",  "exif",      "Baca metadata file / folder"),
    ("3",  "gps",       "Ekstrak koordinat GPS dari EXIF + link maps"),
    ("4",  "geo",       "Reverse geocode koordinat → alamat"),
    ("5",  "cell",      "Geolocate via cell tower (butuh UNWIRED_TOKEN)"),
    ("6",  "wifi",      "Geolocate via WiFi BSSID (butuh UNWIRED_TOKEN)"),
    ("7",  "phone",     "Lookup nomor di direktori publik"),
    ("8",  "hash",      "Hitung MD5/SHA1/SHA256 + cek VirusTotal"),
    ("9",  "strip",     "Hapus metadata file"),
    ("10", "scan",      "Scan perangkat di LAN"),
    ("11", "sniff",     "Capture metadata traffic (butuh root)"),
    ("12", "analyze",   "Pipeline: exif + gps + geo + cell/wifi"),
    ("13", "dork",      "Generate Google Dork URL"),
    ("14", "archive",   "Cek Wayback Machine"),
    ("15", "subdomain", "Cari subdomain via crt.sh / crt.name / certspotter"),
    ("16", "doc",       "Metadata PDF/DOCX/XLSX/PPTX"),
    ("17", "report",    "Buat laporan dugaan penipuan (.md)"),
    ("18", "social",    "Profil publik Instagram + scrape + apify"),
    ("19", "email",     "Lookup email di layanan publik + HIBP"),
    ("20", "userrecon", "Multi-platform username check"),
    ("21", "holehe",    "Email footprint"),
    ("22", "phoneinfoga", "Phone footprint + dork"),
    ("23", "whois",     "WHOIS standalone"),
    ("24", "dns",       "DNS record lengkap"),
    ("25", "ssl",       "Cek SSL/TLS"),
    ("26", "crtsh",     "CT logs standalone"),
    ("27", "ipinfo",    "IP intelligence"),
    ("28", "geo-batch", "Batch reverse geocode"),
    ("29", "ports",     "Quick TCP port scan"),
    ("30", "tempmail",  "Temp email via mail.tm"),
    ("31", "hibp",      "HIBP email/domain check"),
    ("0",  "exit",      "Keluar"),
]

GUIDES = {
    "combo": {"desc": "Pipeline gabungan beberapa fitur sekaligus.",
              "usage": "combo <domain|ip|phone|email|user|media|network> <target>",
              "example": "combo domain example.com",
              "more": ["domain: trace + whois + dns + ssl + crtsh",
                       "ip: trace + ipinfo geo/rdns/ports",
                       "phone: phone + phoneinfoga + dork",
                       "email: email + holehe + hibp",
                       "user: userrecon + social scrape",
                       "media: exif + gps + analyze",
                       "network: scan LAN + ports gateway"]},
    "trace": {"desc": "Auto-detect tipe target lalu kumpulkan info publik.",
              "usage": "trace <target> [--type username|email|domain|ip|phone] [--limit 20] [--json]",
              "example": "trace +628123456789",
              "more": ["Email → domain IP, Gravatar, HIBP (kalau HIBP_API_KEY diset).",
                       "Username → GitHub + WhatsMyName.", "Domain → DNS, IP, WHOIS, MX.",
                       "IP → ipinfo.io + reverse DNS.", "Phone → telguarder + kredibel + aduannomor.",
                       "Output: output/trace/."]},
    "exif": {"desc": "Baca metadata file (image / folder) via exiftool.",
             "usage": "exif <path> [--all] [--raw] [--csv out.csv] [--json]",
             "example": "exif foto.jpg",
             "more": ["Butuh exiftool: sudo apt-get install libimage-exiftool-perl.",
                      "Default nampilin field prioritas.", "--all untuk semua tag.",
                      "Output: output/exif/."]},
    "gps": {"desc": "Ekstrak koordinat GPS dari EXIF + link Google Maps.",
            "usage": "gps <path> [--json]", "example": "gps foto.jpg",
            "more": ["Hanya jalan kalau file punya tag GPS.", "Output: output/gps/."]},
    "geo": {"desc": "Reverse geocode koordinat → alamat (Nominatim).",
            "usage": "geo <lat,lon> [--csv out.csv] [--json]", "example": "geo -6.2088,106.8456",
            "more": ["Format wajib lat,lon (koma).", "Output: output/geo/."]},
    "cell": {"desc": "Geolocate via cell tower (Unwired Labs).",
             "usage": "cell --mcc N --mnc N --lac N --cid N [--radio gsm|umts|lte] [--address] [--token TOKEN]",
             "example": "cell --mcc 510 --mnc 10 --lac 1234 --cid 56789",
             "more": ["Butuh UNWIRED_TOKEN atau --token.", "Daftar gratis: https://unwiredlabs.com.",
                      "Output: output/cell/."]},
    "wifi": {"desc": "Geolocate via WiFi BSSID (Unwired Labs).",
             "usage": "wifi --bssid AA:BB:CC:DD:EE:FF [--signal -50] [--address] [--token TOKEN]",
             "example": "wifi --bssid 00:1A:2B:3C:4D:5E",
             "more": ["Butuh UNWIRED_TOKEN.", "Output: output/wifi/."]},
    "phone": {"desc": "Lookup nomor di direktori publik.",
              "usage": "phone <nomor> [--json]", "example": "phone 085167293676",
              "more": ["Format 08... auto convert ke +628...",
                       "Sumber: telguarder, kredibel, aduannomor.id, spamcalls, sync.me.",
                       "Output: output/phone/."]},
    "hash": {"desc": "Hitung MD5/SHA1/SHA256 + optional VirusTotal.",
             "usage": "hash <path> [--virustotal] [--json]", "example": "hash suspicious.exe",
             "more": ["Butuh VT_API_KEY untuk VirusTotal (optional).",
                      "Hash lookup tidak mengunggah isi file.", "Output: output/hash/."]},
    "strip": {"desc": "Hapus metadata file (semua atau GPS aja).",
              "usage": "strip <path> [--gps-only] [--backup] [--yes]",
              "example": "strip foto.jpg --gps-only --backup",
              "more": ["Operasi ini mengubah file asli — backup dulu!",
                       "--backup menyimpan .original.", "Output: output/strip/."]},
    "scan": {"desc": "Inventaris perangkat di LAN milik/yang diizinkan.",
             "usage": "scan [--subnet 192.168.1.0/24] [--resolve] --authorized [--csv out.csv] [--json]",
             "example": "scan --authorized --resolve",
             "more": ["Wajib --authorized.", "Fallback baca /proc/net/arp dan arp -n kalau ip neigh kosong.",
                      "Output: output/scan/."]},
    "sniff": {"desc": "Capture metadata traffic (domain/SNI/DNS) — butuh root.",
              "usage": "sniff [-i eth0] --duration 30 --top 20 --authorized [--json]",
              "example": "sudo python ren.py sniff --authorized --duration 30",
              "more": ["Butuh root/sudo dan tcpdump.", "Hanya metadata — payload terenkripsi tidak dibaca.",
                       "Output: output/sniff/."]},
    "analyze": {"desc": "Pipeline otomatis: exif + gps + geo + cell/wifi.",
                "usage": "analyze <path> [--no-geo] [--address] [--token TOKEN] [--json]",
                "example": "analyze sample_gps.jpg",
                "more": ["Butuh exiftool.", "Kalau token ada dan BSSID/cell info ada di EXIF, ikut lookup.",
                         "Output: output/analyze/."]},
    "dork": {"desc": "Generate Google Dork URL terarah.",
             "usage": "dork <target> [--type domain|phone|email|username] [--json]",
             "example": "dork example.com",
             "more": ["Hasil: daftar query + URL Google.", "Output: output/dork/."]},
    "archive": {"desc": "Cek snapshot Wayback Machine.",
                "usage": "archive <url> [--list] [--limit 20] [--json]",
                "example": "archive https://example.com",
                "more": ["Tanpa --list: snapshot terdekat.", "--list: daftar snapshot (max 100).",
                         "Output: output/archive/."]},
    "subdomain": {"desc": "Cari subdomain via CT logs (crt.sh → crt.name → Cert Spotter).",
                  "usage": "subdomain <domain> [--timeout 30] [--json]",
                  "example": "subdomain example.com",
                  "more": ["crt.sh sering 502; fallback otomatis ke crt.name dan Cert Spotter.",
                           "Output: output/subdomain/."]},
    "doc": {"desc": "Baca metadata dokumen PDF/DOCX/XLSX/PPTX via exiftool.",
            "usage": "doc <path> [--csv out.csv] [--json]", "example": "doc laporan.pdf",
            "more": ["Butuh exiftool.", "Kalau path folder, cari semua dokumen cocok.",
                     "Output: output/doc/."]},
    "report": {"desc": "Kumpulin bukti dugaan penipuan + lookup publik → laporan .md.",
               "usage": "report <nomor> [--bank BCA] [--rekening 123] [--nominal 500000] [--kronologi '...'] [--output file.md] [--json]",
               "example": "report 082364763451 --bank BCA --rekening 123456789 --nominal 500000",
               "more": ["Hasil: file Markdown siap dilampirkan.", "Cek cekrekening.id kalau bank+rekening diisi.",
                        "Bukan bukti hukum — verifikasi ke kanal resmi.", "Output: output/report/."]},
    "social": {"desc": "Profil publik Instagram + scrape HTML + optional Apify.",
               "usage": "social --target username [--scrape] [--apify-token TOKEN] [--platform instagram] [--json]",
               "example": "social --target @aint.r3ean --scrape",
               "more": ["Tanpa --scrape: cuma bentuk URL + note.",
                        "--scrape: guest session HTML → bio, follower, external URL, email/phone publik kalau ada.",
                        "--apify-token: opsional, hasil lebih lengkap (butuh token Apify).",
                        "Output: output/social/."]},
    "email": {"desc": "Lookup email ke layanan publik + cek breach HIBP.",
               "usage": "email <alamat> [--hibp-key TOKEN] [--json]",
               "example": "email someone@example.com",
               "more": ["Cek Gravatar, Keybase, GitHub public search.",
                        "HIBP kalau HIBP_API_KEY diset di .env.",
                        "Output: output/email/."]},
    "userrecon": {"desc": "Cek username di 100+ situs.", "usage": "userrecon <username> [--limit N] [--sites a,b] [--sherlock]", "example": "userrecon johndoe --limit 50", "more": ["Output: output/userrecon/."]},
    "holehe": {"desc": "Email footprint.", "usage": "holehe <email>", "example": "holehe someone@example.com", "more": ["Output: output/holehe/."]},
    "phoneinfoga": {"desc": "Phone footprint + dork.", "usage": "phoneinfoga <nomor>", "example": "phoneinfoga 082364763451", "more": ["Output: output/phoneinfoga/."]},
    "whois": {"desc": "WHOIS standalone.", "usage": "whois <domain>", "example": "whois example.com", "more": ["Output: output/whois/."]},
    "dns": {"desc": "DNS record lengkap.", "usage": "dns <domain>", "example": "dns example.com", "more": ["Output: output/dns/."]},
    "ssl": {"desc": "Cek sertifikat SSL/TLS.", "usage": "ssl <domain>", "example": "ssl example.com", "more": ["Output: output/ssl/."]},
    "crtsh": {"desc": "CT logs standalone.", "usage": "crtsh <domain> [--since YYYY-MM-DD]", "example": "crtsh example.com --since 2024-01-01", "more": ["Output: output/crtsh/."]},
    "ipinfo": {"desc": "IP intelligence.", "usage": "ipinfo <ip> [--geo] [--rdns] [--ports]", "example": "ipinfo 8.8.8.8 --geo --rdns", "more": ["Output: output/ipinfo/."]},
    "geo-batch": {"desc": "Batch reverse geocode.", "usage": "geo-batch <file> [--geojson]", "example": "geo-batch coords.txt --geojson", "more": ["Output: output/geo/."]},
    "ports": {"desc": "Quick TCP port scan.", "usage": "ports <target> [--ports 22,80,443]", "example": "ports 192.168.1.1", "more": ["Output: output/scan_ports/."]},
    "tempmail": {"desc": "Temp email via mail.tm.", "usage": "tempmail --create", "example": "tempmail --create", "more": ["Output: output/tempmail/."]},
    "hibp": {"desc": "HIBP email/domain breach check.", "usage": "hibp <target>", "example": "hibp example.com", "more": ["Output: output/hibp/."]},
}


def show_guide(cmd_name):
    guide = GUIDES.get(cmd_name)
    if not guide:
        return
    console.print(f"\n[bold cyan]═══ {cmd_name.upper()} ═══[/bold cyan]")
    console.print(f"[white]{guide['desc']}[/white]\n")
    console.print(f"[yellow]Cara pakai:[/yellow] [green]{guide['usage']}[/green]")
    console.print(f"[yellow]Contoh:[/yellow]     [green]{guide['example']}[/green]")
    if guide.get("more"):
        console.print("\n[yellow]Catatan:[/yellow]")
        for note in guide["more"]:
            console.print(f"  [dim]•[/dim] {note}")
    console.print()


def interactive_menu():
    print_header()
    while True:
        console.print("\n[bold cyan]═══ MENU UTAMA ═══[/bold cyan]")
        table = Table(box=box.ROUNDED, show_header=True, header_style="bold magenta")
        table.add_column("#", style="yellow", width=4)
        table.add_column("Command", style="green", width=16)
        table.add_column("Deskripsi", style="white")
        for num, cmd, desc in MENU_ITEMS:
            table.add_row(num, cmd, desc)
        console.print(table)
        console.print("[dim]Ketik angka menu, 'q' untuk keluar.[/dim]")

        choice = console.input("\n[bold yellow]Pilih menu › [/bold yellow]").strip().lower()
        if choice in ("0", "q", "exit", "quit"):
            console.print("[cyan]Sampai jumpa. Jangan lupa subscribe Nol Modal Tech 😎[/cyan]")
            return

        item = next((x for x in MENU_ITEMS if x[0] == choice), None)
        if not item:
            console.print("[red]Pilihan tidak valid.[/red]")
            continue

        cmd_name = item[1]

        if cmd_name.startswith("combo:"):
            combo_kind = cmd_name.split(":", 1)[1]
            show_guide("combo")
            console.print(f"[yellow]Combo {combo_kind} butuh satu target.[/yellow]")
            console.print("[dim]Ketik 'back' untuk kembali.[/dim]")
            raw = console.input(f"[bold yellow]combo:{combo_kind} › [/bold yellow]").strip()
            if raw.lower() == "back":
                continue
            target = raw.strip()
            if not target:
                console.print("[red]Target kosong.[/red]")
                console.print("\n[dim]Enter untuk kembali ke menu...[/dim]")
                console.input()
                continue
            try:
                parser = build_parser()
                args = parser.parse_args(["combo", combo_kind, target])
                args.func(args)
            except SystemExit:
                pass
            except Exception as exc:
                console.print(f"[red]Error: {exc}[/red]")
            console.print("\n[dim]Enter untuk kembali ke menu...[/dim]")
            console.input()
            continue

        show_guide(cmd_name)
        console.print("[dim]Ketik 'back' untuk kembali, atau langsung argumennya.[/dim]")
        raw = console.input(f"[bold yellow]{cmd_name} › [/bold yellow]").strip()
        if raw.lower() == "back":
            continue
        if raw.lower() == "help":
            show_guide(cmd_name)
            continue

        try:
            sub_args = shlex.split(raw)
        except ValueError as exc:
            console.print(f"[red]Argumen tidak valid: {exc}[/red]")
            continue

        try:
            parser = build_parser()
            args = parser.parse_args([cmd_name] + sub_args)
            args.func(args)
        except SystemExit:
            pass
        except Exception as exc:
            console.print(f"[red]Error: {exc}[/red]")

        console.print("\n[dim]Enter untuk kembali ke menu...[/dim]")
        console.input()


def main():
    if len(sys.argv) == 1:
        interactive_menu()
        return
    parser = build_parser()
    args = parser.parse_args()
    print_header()
    args.func(args)


if __name__ == "__main__":