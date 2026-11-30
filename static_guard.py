import hashlib
import html
import json
import math
import os
import re
import shutil
import struct
import subprocess
import tempfile
import threading
import tkinter as tk
from datetime import datetime, timezone
from tkinter import filedialog, messagebox, scrolledtext, simpledialog, ttk
from urllib import error as urllib_error
from urllib import request as urllib_request
from uuid import uuid4
import zipfile

APP_NAME = "StaticGuard Analiz Aracı"
CONFIG_PATH = os.path.join(os.path.expanduser("~"), ".staticguard_config.json")
VT_FILES_ENDPOINT = "https://www.virustotal.com/api/v3/files"

I18N = {
    "tr": {
        "app_title": "StaticGuard Analiz Aracı",
        "lang_label": "Dil / Lang:",
        "top_frame": "1. Şüpheli Dosya ve VirusTotal Ayarları",
        "file_path": "Dosya Yolu:",
        "browse": "Dosya Seç",
        "vt_api_key": "VT API Key:",
        "save_key": "Anahtarı Kaydet",
        "upload_if_missing": "Hash VirusTotal'da bulunamazsa dosyayı yükle (<= 32 MB)",
        "analyze_btn": "Çalıştırmadan Analiz Et",
        "save_html": "HTML Rapor Kaydet",
        "save_json": "JSON Rapor Kaydet",
        "status_ready": "Hazır. Şüpheli bir dosya seçip analiz başlatabilirsin (dosya çalıştırılmaz).",
        "status_scanning": "Dosya çalıştırılmadan statik olarak taranıyor...",
        "status_error": "Analiz sırasında hata oluştu.",
        "status_done": "Tamamlandı: {name} | Risk: {score}/100 ({level})",
        "tab_summary": "Özet & VirusTotal",
        "tab_findings": "Şüpheli Kod & Kayıtlı Görevler",
        "tab_pe": "PE / Arşiv Detayları",
        "tab_json": "Ham JSON Rapor",
        "choose_file_title": "Analiz edilecek dosyayı seç",
        "warn_no_file": "Lütfen geçerli bir dosya seç.",
        "key_saved": "VirusTotal API anahtarı yerel yapılandırmaya kaydedildi.",
        "error_prefix": "Hata",
        "no_findings_tab": "Şüpheli kod kalıbı veya kayıtlı görev / kalıcılık ifadesi bulunmadı.",
        "matches_suffix": "eşleşme",
        "pe_label": "PE Dosyası",
        "yes": "Evet",
        "arch_label": "Mimari",
        "compile_label": "Derleme",
        "flagged_imports_title": "Öne Çıkan Importlar:",
        "rwx_sections_title": "Yazılabilir + Çalıştırılabilir (RWX) Bölümler:",
        "none": "Yok",
        "sections_title": "Bölümler:",
        "size_label": "Boyut",
        "entropy_label": "Entropi",
        "flags_label": "Bayrak",
        "not_pe": "Dosya Windows PE (.exe / .dll) formatında değil.",
        "inner_scans_title": "Arşiv İçi Dosya Taramaları:",
        "finding_short": "Bulgu",
        "zip_contents_title": "ZIP Arşiv İçeriği:",
        "byte_unit": "byte",
        "info_first_analyze": "Önce bir dosyayı analiz et.",
        "save_html_title": "HTML Raporu Kaydet",
        "html_filetype": "HTML Dosyası",
        "html_saved": "HTML rapor kaydedildi:\n{path}",
        "save_json_title": "JSON Raporu Kaydet",
        "json_filetype": "JSON Dosyası",
        "json_saved": "JSON rapor kaydedildi:\n{path}",
        "zip_pw_title": "Şifreli Arşiv",
        "zip_pw_prompt": "Bu ZIP arşivi şifreli. İçeriğini taramak için parolayı girin\n(Atlamak için İptal'e basın):",
        "zip_pw_cancel_note": "Uyarı: Arşiv şifreliydi; parola girilmediği için içindeki dosyalar taranamadı.",
        "zip_pw_empty_title": "Parola Boş",
        "zip_pw_empty_msg": "Lütfen bir parola girin veya atlamak için İptal'e basın.",
        "zip_tool_opened": "Bilgi: Şifreli ZIP ({tool}) ile açıldı ({count} dosya statik olarak taranacak).",
        "zip_retry_title": "Parola veya Arşiv Hatası",
        "zip_retry_msg": "Parola yanlış olabilir veya arşiv açılamadı.\nDetay: {detail}\n\nTekrar denemek ister misiniz?",
        "zip_retry_failed_note": "Uyarı: Şifreli ZIP için doğru parola girilemedi; arşiv içeriği taranamadı.",
        "zip_pw_opened": "Bilgi: Şifreli ZIP parola ile açıldı ({count} dosya statik olarak taranacak).",
        "zip_wrong_pw_title": "Hatalı Parola",
        "zip_wrong_pw_msg": "Girilen parola yanlış olabilir veya şifreleme yöntemi desteklenmiyor.\nDetay: {detail}\n\nTekrar denemek ister misiniz?",
        "zip_corrupt_note": "Uyarı: Şifreli/bozuk arşiv açılamadı ({err}).",
        "zip_unreadable_entry": "Şifreli giriş (parola girilmediği için içeriği okunamadı)",
        "zip_open_failed_entry": "Şifreli giriş açılamadı (hatalı parola veya AES şifreleme).",
        "zip_archive_read_err": "Arşiv okunamadı: {err}",
        "enc_high_special": "Uyarı: Entropi çok yüksek ({entropy:.2f}/8.00). Dosya şifreli veya sıkıştırılmış olabilir; uygulama şifreyi çözemediği için yalnızca hash ve entropi üzerinden değerlendirildi.",
        "enc_high_general": "Not: Yüksek entropi ({entropy:.2f}/8.00) tespit edildi. İçerik şifreli/paketlenmiş ise metin ve API kalıpları gizlenmiş olabilir.",
        "sample_limit_note": "\n[NOT: Dosya {max_bytes} byte sınırını aştığı için dize taraması ilk {max_bytes} byte ile sınırlandı.]",
        "vt_no_key": "VirusTotal API anahtarı girilmedi.",
        "vt_not_found": "Bu SHA-256 hash değeri VirusTotal kayıtlarında bulunamadı.",
        "vt_upload_too_big": "Dosya boyutu 32 MB üzerinde olduğu için yüklenmedi.",
        "vt_uploaded": "Dosya analiz kuyruğuna yüklendi. Birkaç dakika sonra aynı hash ile tekrar sorgulayabilirsin.",
        "vt_upload_err": "Yükleme hatası ({status}): {payload}",
        "vt_invalid_key": "VirusTotal API anahtarı geçersiz (HTTP 401).",
        "vt_rate_limit": "VirusTotal istek sınırına ulaşıldı (HTTP 429).",
        "vt_query_err": "VirusTotal sorgu hatası ({status}): {payload}",
        "inner_vt_skipped": "Arşiv içi dosya statik tarandı.",
        "risk_high": "YÜKSEK RİSK",
        "risk_med": "ORTA RİSK",
        "risk_low": "DÜŞÜK RİSK",
        "sev_high": "YÜKSEK",
        "sev_med": "ORTA",
        "sev_low": "DÜŞÜK",
        "cat_task": "Kayıtlı Görev / Zamanlanmış İş",
        "cat_startup": "Başlangıç / Kayıt Defteri Kalıcılığı",
        "cat_service": "Servis / Daemon / Cron Kalıcılığı",
        "cat_encoded": "Gizli / Kodlanmış Komut Satırı",
        "cat_shell": "Kabuk / Betik Yürütme",
        "cat_inject": "Bellek / Süreç Enjeksiyon API",
        "cat_network": "Ağ / Uzak İndirme İpucu",
        "cat_dynamic": "Dinamik Kod / Eklenti Yükleme",
        "cat_base64": "Kodlanmış / Base64 Veri Bloğu",
        "cat_staging": "Şüpheli IP / Geçici Dizin İpucu",
        "cat_mismatch": "Dosya Uzantısı / İçerik Uyuşmazlığı",
        "cat_rwx": "Yazılabilir + Çalıştırılabilir (RWX) PE Bölümü",
        "mismatch_pe": "Uzantı '.{ext}' ancak içerik Windows PE (MZ) yürütülebilir dosyası",
        "mismatch_zip": "Uzantı '.{ext}' ancak içerik ZIP (PK) arşivi",
        "mismatch_elf": "Uzantı '.{ext}' ancak içerik ELF yürütülebilir dosyası",
        "rep_title": "STATİK ANALİZ RAPORU",
        "rep_date": "Tarih",
        "rep_exec": "Çalıştırma",
        "rep_exec_val": "Dosya ÇALIŞTIRILMADI (Yalnızca statik okuma)",
        "rep_fname": "Dosya Adı",
        "rep_fpath": "Dosya Yolu",
        "rep_size": "Boyut",
        "rep_entropy": "Entropi",
        "rep_risk": "Genel Risk",
        "rep_enc_note": "Şifreleme/Not",
        "rep_vt_sec": "--- VIRUSTOTAL SONUCU ---",
        "rep_vt_threats": "Tehdit Etiketleri: ",
        "rep_vt_link": "VirusTotal Bağlantısı: ",
        "rep_vt_upload": "Yükleme Durumu: ",
        "rep_find_sec": "--- ŞÜPHELİ KOD / KOMUT / KAYITLI GÖREV BULGULARI ---",
        "rep_no_find": "Belirgin şüpheli ifade veya kayıtlı görev kalıbı yakalanmadı.",
        "rep_inner_sec": "--- ARŞİV İÇİ DOSYA TARAMALARI ---",
        "rep_pe_sec": "--- PE (.EXE / .DLL) YAPI ANALİZİ ---",
        "rep_pe_meta": "Mimari: {arch} | Derleme Zamanı: {ctime}",
        "rep_pe_imps": "Dikkat Çeken API Importları:",
        "rep_pe_rwx": "RWX (Yazılabilir + Çalıştırılabilir) Bölümler:",
        "rep_pe_secs": "Bölümler:",
        "rep_zip_sec": "--- ARŞİV İÇERİĞİ ---",
        "html_mode_lbl": "Mod:",
        "html_mode_val": "Dosya çalıştırılmadan statik analiz yapıldı",
        "html_date_lbl": "Tarih:",
        "html_enc_box": "Şifreleme / Analiz Notu:",
        "html_no_find": "Şüpheli ifade veya kayıtlı görev eşleşmesi bulunmadı.",
        "html_vt_threats": "Tehdit Etiketleri:",
        "html_file_card": "Dosya:",
        "html_risk_card": "Risk:",
        "html_size_ent_card": "Boyut / Entropi:",
        "html_findings_h2": "Şüpheli Bulgular & Kayıtlı Görevler",
    },
    "en": {
        "app_title": "StaticGuard Analyzer",
        "lang_label": "Language / Dil:",
        "top_frame": "1. Target File and VirusTotal Settings",
        "file_path": "File Path:",
        "browse": "Browse",
        "vt_api_key": "VT API Key:",
        "save_key": "Save Key",
        "upload_if_missing": "Upload file if hash is not found on VirusTotal (<= 32 MB)",
        "analyze_btn": "Analyze Without Running",
        "save_html": "Save HTML Report",
        "save_json": "Save JSON Report",
        "status_ready": "Ready. Select a file to run static analysis (file is not executed).",
        "status_scanning": "Running static analysis without executing the file...",
        "status_error": "An error occurred during analysis.",
        "status_done": "Completed: {name} | Risk: {score}/100 ({level})",
        "tab_summary": "Summary & VirusTotal",
        "tab_findings": "Suspicious Code & Scheduled Tasks",
        "tab_pe": "PE / Archive Details",
        "tab_json": "Raw JSON Report",
        "choose_file_title": "Select a file to analyze",
        "warn_no_file": "Please select a valid file.",
        "key_saved": "VirusTotal API key saved to local configuration.",
        "error_prefix": "Error",
        "no_findings_tab": "No suspicious code patterns or scheduled task / persistence indicators found.",
        "matches_suffix": "matches",
        "pe_label": "PE File",
        "yes": "Yes",
        "arch_label": "Architecture",
        "compile_label": "Compile Time",
        "flagged_imports_title": "Notable Imports:",
        "rwx_sections_title": "Writable + Executable (RWX) Sections:",
        "none": "None",
        "sections_title": "Sections:",
        "size_label": "Size",
        "entropy_label": "Entropy",
        "flags_label": "Flags",
        "not_pe": "File is not in Windows PE (.exe / .dll) format.",
        "inner_scans_title": "Inner Archive File Scans:",
        "finding_short": "Findings",
        "zip_contents_title": "ZIP Archive Contents:",
        "byte_unit": "bytes",
        "info_first_analyze": "Analyze a file first.",
        "save_html_title": "Save HTML Report",
        "html_filetype": "HTML File",
        "html_saved": "HTML report saved:\n{path}",
        "save_json_title": "Save JSON Report",
        "json_filetype": "JSON File",
        "json_saved": "JSON report saved:\n{path}",
        "zip_pw_title": "Encrypted Archive",
        "zip_pw_prompt": "This ZIP archive is encrypted. Enter the password to scan its contents\n(Click Cancel to skip):",
        "zip_pw_cancel_note": "Warning: Archive was encrypted; inner files were not scanned because no password was entered.",
        "zip_pw_empty_title": "Empty Password",
        "zip_pw_empty_msg": "Please enter a password or click Cancel to skip.",
        "zip_tool_opened": "Info: Encrypted ZIP opened with ({tool}) ({count} files will be statically scanned).",
        "zip_retry_title": "Password or Archive Error",
        "zip_retry_msg": "The password may be incorrect or the archive could not be opened.\nDetail: {detail}\n\nDo you want to try again?",
        "zip_retry_failed_note": "Warning: Valid password was not provided for encrypted ZIP; inner files were not scanned.",
        "zip_pw_opened": "Info: Encrypted ZIP opened with password ({count} files will be statically scanned).",
        "zip_wrong_pw_title": "Incorrect Password",
        "zip_wrong_pw_msg": "The entered password may be incorrect or the encryption method is unsupported.\nDetail: {detail}\n\nDo you want to try again?",
        "zip_corrupt_note": "Warning: Could not open encrypted/corrupt archive ({err}).",
        "zip_unreadable_entry": "Encrypted entry (contents not read because no password was provided)",
        "zip_open_failed_entry": "Could not open encrypted entry (wrong password or AES encryption).",
        "zip_archive_read_err": "Could not read archive: {err}",
        "enc_high_special": "Warning: Very high entropy ({entropy:.2f}/8.00). File may be encrypted or compressed; evaluated via hash and entropy only since decryption was not performed.",
        "enc_high_general": "Note: High entropy ({entropy:.2f}/8.00) detected. Strings and API patterns may be hidden if encrypted or packed.",
        "sample_limit_note": "\n[NOTE: File exceeded {max_bytes} bytes; string scan was limited to the first {max_bytes} bytes.]",
        "vt_no_key": "VirusTotal API key was not provided.",
        "vt_not_found": "This SHA-256 hash was not found in VirusTotal records.",
        "vt_upload_too_big": "File was not uploaded because size exceeds 32 MB.",
        "vt_uploaded": "File uploaded to analysis queue. You can query the same hash again after a few minutes.",
        "vt_upload_err": "Upload error ({status}): {payload}",
        "vt_invalid_key": "Invalid VirusTotal API key (HTTP 401).",
        "vt_rate_limit": "VirusTotal rate limit reached (HTTP 429).",
        "vt_query_err": "VirusTotal query error ({status}): {payload}",
        "inner_vt_skipped": "Inner archive file statically scanned.",
        "risk_high": "HIGH RISK",
        "risk_med": "MEDIUM RISK",
        "risk_low": "LOW RISK",
        "sev_high": "HIGH",
        "sev_med": "MEDIUM",
        "sev_low": "LOW",
        "cat_task": "Scheduled Task / Cron Job",
        "cat_startup": "Startup / Registry Persistence",
        "cat_service": "Service / Daemon / Cron Persistence",
        "cat_encoded": "Hidden / Encoded Command Line",
        "cat_shell": "Shell / Script Execution",
        "cat_inject": "Memory / Process Injection API",
        "cat_network": "Network / Remote Download Hint",
        "cat_dynamic": "Dynamic Code / Plugin Loading",
        "cat_base64": "Encoded / Base64 Data Block",
        "cat_staging": "Suspicious IP / Staging Path Hint",
        "cat_mismatch": "File Extension / Content Mismatch",
        "cat_rwx": "Writable + Executable (RWX) PE Section",
        "mismatch_pe": "Extension is '.{ext}' but content is a Windows PE (MZ) executable",
        "mismatch_zip": "Extension is '.{ext}' but content is a ZIP (PK) archive",
        "mismatch_elf": "Extension is '.{ext}' but content is an ELF executable",
        "rep_title": "STATIC ANALYSIS REPORT",
        "rep_date": "Date",
        "rep_exec": "Execution",
        "rep_exec_val": "File NOT EXECUTED (Static read only)",
        "rep_fname": "File Name",
        "rep_fpath": "File Path",
        "rep_size": "Size",
        "rep_entropy": "Entropy",
        "rep_risk": "Overall Risk",
        "rep_enc_note": "Encryption/Note",
        "rep_vt_sec": "--- VIRUSTOTAL RESULT ---",
        "rep_vt_threats": "Threat Labels: ",
        "rep_vt_link": "VirusTotal Link: ",
        "rep_vt_upload": "Upload Status: ",
        "rep_find_sec": "--- SUSPICIOUS CODE / COMMAND / SCHEDULED TASK FINDINGS ---",
        "rep_no_find": "No notable suspicious expressions or scheduled task patterns detected.",
        "rep_inner_sec": "--- INNER ARCHIVE FILE SCANS ---",
        "rep_pe_sec": "--- PE (.EXE / .DLL) STRUCTURE ANALYSIS ---",
        "rep_pe_meta": "Architecture: {arch} | Compile Time: {ctime}",
        "rep_pe_imps": "Notable API Imports:",
        "rep_pe_rwx": "RWX (Writable + Executable) Sections:",
        "rep_pe_secs": "Sections:",
        "rep_zip_sec": "--- ARCHIVE CONTENTS ---",
        "html_mode_lbl": "Mode:",
        "html_mode_val": "Static analysis performed without executing file",
        "html_date_lbl": "Date:",
        "html_enc_box": "Encryption / Analysis Note:",
        "html_no_find": "No suspicious expressions or scheduled task matches found.",
        "html_vt_threats": "Threat Labels:",
        "html_file_card": "File:",
        "html_risk_card": "Risk:",
        "html_size_ent_card": "Size / Entropy:",
        "html_findings_h2": "Suspicious Findings & Scheduled Tasks",
    },
}

CATEGORY_KEY_MAP = {
    "Kayıtlı Görev / Zamanlanmış İş": "cat_task",
    "Başlangıç / Kayıt Defteri Kalıcılığı": "cat_startup",
    "Servis / Daemon / Cron Kalıcılığı": "cat_service",
    "Gizli / Kodlanmış Komut Satırı": "cat_encoded",
    "Kabuk / Betik Yürütme": "cat_shell",
    "Bellek / Süreç Enjeksiyon API": "cat_inject",
    "Ağ / Uzak İndirme İpucu": "cat_network",
    "Dinamik Kod / Eklenti Yükleme": "cat_dynamic",
    "Kodlanmış / Base64 Veri Bloğu": "cat_base64",
    "Şüpheli IP / Geçici Dizin İpucu": "cat_staging",
    "Dosya Uzantısı / İçerik Uyuşmazlığı": "cat_mismatch",
    "Yazılabilir + Çalıştırılabilir (RWX) PE Bölümü": "cat_rwx",
}

SEVERITY_KEY_MAP = {
    "YÜKSEK": "sev_high",
    "ORTA": "sev_med",
    "DÜŞÜK": "sev_low",
}

RISK_KEY_MAP = {
    "YÜKSEK RİSK": "risk_high",
    "ORTA RİSK": "risk_med",
    "DÜŞÜK RİSK": "risk_low",
}


def _t(lang: str, key: str, **kwargs) -> str:
    bundle = I18N.get(lang, I18N["tr"])
    text = bundle.get(key, I18N["tr"].get(key, key))
    if kwargs:
        return text.format(**kwargs)
    return text


def _localize_category(cat: str, lang: str) -> str:
    key = CATEGORY_KEY_MAP.get(cat)
    return _t(lang, key) if key else cat


def _localize_severity(sev: str, lang: str) -> str:
    key = SEVERITY_KEY_MAP.get(sev)
    return _t(lang, key) if key else sev


def _localize_risk_level(level: str, lang: str) -> str:
    key = RISK_KEY_MAP.get(level)
    return _t(lang, key) if key else level


# Statik taramada aranan şüpheli kalıplar ve kayıtlı görev / kalıcılık ifadeleri
SUSPICIOUS_RULES = [
    (
        "Kayıtlı Görev / Zamanlanmış İş",
        "YÜKSEK",
        re.compile(r"(?i)(?:\bschtasks(?:\.exe)?\b[^\r\n]{0,140}|Register-ScheduledTask|New-ScheduledTaskTrigger|New-ScheduledTaskAction)"),
    ),
    (
        "Başlangıç / Kayıt Defteri Kalıcılığı",
        "YÜKSEK",
        re.compile(r"(?i)(?:CurrentVersion\\(?:Run|RunOnce|Winlogon|Policies\\Explorer\\Run)|\breg(?:\.exe)?\s+(?:add|import)\b[^\r\n]{0,140})"),
    ),
    (
        "Servis / Daemon / Cron Kalıcılığı",
        "ORTA",
        re.compile(r"(?i)(?:\bsc(?:\.exe)?\s+(?:create|config)\b[^\r\n]{0,120}|\b(?:crontab|systemctl\s+enable|/etc/systemd/system|/etc/init\.d)\b[^\r\n]{0,100})"),
    ),
    (
        "Gizli / Kodlanmış Komut Satırı",
        "YÜKSEK",
        re.compile(r"(?i)(?:\bpowershell(?:\.exe)?\b[^\r\n]{0,160}(?:-enc|-encodedcommand|-w\s+hidden|-windowstyle\s+hidden|-nop|-noprofile)|\bmshta(?:\.exe)?\b|\bwscript(?:\.exe)?\b|\bcscript(?:\.exe)?\b|\bbypass\b)"),
    ),
    (
        "Kabuk / Betik Yürütme",
        "ORTA",
        re.compile(r"(?i)(?:\bcmd(?:\.exe)?\s+/c\b[^\r\n]{0,140}|\bpowershell(?:\.exe)?\b[^\r\n]{0,120}|\bbash\s+-c\b[^\r\n]{0,120})"),
    ),
    (
        "Bellek / Süreç Enjeksiyon API",
        "YÜKSEK",
        re.compile(r"(?i)\b(?:VirtualAlloc|VirtualAllocEx|VirtualProtect|WriteProcessMemory|CreateRemoteThread|NtUnmapViewOfSection|QueueUserAPC|SetThreadContext)\b"),
    ),
    (
        "Ağ / Uzak İndirme İpucu",
        "ORTA",
        re.compile(r"(?i)\b(?:InternetOpenA|InternetOpenW|InternetConnectA|HttpOpenRequestA|URLDownloadToFile|Invoke-WebRequest|Invoke-RestMethod|DownloadString|DownloadFile|urllib\.request|requests\.get|socket\.connect)\b"),
    ),
    (
        "Dinamik Kod / Eklenti Yükleme",
        "DÜŞÜK",
        re.compile(r"(?i)\b(?:LoadLibraryA|LoadLibraryW|GetProcAddress|ctypes|eval\s*\(|exec\s*\()\b"),
    ),
    (
        "Kodlanmış / Base64 Veri Bloğu",
        "ORTA",
        re.compile(r"(?i)(?:FromBase64String|base64\.b64decode|atob\s*\(|[A-Za-z0-9+/]{80,}={0,2})"),
    ),
    (
        "Şüpheli IP / Geçici Dizin İpucu",
        "ORTA",
        re.compile(r"(?i)(?:https?://\d{1,3}(?:\.\d{1,3}){3}(?::\d{1,5})?/[^\s\"'<>]{0,100}|%(?:TEMP|TMP|APPDATA|LOCALAPPDATA)%\\[^\r\n\"']{1,100})"),
    ),
]

INTERESTING_IMPORTS = {
    "virtualalloc", "virtualallocex", "virtualprotect", "writeprocessmemory",
    "createremotethread", "ntunmapviewofsection", "queueuserapc", "setthreadcontext",
    "internetopena", "internetopenw", "internetconnecta", "httpopenrequesta",
    "urldownloadtofilea", "urldownloadtofilew", "shellexecutea", "shellexecutew",
    "createprocessa", "createprocessw", "regsetvalueexa", "regsetvalueexw",
    "regcreatekeyexa", "regcreatekeyexw", "createservicea", "createservicew",
    "openprocess", "loadlibrarya", "loadlibraryw", "getprocaddress",
}


def detect_extension_mismatch(file_path: str, data: bytes, lang: str = "tr") -> list[dict]:
    """Dosya uzantısı ile gerçek dosya başlığı (magic bytes) arasındaki uyuşmazlığı kontrol eder."""
    ext = file_path.lower().rsplit(".", 1)[-1] if "." in file_path else ""
    if not ext or not data:
        return []

    non_exec_exts = {"txt", "log", "csv", "json", "xml", "md", "jpg", "jpeg", "png", "gif", "bmp", "pdf", "doc", "docx", "xls", "xlsx"}
    non_zip_exts = {"txt", "log", "csv", "json", "xml", "md", "jpg", "jpeg", "png", "gif", "bmp", "pdf", "exe", "dll"}

    samples: list[str] = []
    if ext in non_exec_exts and len(data) >= 2 and data[:2] == b"MZ":
        samples.append(_t(lang, "mismatch_pe", ext=ext))
    if ext in non_zip_exts and len(data) >= 4 and data[:4] == b"PK\x03\x04":
        samples.append(_t(lang, "mismatch_zip", ext=ext))
    if ext in non_exec_exts and len(data) >= 4 and data[:4] == b"\x7fELF":
        samples.append(_t(lang, "mismatch_elf", ext=ext))

    if not samples:
        return []

    return [{
        "category": "Dosya Uzantısı / İçerik Uyuşmazlığı",
        "severity": "YÜKSEK",
        "matches": len(samples),
        "samples": samples,
    }]


def _call_on_ui_thread(parent_window, func, *args, **kwargs):
    """Tkinter diyaloglarını arka plan thread'inden ana thread'e güvenle taşır."""
    if parent_window is None:
        return func(*args, **kwargs)
    if threading.current_thread() is threading.main_thread():
        return func(*args, **kwargs)

    done = threading.Event()
    result_holder = {}

    def runner():
        try:
            result_holder["value"] = func(*args, **kwargs)
        except Exception as exc:
            result_holder["error"] = exc
        finally:
            done.set()

    parent_window.after(0, runner)
    done.wait()
    if "error" in result_holder:
        raise result_holder["error"]
    return result_holder.get("value")


def _arsiv_araci_bul() -> tuple[str, str] | None:
    """Sistemde WinRAR.exe veya 7z.exe CLI aracını arar."""
    aday_winrar = [
        shutil.which("WinRAR"),
        shutil.which("winrar"),
        r"C:\Program Files\WinRAR\WinRAR.exe",
        r"C:\Program Files (x86)\WinRAR\WinRAR.exe",
    ]
    for yol in aday_winrar:
        if yol and os.path.isfile(yol):
            return ("winrar", yol)

    aday_7z = [
        shutil.which("7z"),
        shutil.which("7z.exe"),
        r"C:\Program Files\7-Zip\7z.exe",
        r"C:\Program Files (x86)\7-Zip\7z.exe",
    ]
    for yol in aday_7z:
        if yol and os.path.isfile(yol):
            return ("7z", yol)

    return None


def _tum_dosyalari_topla(klasor: str) -> list[str]:
    çıkanlar: list[str] = []
    for root_dir, _dirs, files in os.walk(klasor):
        for fname in files:
            çıkanlar.append(os.path.join(root_dir, fname))
    return çıkanlar[:100]


def _harici_arac_ile_ac(arac_turu: str, arac_yolu: str, arsiv_yolu: str, hedef_klasor: str, parola: str) -> tuple[bool, str]:
    """WinRAR.exe veya 7z.exe ile şifreli arşivi geçici klasöre açar."""
    os.makedirs(hedef_klasor, exist_ok=True)
    if arac_turu == "winrar":
        cmd = [arac_yolu, "x", "-y", f"-p{parola}", arsiv_yolu, hedef_klasor + os.sep]
    else:
        cmd = [arac_yolu, "x", "-y", f"-p{parola}", f"-o{hedef_klasor}", arsiv_yolu]

    creationflags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        errors="replace",
        timeout=30,
        creationflags=creationflags,
    )
    çıkanlar = _tum_dosyalari_topla(hedef_klasor)
    if proc.returncode == 0 and çıkanlar:
        return True, ""

    detay = (proc.stderr or proc.stdout or "").strip()
    return False, detay or f"Çıkış kodu: {proc.returncode}"


def zip_sifreli_mi(dosya_yolu: str) -> bool:
    """ZIP arşivinin içinde şifreli dosya olup olmadığını kontrol eder."""
    try:
        with zipfile.ZipFile(dosya_yolu, "r") as zf:
            return any(bool(bilgi.flag_bits & 0x1) for bilgi in zf.infolist())
    except (zipfile.BadZipFile, OSError):
        return False


def sifreli_zip_coz(
    dosya_yolu: str,
    ana_pencere=None,
    lang: str = "tr",
) -> tuple[list[str], str | None, str | None, bytes | None]:
    """
    Şifreli ZIP için kullanıcıdan parola ister ve dosyaları geçici klasöre açar.
    Önce WinRAR.exe / 7z.exe (AES + ZipCrypto) dener, olmazsa zipfile yedeğini kullanır.
    Dönüş: (çıkarılan_dosya_yolları, geçici_klasör_yolu, rapor_notu, doğru_parola_bayt)
    """
    gecici_klasor = tempfile.mkdtemp(prefix="staticguard_zip_")
    cikarilan_dosyalar: list[str] = []
    arac = _arsiv_araci_bul()

    while True:
        parola = _call_on_ui_thread(
            ana_pencere,
            simpledialog.askstring,
            _t(lang, "zip_pw_title"),
            _t(lang, "zip_pw_prompt"),
            parent=ana_pencere,
            show="*",
        )

        if parola is None:
            shutil.rmtree(gecici_klasor, ignore_errors=True)
            return [], None, _t(lang, "zip_pw_cancel_note"), None

        if parola.strip() == "":
            _call_on_ui_thread(
                ana_pencere,
                messagebox.showwarning,
                _t(lang, "zip_pw_empty_title"),
                _t(lang, "zip_pw_empty_msg"),
                parent=ana_pencere,
            )
            continue

        if arac is not None:
            arac_turu, arac_yolu = arac
            shutil.rmtree(gecici_klasor, ignore_errors=True)
            gecici_klasor = tempfile.mkdtemp(prefix="staticguard_zip_")

            ok, hata_detay = _harici_arac_ile_ac(arac_turu, arac_yolu, dosya_yolu, gecici_klasor, parola)
            if ok:
                cikarilan_dosyalar = _tum_dosyalari_topla(gecici_klasor)
                return (
                    cikarilan_dosyalar,
                    gecici_klasor,
                    _t(lang, "zip_tool_opened", tool=arac_turu, count=len(cikarilan_dosyalar)),
                    parola.encode("utf-8", errors="ignore"),
                )

            tekrar_dene = _call_on_ui_thread(
                ana_pencere,
                messagebox.askretrycancel,
                _t(lang, "zip_retry_title"),
                _t(lang, "zip_retry_msg", detail=hata_detay),
                parent=ana_pencere,
            )
            if not tekrar_dene:
                shutil.rmtree(gecici_klasor, ignore_errors=True)
                return [], None, _t(lang, "zip_retry_failed_note"), None
            continue

        try:
            parola_bayt = parola.encode("utf-8", errors="ignore")
            cikarilan_dosyalar = []
            with zipfile.ZipFile(dosya_yolu, "r") as zf:
                for bilgi in zf.infolist()[:100]:
                    if bilgi.is_dir():
                        continue
                    hedef_yol = zf.extract(bilgi, path=gecici_klasor, pwd=parola_bayt)
                    cikarilan_dosyalar.append(hedef_yol)

            return (
                cikarilan_dosyalar,
                gecici_klasor,
                _t(lang, "zip_pw_opened", count=len(cikarilan_dosyalar)),
                parola_bayt,
            )

        except RuntimeError as hata:
            tekrar_dene = _call_on_ui_thread(
                ana_pencere,
                messagebox.askretrycancel,
                _t(lang, "zip_wrong_pw_title"),
                _t(lang, "zip_wrong_pw_msg", detail=hata),
                parent=ana_pencere,
            )
            if not tekrar_dene:
                shutil.rmtree(gecici_klasor, ignore_errors=True)
                return [], None, _t(lang, "zip_retry_failed_note"), None

        except (zipfile.BadZipFile, OSError) as hata:
            shutil.rmtree(gecici_klasor, ignore_errors=True)
            return [], None, _t(lang, "zip_corrupt_note", err=hata), None


def sifreleme_uyarisi_olustur(
    dosya_yolu: str,
    entropi: float,
    arsiv_notu: str | None = None,
    lang: str = "tr",
) -> str | None:
    """Şifreli veya açılamayan dosyalar için rapora eklenecek kısa uyarı metni."""
    if arsiv_notu:
        return arsiv_notu

    uzanti = dosya_yolu.lower().rsplit(".", 1)[-1] if "." in dosya_yolu else ""
    ozel_uzantilar = {"bin", "enc", "dat", "rar", "7z"}

    if entropi >= 7.5 and uzanti in ozel_uzantilar:
        return _t(lang, "enc_high_special", entropy=entropi)

    if entropi >= 7.85:
        return _t(lang, "enc_high_general", entropy=entropi)

    return None


def load_saved_api_key() -> str:
    env_key = os.environ.get("VT_API_KEY", "").strip()
    if env_key:
        return env_key
    try:
        if os.path.isfile(CONFIG_PATH):
            with open(CONFIG_PATH, "r", encoding="utf-8") as f:
                data = json.load(f)
                return str(data.get("vt_api_key", "")).strip()
    except Exception:
        pass
    return ""


def save_api_key(api_key: str) -> None:
    try:
        with open(CONFIG_PATH, "w", encoding="utf-8") as f:
            json.dump({"vt_api_key": api_key.strip()}, f, ensure_ascii=False, indent=2)
    except Exception:
        pass


def compute_hashes(data: bytes) -> dict:
    return {
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
    }


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for byte_val in data:
        counts[byte_val] += 1
    total = len(data)
    entropy = 0.0
    for c in counts:
        if c:
            p = c / total
            entropy -= p * math.log2(p)
    return round(entropy, 4)


def extract_searchable_text(data: bytes, max_bytes: int = 12 * 1024 * 1024, lang: str = "tr") -> str:
    """Dosyayı çalıştırmadan ASCII ve UTF-16LE dizeleri çıkarır."""
    sample = data[:max_bytes]
    ascii_chars = []
    ascii_chunks = []
    for b in sample:
        if 32 <= b <= 126 or b in (9, 10, 13):
            ascii_chars.append(chr(b))
        else:
            if len(ascii_chars) >= 5:
                ascii_chunks.append("".join(ascii_chars))
            ascii_chars = []
    if len(ascii_chars) >= 5:
        ascii_chunks.append("".join(ascii_chars))

    utf16_chars = []
    utf16_chunks = []
    limit = len(sample) - (len(sample) % 2)
    for i in range(0, limit, 2):
        lo = sample[i]
        hi = sample[i + 1]
        if hi == 0 and (32 <= lo <= 126 or lo in (9, 10, 13)):
            utf16_chars.append(chr(lo))
        else:
            if len(utf16_chars) >= 5:
                utf16_chunks.append("".join(utf16_chars))
            utf16_chars = []
    if len(utf16_chars) >= 5:
        utf16_chunks.append("".join(utf16_chars))

    combined = "\n".join(ascii_chunks + utf16_chunks)
    if len(data) > max_bytes:
        combined += _t(lang, "sample_limit_note", max_bytes=max_bytes)
    return combined


def scan_patterns(text_blob: str, max_samples: int = 8) -> list:
    findings = []
    for category, severity, pattern in SUSPICIOUS_RULES:
        seen = []
        total_matches = 0
        for m in pattern.finditer(text_blob):
            total_matches += 1
            cleaned = re.sub(r"\s+", " ", m.group(0)).strip()
            if cleaned and cleaned not in seen and len(seen) < max_samples:
                seen.append(cleaned[:180])
        if total_matches > 0:
            findings.append({
                "category": category,
                "severity": severity,
                "matches": total_matches,
                "samples": seen,
            })
    return findings


def rva_to_offset(rva: int, sections: list) -> int | None:
    for sec in sections:
        va = sec["virtual_address"]
        vsize = max(sec["virtual_size"], sec["raw_size"])
        if va <= rva < va + vsize:
            return sec["raw_offset"] + (rva - va)
    return None


def read_cstr(data: bytes, offset: int, max_len: int = 120) -> str:
    if offset < 0 or offset >= len(data):
        return ""
    end = data.find(b"\x00", offset, min(len(data), offset + max_len))
    if end == -1:
        end = min(len(data), offset + max_len)
    try:
        return data[offset:end].decode("ascii", errors="replace").strip()
    except Exception:
        return ""


def parse_pe_info(data: bytes) -> dict:
    """Basit ve güvenli PE32 / PE32+ başlık, bölüm ve import incelemesi."""
    if len(data) < 64 or data[:2] != b"MZ":
        return {"is_pe": False}

    pe_offset = struct.unpack_from("<I", data, 60)[0]
    if pe_offset + 24 > len(data) or data[pe_offset:pe_offset + 4] != b"PE\x00\x00":
        return {"is_pe": False}

    coff_start = pe_offset + 4
    _machine, num_sections, timestamp, _sym_ptr, _num_syms, opt_hdr_size, _chars = struct.unpack_from(
        "<HHIIIHH", data, coff_start
    )

    opt_start = coff_start + 20
    if opt_start + 2 > len(data):
        return {"is_pe": True, "error": "Opsiyonel başlık eksik."}

    magic = struct.unpack_from("<H", data, opt_start)[0]
    if magic == 0x10B:
        arch = "PE32 (x86)"
        dd_offset = opt_start + 96
    elif magic == 0x20B:
        arch = "PE32+ (x64)"
        dd_offset = opt_start + 112
    else:
        return {"is_pe": True, "arch": f"Bilinmeyen (0x{magic:X})", "sections": [], "imports": [], "flagged_imports": [], "rwx_sections": []}

    sec_table_start = opt_start + opt_hdr_size
    sections = []
    rwx_sections = []
    for i in range(min(num_sections, 48)):
        s_off = sec_table_start + i * 40
        if s_off + 40 > len(data):
            break
        raw_name, vsize, va, raw_size, raw_off, _reloc, _linenav, _rel_cnt, _line_cnt, sec_chars = struct.unpack_from(
            "<8sIIIIIIHHI", data, s_off
        )
        name = raw_name.split(b"\x00", 1)[0].decode("ascii", errors="replace") or f".sec{i}"
        sec_bytes = data[raw_off:raw_off + raw_size] if raw_off + raw_size <= len(data) else b""
        sec_entropy = shannon_entropy(sec_bytes)
        is_rwx = bool((sec_chars & 0x20000000) and (sec_chars & 0x80000000))
        if is_rwx:
            rwx_sections.append(name)
        sections.append({
            "name": name,
            "virtual_address": va,
            "virtual_size": vsize,
            "raw_size": raw_size,
            "raw_offset": raw_off,
            "entropy": sec_entropy,
            "characteristics": hex(sec_chars),
            "rwx": is_rwx,
        })

    imports_by_dll = {}
    flagged_imports = []
    if dd_offset + 16 <= len(data):
        import_rva, _import_size = struct.unpack_from("<II", data, dd_offset + 8)
        if import_rva:
            imp_off = rva_to_offset(import_rva, sections)
            if imp_off is not None:
                is_64 = (magic == 0x20B)
                entry_size = 20
                for idx in range(128):
                    e_off = imp_off + idx * entry_size
                    if e_off + entry_size > len(data):
                        break
                    ilt_rva, _ts, _fwd, name_rva, ft_rva = struct.unpack_from("<IIIII", data, e_off)
                    if ilt_rva == 0 and name_rva == 0 and ft_rva == 0:
                        break
                    dll_name_off = rva_to_offset(name_rva, sections)
                    dll_name = read_cstr(data, dll_name_off) if dll_name_off is not None else "unknown.dll"
                    funcs = []
                    thunk_rva = ilt_rva if ilt_rva else ft_rva
                    thunk_off = rva_to_offset(thunk_rva, sections)
                    if thunk_off is not None:
                        step = 8 if is_64 else 4
                        ordinal_flag = (1 << 63) if is_64 else (1 << 31)
                        for t_i in range(256):
                            t_pos = thunk_off + t_i * step
                            if t_pos + step > len(data):
                                break
                            val = struct.unpack_from("<Q" if is_64 else "<I", data, t_pos)[0]
                            if val == 0:
                                break
                            if val & ordinal_flag:
                                func_label = f"Ordinal#{val & 0xFFFF}"
                            else:
                                hint_off = rva_to_offset(val & 0x7FFFFFFF, sections)
                                func_label = read_cstr(data, hint_off + 2) if hint_off is not None else ""
                            if func_label:
                                funcs.append(func_label)
                                if func_label.lower() in INTERESTING_IMPORTS:
                                    flagged_imports.append(f"{dll_name} -> {func_label}")
                    imports_by_dll[dll_name or "unknown.dll"] = funcs[:25]

    try:
        compile_dt = datetime.fromtimestamp(timestamp, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    except Exception:
        compile_dt = str(timestamp)

    return {
        "is_pe": True,
        "arch": arch,
        "compile_time": compile_dt,
        "section_count": len(sections),
        "rwx_sections": rwx_sections,
        "sections": [
            {
                "name": s["name"],
                "raw_size": s["raw_size"],
                "entropy": s["entropy"],
                "characteristics": s["characteristics"],
                "rwx": s["rwx"],
            }
            for s in sections
        ],
        "imports": imports_by_dll,
        "flagged_imports": sorted(set(flagged_imports)),
    }


def inspect_zip_contents(
    file_path: str,
    zip_password: bytes | None = None,
    extracted_scans: list[dict] | None = None,
    lang: str = "tr",
) -> list:
    if not zipfile.is_zipfile(file_path):
        return []
    items = []
    try:
        with zipfile.ZipFile(file_path, "r") as zf:
            for info in zf.infolist()[:100]:
                if info.is_dir():
                    continue
                is_encrypted = bool(info.flag_bits & 0x1)
                if is_encrypted and not zip_password:
                    items.append({
                        "name": info.filename,
                        "size_bytes": info.file_size,
                        "encrypted": True,
                        "note": _t(lang, "zip_unreadable_entry"),
                    })
                    continue
                try:
                    raw = zf.read(info.filename, pwd=zip_password) if is_encrypted else zf.read(info.filename)
                    items.append({
                        "name": info.filename,
                        "size_bytes": info.file_size,
                        "entropy": shannon_entropy(raw),
                        "sha256": hashlib.sha256(raw).hexdigest(),
                        "encrypted": is_encrypted,
                    })
                except RuntimeError:
                    eslesen = next(
                        (s for s in (extracted_scans or []) if os.path.basename(s["name"]) == os.path.basename(info.filename)),
                        None,
                    )
                    if eslesen:
                        items.append({
                            "name": info.filename,
                            "size_bytes": eslesen["size_bytes"],
                            "entropy": eslesen["entropy"],
                            "sha256": eslesen["sha256"],
                            "encrypted": is_encrypted,
                        })
                    else:
                        items.append({
                            "name": info.filename,
                            "size_bytes": info.file_size,
                            "encrypted": True,
                            "error": _t(lang, "zip_open_failed_entry"),
                        })
    except Exception as exc:
        items.append({"error": _t(lang, "zip_archive_read_err", err=exc)})
    return items


def vt_http_request(req: urllib_request.Request, timeout: int = 25) -> tuple[int, dict | str]:
    try:
        with urllib_request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            try:
                return resp.status, json.loads(body)
            except Exception:
                return resp.status, body
    except urllib_error.HTTPError as http_err:
        body = http_err.read().decode("utf-8", errors="replace")
        try:
            return http_err.code, json.loads(body)
        except Exception:
            return http_err.code, body
    except Exception as exc:
        return 0, str(exc)


def check_virustotal(
    file_path: str,
    sha256: str,
    api_key: str,
    upload_if_missing: bool,
    lang: str = "tr",
) -> dict:
    key = api_key.strip()
    if not key:
        return {"status": "skipped", "detail": _t(lang, "vt_no_key")}

    headers = {"x-apikey": key, "Accept": "application/json"}
    req = urllib_request.Request(f"{VT_FILES_ENDPOINT}/{sha256}", headers=headers, method="GET")
    status, payload = vt_http_request(req, timeout=20)

    if status == 200 and isinstance(payload, dict):
        attrs = payload.get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        threat_names = [
            entry.get("value")
            for entry in (attrs.get("popular_threat_classification", {}).get("popular_threat_name") or [])
            if entry.get("value")
        ][:6]
        return {
            "status": "found",
            "malicious": int(stats.get("malicious", 0)),
            "suspicious": int(stats.get("suspicious", 0)),
            "harmless": int(stats.get("harmless", 0)),
            "undetected": int(stats.get("undetected", 0)),
            "meaningful_name": attrs.get("meaningful_name") or "",
            "threat_names": threat_names,
            "gui_link": f"https://www.virustotal.com/gui/file/{sha256}",
        }

    if status == 404:
        result = {"status": "not_found", "detail": _t(lang, "vt_not_found")}
        if upload_if_missing:
            size = os.path.getsize(file_path)
            if size > 32 * 1024 * 1024:
                result["upload"] = {"status": "skipped", "detail": _t(lang, "vt_upload_too_big")}
            else:
                boundary = f"----StaticGuardBoundary{uuid4().hex}"
                filename = os.path.basename(file_path).replace('"', "_")
                with open(file_path, "rb") as f:
                    file_bytes = f.read()
                body = (
                    f"--{boundary}\r\n"
                    f'Content-Disposition: form-data; name="file"; filename="{filename}"\r\n'
                    f"Content-Type: application/octet-stream\r\n\r\n"
                ).encode("utf-8") + file_bytes + f"\r\n--{boundary}--\r\n".encode("utf-8")

                up_req = urllib_request.Request(
                    VT_FILES_ENDPOINT,
                    data=body,
                    headers={
                        "x-apikey": key,
                        "Content-Type": f"multipart/form-data; boundary={boundary}",
                        "Accept": "application/json",
                    },
                    method="POST",
                )
                up_status, up_payload = vt_http_request(up_req, timeout=60)
                if up_status in (200, 201) and isinstance(up_payload, dict):
                    analysis_id = up_payload.get("data", {}).get("id", "")
                    result["upload"] = {
                        "status": "uploaded",
                        "analysis_id": analysis_id,
                        "detail": _t(lang, "vt_uploaded"),
                    }
                else:
                    result["upload"] = {
                        "status": "error",
                        "detail": _t(lang, "vt_upload_err", status=up_status, payload=up_payload),
                    }
        return result

    if status == 401:
        return {"status": "error", "detail": _t(lang, "vt_invalid_key")}
    if status == 429:
        return {"status": "error", "detail": _t(lang, "vt_rate_limit")}
    return {"status": "error", "detail": _t(lang, "vt_query_err", status=status, payload=payload)}


def _calculate_risk(findings: list, entropy: float, pe_info: dict, vt_info: dict) -> tuple[int, str]:
    score = 0
    for item in findings:
        weight = 20 if item["severity"] == "YÜKSEK" else (12 if item["severity"] == "ORTA" else 5)
        score += min(item["matches"] * weight, weight * 2)

    if entropy >= 7.35:
        score += 18
    elif entropy >= 6.8:
        score += 8

    if pe_info.get("is_pe"):
        score += min(len(pe_info.get("flagged_imports", [])) * 4, 20)
        high_ent_secs = [s for s in pe_info.get("sections", []) if s.get("entropy", 0) >= 7.2]
        if high_ent_secs:
            score += 12
        if pe_info.get("rwx_sections"):
            score += 12

    if vt_info.get("status") == "found":
        mal = vt_info.get("malicious", 0)
        sus = vt_info.get("suspicious", 0)
        score += min(mal * 18 + sus * 7, 65)

    score = min(100, score)
    level = "YÜKSEK RİSK" if score >= 65 else ("ORTA RİSK" if score >= 30 else "DÜŞÜK RİSK")
    return score, level


def _merge_findings(base_findings: list, extra_findings: list, source_label: str) -> list:
    merged = [dict(f, samples=list(f.get("samples", []))) for f in base_findings]
    by_cat = {(item["category"], item["severity"]): item for item in merged}

    for ext in extra_findings:
        key = (ext["category"], ext["severity"])
        tagged_samples = [f"[{source_label}] {s}" for s in ext.get("samples", [])]
        if key in by_cat:
            target = by_cat[key]
            target["matches"] += ext["matches"]
            for ts in tagged_samples:
                if ts not in target["samples"] and len(target["samples"]) < 12:
                    target["samples"].append(ts)
        else:
            new_item = {
                "category": ext["category"],
                "severity": ext["severity"],
                "matches": ext["matches"],
                "samples": tagged_samples[:12],
            }
            merged.append(new_item)
            by_cat[key] = new_item
    return merged


def run_static_analysis(
    file_path: str,
    api_key: str,
    upload_if_missing: bool,
    ui_parent=None,
    _is_inner_file: bool = False,
    lang: str = "tr",
) -> dict:
    abs_path = os.path.abspath(file_path)
    st = os.stat(abs_path)
    with open(abs_path, "rb") as f:
        data = f.read()

    hashes = compute_hashes(data)
    entropy = shannon_entropy(data)
    searchable = extract_searchable_text(data, lang=lang)
    findings = scan_patterns(searchable)
    mismatch_findings = detect_extension_mismatch(abs_path, data, lang=lang)
    if mismatch_findings:
        findings = _merge_findings(findings, mismatch_findings, os.path.basename(abs_path))

    pe_info = parse_pe_info(data)
    if pe_info.get("is_pe") and pe_info.get("rwx_sections"):
        rwx_finding = [{
            "category": "Yazılabilir + Çalıştırılabilir (RWX) PE Bölümü",
            "severity": "ORTA",
            "matches": len(pe_info["rwx_sections"]),
            "samples": list(pe_info["rwx_sections"][:8]),
        }]
        findings = _merge_findings(findings, rwx_finding, os.path.basename(abs_path))

    extracted_files: list[str] = []
    temp_dir: str | None = None
    archive_note: str | None = None
    zip_password: bytes | None = None
    inner_scans: list[dict] = []

    try:
        if not _is_inner_file and abs_path.lower().endswith(".zip"):
            if zip_sifreli_mi(abs_path):
                extracted_files, temp_dir, archive_note, zip_password = sifreli_zip_coz(
                    abs_path, ui_parent, lang=lang
                )
            else:
                temp_dir = tempfile.mkdtemp(prefix="staticguard_zip_")
                try:
                    with zipfile.ZipFile(abs_path, "r") as zf:
                        for info in zf.infolist()[:100]:
                            if info.is_dir():
                                continue
                            extracted_files.append(zf.extract(info, path=temp_dir))
                except (zipfile.BadZipFile, OSError) as exc:
                    archive_note = _t(lang, "zip_archive_read_err", err=exc)

            for inner_path in extracted_files:
                if not os.path.isfile(inner_path):
                    continue
                inner_rel = os.path.relpath(inner_path, temp_dir) if temp_dir else os.path.basename(inner_path)
                inner_rep = run_static_analysis(
                    inner_path,
                    api_key="",
                    upload_if_missing=False,
                    ui_parent=ui_parent,
                    _is_inner_file=True,
                    lang=lang,
                )
                inner_rep["file"]["name"] = inner_rel
                inner_scans.append({
                    "name": inner_rel,
                    "size_bytes": inner_rep["file"]["size_bytes"],
                    "entropy": inner_rep["file"]["entropy"],
                    "sha256": inner_rep["file"]["hashes"]["sha256"],
                    "risk": inner_rep["risk"],
                    "finding_count": len(inner_rep["suspicious_findings"]),
                    "is_pe": bool(inner_rep["pe_info"].get("is_pe")),
                })
                findings = _merge_findings(findings, inner_rep["suspicious_findings"], inner_rel)

        zip_items = inspect_zip_contents(abs_path, zip_password=zip_password, extracted_scans=inner_scans, lang=lang)
        vt_info = (
            check_virustotal(abs_path, hashes["sha256"], api_key, upload_if_missing, lang=lang)
            if not _is_inner_file
            else {"status": "skipped", "detail": _t(lang, "inner_vt_skipped")}
        )

        max_inner_entropy = max([s["entropy"] for s in inner_scans], default=0.0)
        score, level = _calculate_risk(findings, max(entropy, max_inner_entropy), pe_info, vt_info)
        encryption_notice = sifreleme_uyarisi_olustur(abs_path, entropy, archive_note, lang=lang)

        return {
            "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
            "execution_mode": "STATIC_ONLY_NO_EXECUTION",
            "file": {
                "name": os.path.basename(abs_path),
                "path": abs_path,
                "size_bytes": st.st_size,
                "entropy": entropy,
                "hashes": hashes,
            },
            "risk": {
                "score": score,
                "level": level,
            },
            "encryption_notice": encryption_notice,
            "virustotal": vt_info,
            "suspicious_findings": findings,
            "pe_info": pe_info,
            "zip_contents": zip_items,
            "inner_archive_scans": inner_scans,
        }
    finally:
        if temp_dir:
            shutil.rmtree(temp_dir, ignore_errors=True)


def format_text_report(report: dict, lang: str = "tr") -> str:
    f = report["file"]
    r = report["risk"]
    vt = report["virustotal"]
    pe = report["pe_info"]
    risk_lbl = _localize_risk_level(r["level"], lang)
    b_unit = _t(lang, "byte_unit")
    lines = [
        f"=== {APP_NAME} — {_t(lang, 'rep_title')} ===",
        f"{_t(lang, 'rep_date'):<13}: {report['generated_at_utc']}",
        f"{_t(lang, 'rep_exec'):<13}: {_t(lang, 'rep_exec_val')}",
        f"{_t(lang, 'rep_fname'):<13}: {f['name']}",
        f"{_t(lang, 'rep_fpath'):<13}: {f['path']}",
        f"{_t(lang, 'rep_size'):<13}: {f['size_bytes']} {b_unit}",
        f"{_t(lang, 'rep_entropy'):<13}: {f['entropy']} / 8.0",
        f"{'MD5':<13}: {f['hashes']['md5']}",
        f"{'SHA-1':<13}: {f['hashes']['sha1']}",
        f"{'SHA-256':<13}: {f['hashes']['sha256']}",
        f"{_t(lang, 'rep_risk'):<13}: {r['score']}/100 ({risk_lbl})",
    ]

    if report.get("encryption_notice"):
        lines.append(f"{_t(lang, 'rep_enc_note'):<13}: {report['encryption_notice']}")

    lines.extend(["", _t(lang, "rep_vt_sec")])
    if vt.get("status") == "found":
        lines.append(
            f"Malicious: {vt['malicious']} | Suspicious: {vt['suspicious']} | "
            f"Harmless: {vt['harmless']} | Undetected: {vt['undetected']}"
        )
        if vt.get("threat_names"):
            lines.append(_t(lang, "rep_vt_threats") + ", ".join(vt["threat_names"]))
        if vt.get("gui_link"):
            lines.append(_t(lang, "rep_vt_link") + vt["gui_link"])
    else:
        lines.append(vt.get("detail", ""))
        if isinstance(vt.get("upload"), dict):
            lines.append(_t(lang, "rep_vt_upload") + vt["upload"].get("detail", ""))

    lines.append("\n" + _t(lang, "rep_find_sec"))
    if not report["suspicious_findings"]:
        lines.append(_t(lang, "rep_no_find"))
    else:
        for item in report["suspicious_findings"]:
            sev_lbl = _localize_severity(item["severity"], lang)
            cat_lbl = _localize_category(item["category"], lang)
            lines.append(f"[{sev_lbl}] {cat_lbl} ({item['matches']} {_t(lang, 'matches_suffix')})")
            for s in item["samples"]:
                lines.append(f"   • {s}")

    if report.get("inner_archive_scans"):
        lines.append("\n" + _t(lang, "rep_inner_sec"))
        for inner in report["inner_archive_scans"]:
            in_risk_lbl = _localize_risk_level(inner["risk"]["level"], lang)
            lines.append(
                f"   - {inner['name']} | {inner['size_bytes']} {b_unit} | {_t(lang, 'entropy_label')}: {inner['entropy']} | "
                f"{_t(lang, 'rep_risk')}: {inner['risk']['score']}/100 ({in_risk_lbl}) | {_t(lang, 'finding_short')}: {inner['finding_count']}"
            )

    if pe.get("is_pe"):
        lines.append("\n" + _t(lang, "rep_pe_sec"))
        lines.append(_t(lang, "rep_pe_meta", arch=pe.get("arch"), ctime=pe.get("compile_time")))
        if pe.get("rwx_sections"):
            lines.append(_t(lang, "rep_pe_rwx"))
            for rwx_s in pe["rwx_sections"]:
                lines.append(f"   ! {rwx_s}")
        if pe.get("flagged_imports"):
            lines.append(_t(lang, "rep_pe_imps"))
            for imp in pe["flagged_imports"][:25]:
                lines.append(f"   ! {imp}")
        if pe.get("sections"):
            lines.append(_t(lang, "rep_pe_secs"))
            for sec in pe["sections"]:
                lines.append(f"   - {sec['name']}: {sec['raw_size']} {b_unit} | {_t(lang, 'entropy_label')}: {sec['entropy']}")

    if report["zip_contents"]:
        lines.append("\n" + _t(lang, "rep_zip_sec"))
        for z in report["zip_contents"]:
            if "error" in z:
                lines.append(z["error"])
            elif z.get("note"):
                lines.append(f"   - {z['name']} ({z['size_bytes']} {b_unit}) -> {z['note']}")
            else:
                lines.append(f"   - {z['name']} ({z['size_bytes']} {b_unit}, {_t(lang, 'entropy_label')}: {z['entropy']})")

    return "\n".join(lines)


def build_html_report(report: dict, lang: str = "tr") -> str:
    esc = html.escape
    f = report["file"]
    r = report["risk"]
    vt = report["virustotal"]
    risk_lbl = _localize_risk_level(r["level"], lang)
    b_unit = _t(lang, "byte_unit")

    notice_html = ""
    if report.get("encryption_notice"):
        notice_html = f"<div class='box'><b>{esc(_t(lang, 'html_enc_box'))}</b> {esc(report['encryption_notice'])}</div>"

    findings_html = ""
    if not report["suspicious_findings"]:
        findings_html = f"<p>{esc(_t(lang, 'html_no_find'))}</p>"
    else:
        for item in report["suspicious_findings"]:
            cat_lbl = _localize_category(item["category"], lang)
            sev_lbl = _localize_severity(item["severity"], lang)
            samples_li = "".join(f"<li><code>{esc(s)}</code></li>" for s in item["samples"])
            findings_html += (
                f"<div class='box'><h3>{esc(cat_lbl)} "
                f"<span class='badge'>{esc(sev_lbl)} • {item['matches']}</span></h3>"
                f"<ul>{samples_li}</ul></div>"
            )

    vt_html = f"<p>{esc(vt.get('detail', ''))}</p>"
    if vt.get("status") == "found":
        vt_html = (
            f"<p><b>Malicious:</b> {vt['malicious']} | <b>Suspicious:</b> {vt['suspicious']} | "
            f"<b>Harmless:</b> {vt['harmless']} | <b>Undetected:</b> {vt['undetected']}</p>"
        )
        if vt.get("threat_names"):
            vt_html += f"<p><b>{esc(_t(lang, 'html_vt_threats'))}</b> {esc(', '.join(vt['threat_names']))}</p>"

    return f"""<!DOCTYPE html>
<html lang="{esc(lang)}">
<head>
  <meta charset="UTF-8" />
  <title>{esc(APP_NAME)} — {esc(_t(lang, 'rep_title'))}</title>
  <style>
    body {{ font-family: Segoe UI, Arial, sans-serif; background: #101412; color: #ece7dc; padding: 28px; line-height: 1.6; }}
    .wrap {{ max-width: 900px; margin: 0 auto; background: #171d1a; border: 1px solid #2b3630; border-radius: 10px; padding: 24px; }}
    h1, h2, h3 {{ color: #e2b866; margin-top: 0; }}
    .meta {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 10px; margin: 16px 0; }}
    .card {{ background: #111613; padding: 12px 14px; border-radius: 8px; border: 1px solid #252f29; word-break: break-all; }}
    .box {{ background: #121714; border-left: 3px solid #e2b866; padding: 12px 14px; margin-bottom: 12px; border-radius: 6px; }}
    .badge {{ font-size: 12px; background: #262f2a; padding: 2px 8px; border-radius: 999px; margin-left: 6px; }}
    code {{ color: #a7e3b8; }}
  </style>
</head>
<body>
  <div class="wrap">
    <h1>{esc(APP_NAME)} — {esc(_t(lang, 'rep_title'))}</h1>
    <p><b>{esc(_t(lang, 'html_mode_lbl'))}</b> {esc(_t(lang, 'html_mode_val'))} • <b>{esc(_t(lang, 'html_date_lbl'))}</b> {esc(report['generated_at_utc'])}</p>
    {notice_html}
    <div class="meta">
      <div class="card"><b>{esc(_t(lang, 'html_file_card'))}</b><br>{esc(f['name'])}</div>
      <div class="card"><b>{esc(_t(lang, 'html_risk_card'))}</b><br>{r['score']}/100 ({esc(risk_lbl)})</div>
      <div class="card"><b>{esc(_t(lang, 'html_size_ent_card'))}</b><br>{f['size_bytes']} {esc(b_unit)} / {f['entropy']}</div>
      <div class="card"><b>SHA-256:</b><br>{esc(f['hashes']['sha256'])}</div>
    </div>
    <h2>VirusTotal</h2>
    <div class="box">{vt_html}</div>
    <h2>{esc(_t(lang, 'html_findings_h2'))}</h2>
    {findings_html}
  </div>
</body>
</html>"""


class StaticGuardGUI:
    DARK_BG = "#0A1220"
    TEXT_FG = "#E2E8F0"
    HEADER_FG = "#38BDF8"
    HIGH_FG = "#F87171"
    MED_FG = "#FACC15"
    LOW_FG = "#4ADE80"
    SAMPLE_FG = "#CBD5E1"
    JSON_KEY_FG = "#7DD3FC"
    JSON_STR_FG = "#86EFAC"
    JSON_NUM_FG = "#FBBF24"

    def __init__(self, root: tk.Tk):
        self.root = root
        self.lang = "tr"
        self.lang_choice_var = tk.StringVar(value="Türkçe (TR)")
        self.current_report = None
        self._status_state = "ready"
        self._last_error_msg = ""

        self._build_ui()
        self.apply_language("tr", refresh_report=False)

    def _style_console_widget(self, widget: scrolledtext.ScrolledText, font_tuple: tuple[str, int], is_json: bool = False):
        widget.configure(
            bg=self.DARK_BG,
            fg=self.TEXT_FG,
            insertbackground="#38BDF8",
            selectbackground="#1E3A5F",
            selectforeground="#FFFFFF",
            relief="flat",
            highlightthickness=1,
            highlightbackground="#1E293B",
            highlightcolor="#38BDF8",
            padx=12,
            pady=10,
            font=font_tuple,
        )
        widget.tag_configure("header", foreground=self.HEADER_FG, font=(font_tuple[0], font_tuple[1], "bold"))
        widget.tag_configure("high", foreground=self.HIGH_FG, font=(font_tuple[0], font_tuple[1], "bold"))
        widget.tag_configure("med", foreground=self.MED_FG, font=(font_tuple[0], font_tuple[1], "bold"))
        widget.tag_configure("low", foreground=self.LOW_FG, font=(font_tuple[0], font_tuple[1], "bold"))
        widget.tag_configure("sample", foreground=self.SAMPLE_FG)
        widget.tag_configure("normal", foreground=self.TEXT_FG)

        if is_json:
            widget.tag_configure("json_key", foreground=self.JSON_KEY_FG)
            widget.tag_configure("json_str", foreground=self.JSON_STR_FG)
            widget.tag_configure("json_num", foreground=self.JSON_NUM_FG)

    def _classify_line_tag(self, line: str) -> str:
        stripped = line.lstrip()
        if stripped.startswith(("===", "---")):
            return "header"
        if any(token in line for token in ("[YÜKSEK]", "[HIGH]", "YÜKSEK RİSK", "HIGH RISK", "Malicious:")):
            return "high"
        if any(token in line for token in ("[ORTA]", "[MEDIUM]", "ORTA RİSK", "MEDIUM RISK", "Suspicious:", "Uyarı:", "Warning:")):
            return "med"
        if any(token in line for token in ("[DÜŞÜK]", "[LOW]", "DÜŞÜK RİSK", "LOW RISK", "Harmless:", "bulunamadı", "yakalanmadı", "not found", "No notable")):
            return "low"
        if stripped.startswith(("•", "!", "   •", "   !")):
            return "sample"
        return "normal"

    def _insert_styled_lines(self, widget: scrolledtext.ScrolledText, content: str):
        widget.config(state="normal")
        widget.delete("1.0", "end")
        for line in content.splitlines(keepends=True):
            tag = self._classify_line_tag(line.rstrip("\r\n"))
            widget.insert("end", line, tag)
        widget.config(state="normal")

    def _insert_styled_json(self, widget: scrolledtext.ScrolledText, json_text: str):
        widget.config(state="normal")
        widget.delete("1.0", "end")
        token_re = re.compile(r'("(?:\\.|[^"\\])*")(\s*:)?|(-?\b\d+(?:\.\d+)?\b)')
        for line in json_text.splitlines(keepends=True):
            pos = 0
            for m in token_re.finditer(line):
                if m.start() > pos:
                    widget.insert("end", line[pos:m.start()], "normal")
                if m.group(1) is not None:
                    if m.group(2) is not None:
                        widget.insert("end", m.group(1), "json_key")
                        widget.insert("end", m.group(2), "normal")
                    else:
                        val_text = m.group(1)
                        val_tag = "json_str"
                        if any(k in val_text for k in ("YÜKSEK RİSK", "HIGH RISK")) or val_text.strip('"') in ("YÜKSEK", "HIGH"):
                            val_tag = "high"
                        elif any(k in val_text for k in ("ORTA RİSK", "MEDIUM RISK")) or val_text.strip('"') in ("ORTA", "MEDIUM"):
                            val_tag = "med"
                        elif any(k in val_text for k in ("DÜŞÜK RİSK", "LOW RISK")) or val_text.strip('"') in ("DÜŞÜK", "LOW"):
                            val_tag = "low"
                        widget.insert("end", val_text, val_tag)
                elif m.group(3) is not None:
                    widget.insert("end", m.group(3), "json_num")
                pos = m.end()
            if pos < len(line):
                widget.insert("end", line[pos:], "normal")
        widget.config(state="normal")

    def _build_ui(self):
        pad = {"padx": 12, "pady": 6}

        self.top_frame = ttk.LabelFrame(self.root, text="")
        self.top_frame.pack(fill="x", padx=12, pady=(12, 6))

        self.file_lbl = ttk.Label(self.top_frame, text="")
        self.file_lbl.grid(row=0, column=0, sticky="w", **pad)
        self.file_var = tk.StringVar()
        ttk.Entry(self.top_frame, textvariable=self.file_var, width=68).grid(row=0, column=1, sticky="ew", **pad)
        self.browse_btn = ttk.Button(self.top_frame, text="", command=self.choose_file)
        self.browse_btn.grid(row=0, column=2, **pad)

        self.api_lbl = ttk.Label(self.top_frame, text="")
        self.api_lbl.grid(row=1, column=0, sticky="w", **pad)
        self.api_var = tk.StringVar(value=load_saved_api_key())
        ttk.Entry(self.top_frame, textvariable=self.api_var, show="*", width=68).grid(row=1, column=1, sticky="ew", **pad)
        self.save_key_btn = ttk.Button(self.top_frame, text="", command=self.save_key_action)
        self.save_key_btn.grid(row=1, column=2, **pad)

        opt_frame = ttk.Frame(self.top_frame)
        opt_frame.grid(row=2, column=0, columnspan=3, sticky="ew", padx=12, pady=(2, 8))

        self.upload_var = tk.BooleanVar(value=False)
        self.upload_chk = ttk.Checkbutton(opt_frame, text="", variable=self.upload_var)
        self.upload_chk.pack(side="left")

        self.lang_lbl = ttk.Label(opt_frame, text="")
        self.lang_lbl.pack(side="left", padx=(14, 4))

        self.lang_combo = ttk.Combobox(
            opt_frame,
            textvariable=self.lang_choice_var,
            values=["Türkçe (TR)", "English (EN)"],
            state="readonly",
            width=13,
        )
        self.lang_combo.pack(side="left")
        self.lang_combo.bind("<<ComboboxSelected>>", self._on_lang_selected)

        self.scan_btn = ttk.Button(opt_frame, text="", command=self.start_scan)
        self.scan_btn.pack(side="right", padx=(6, 0))

        self.html_btn = ttk.Button(opt_frame, text="", command=self.export_html)
        self.html_btn.pack(side="right", padx=(6, 0))

        self.json_btn = ttk.Button(opt_frame, text="", command=self.export_json)
        self.json_btn.pack(side="right")

        self.top_frame.columnconfigure(1, weight=1)

        self.status_var = tk.StringVar(value="")
        self.status_lbl = ttk.Label(self.root, textvariable=self.status_var, foreground="#2b5b84")
        self.status_lbl.pack(fill="x", padx=14, pady=(2, 4))

        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill="both", expand=True, padx=12, pady=(0, 12))

        self.summary_txt = scrolledtext.ScrolledText(self.notebook, wrap="word")
        self.findings_txt = scrolledtext.ScrolledText(self.notebook, wrap="word")
        self.pe_txt = scrolledtext.ScrolledText(self.notebook, wrap="word")
        self.json_txt = scrolledtext.ScrolledText(self.notebook, wrap="word")

        self._style_console_widget(self.summary_txt, ("Consolas", 10), is_json=False)
        self._style_console_widget(self.findings_txt, ("Consolas", 10), is_json=False)
        self._style_console_widget(self.pe_txt, ("Consolas", 10), is_json=False)
        self._style_console_widget(self.json_txt, ("Consolas", 9), is_json=True)

        self.notebook.add(self.summary_txt, text="")
        self.notebook.add(self.findings_txt, text="")
        self.notebook.add(self.pe_txt, text="")
        self.notebook.add(self.json_txt, text="")

    def _on_lang_selected(self, _event=None):
        chosen = self.lang_choice_var.get()
        new_lang = "en" if "EN" in chosen else "tr"
        self.apply_language(new_lang, refresh_report=True)

    def apply_language(self, lang: str, refresh_report: bool = True):
        self.lang = lang if lang in I18N else "tr"
        self.root.title(_t(self.lang, "app_title"))
        self.top_frame.config(text=_t(self.lang, "top_frame"))
        self.file_lbl.config(text=_t(self.lang, "file_path"))
        self.browse_btn.config(text=_t(self.lang, "browse"))
        self.api_lbl.config(text=_t(self.lang, "vt_api_key"))
        self.save_key_btn.config(text=_t(self.lang, "save_key"))
        self.upload_chk.config(text=_t(self.lang, "upload_if_missing"))
        self.lang_lbl.config(text=_t(self.lang, "lang_label"))
        self.scan_btn.config(text=_t(self.lang, "analyze_btn"))
        self.html_btn.config(text=_t(self.lang, "save_html"))
        self.json_btn.config(text=_t(self.lang, "save_json"))

        self.notebook.tab(0, text=_t(self.lang, "tab_summary"))
        self.notebook.tab(1, text=_t(self.lang, "tab_findings"))
        self.notebook.tab(2, text=_t(self.lang, "tab_pe"))
        self.notebook.tab(3, text=_t(self.lang, "tab_json"))

        if self._status_state == "ready":
            self.status_lbl.configure(foreground="#2b5b84")
            self.status_var.set(_t(self.lang, "status_ready"))
        elif self._status_state == "scanning":
            self.status_lbl.configure(foreground="#2b5b84")
            self.status_var.set(_t(self.lang, "status_scanning"))
        elif self._status_state == "error":
            self.status_lbl.configure(foreground="#dc2626")
            self.status_var.set(_t(self.lang, "status_error"))

        if refresh_report and self.current_report is not None:
            self.display_report(self.current_report)

    def choose_file(self):
        selected = filedialog.askopenfilename(title=_t(self.lang, "choose_file_title"))
        if selected:
            self.file_var.set(selected)

    def save_key_action(self):
        save_api_key(self.api_var.get())
        messagebox.showinfo(_t(self.lang, "app_title"), _t(self.lang, "key_saved"))

    def start_scan(self):
        target = self.file_var.get().strip().strip('"')
        if not target or not os.path.isfile(target):
            messagebox.showwarning(_t(self.lang, "app_title"), _t(self.lang, "warn_no_file"))
            return

        self.scan_btn.config(state="disabled")
        self._status_state = "scanning"
        self.status_lbl.configure(foreground="#2b5b84")
        self.status_var.set(_t(self.lang, "status_scanning"))
        api_key = self.api_var.get().strip()
        upload_missing = self.upload_var.get()
        current_lang = self.lang

        def worker():
            try:
                report = run_static_analysis(target, api_key, upload_missing, ui_parent=self.root, lang=current_lang)
                self.root.after(0, lambda: self.display_report(report))
            except Exception as exc:
                self.root.after(0, lambda: self.on_scan_error(str(exc)))

        threading.Thread(target=worker, daemon=True).start()

    def on_scan_error(self, message: str):
        self.scan_btn.config(state="normal")
        self._status_state = "error"
        self._last_error_msg = message
        self.status_lbl.configure(foreground="#dc2626")
        self.status_var.set(_t(self.lang, "status_error"))
        messagebox.showerror(_t(self.lang, "app_title"), f"{_t(self.lang, 'error_prefix')}:\n{message}")

    def _set_text(self, widget: scrolledtext.ScrolledText, content: str):
        if widget is self.json_txt:
            self._insert_styled_json(widget, content)
        else:
            self._insert_styled_lines(widget, content)

    def display_report(self, report: dict):
        self.current_report = report
        self.scan_btn.config(state="normal")
        self._status_state = "done"
        raw_risk_level = report["risk"]["level"]
        localized_risk_level = _localize_risk_level(raw_risk_level, self.lang)
        if "YÜKSEK" in raw_risk_level or "HIGH" in raw_risk_level:
            self.status_lbl.configure(foreground="#dc2626")
        elif "ORTA" in raw_risk_level or "MEDIUM" in raw_risk_level:
            self.status_lbl.configure(foreground="#d97706")
        else:
            self.status_lbl.configure(foreground="#16a34a")
        self.status_var.set(
            _t(
                self.lang,
                "status_done",
                name=report["file"]["name"],
                score=report["risk"]["score"],
                level=localized_risk_level,
            )
        )

        self._set_text(self.summary_txt, format_text_report(report, lang=self.lang))

        if not report["suspicious_findings"]:
            self._set_text(self.findings_txt, _t(self.lang, "no_findings_tab"))
        else:
            f_lines = []
            for item in report["suspicious_findings"]:
                sev_lbl = _localize_severity(item["severity"], self.lang)
                cat_lbl = _localize_category(item["category"], self.lang)
                f_lines.append(f"[{sev_lbl}] {cat_lbl} ({item['matches']} {_t(self.lang, 'matches_suffix')})")
                for s in item["samples"]:
                    f_lines.append(f"   • {s}")
                f_lines.append("")
            self._set_text(self.findings_txt, "\n".join(f_lines))

        pe = report["pe_info"]
        pe_lines = []
        b_unit = _t(self.lang, "byte_unit")
        if pe.get("is_pe"):
            pe_lines.append(
                f"{_t(self.lang, 'pe_label')}: {_t(self.lang, 'yes')} | "
                f"{_t(self.lang, 'arch_label')}: {pe.get('arch')} | "
                f"{_t(self.lang, 'compile_label')}: {pe.get('compile_time')}"
            )
            if pe.get("rwx_sections"):
                pe_lines.append(_t(self.lang, "rwx_sections_title"))
                for rwx_s in pe["rwx_sections"]:
                    pe_lines.append(f"   - {rwx_s}")
            pe_lines.append(_t(self.lang, "flagged_imports_title"))
            for imp in pe.get("flagged_imports", []) or [_t(self.lang, "none")]:
                pe_lines.append(f"   - {imp}")
            pe_lines.append("\n" + _t(self.lang, "sections_title"))
            for sec in pe.get("sections", []):
                pe_lines.append(
                    f"   - {sec['name']} | {_t(self.lang, 'size_label')}: {sec['raw_size']} | "
                    f"{_t(self.lang, 'entropy_label')}: {sec['entropy']} | "
                    f"{_t(self.lang, 'flags_label')}: {sec['characteristics']}"
                )
        else:
            pe_lines.append(_t(self.lang, "not_pe"))

        if report.get("inner_archive_scans"):
            pe_lines.append("\n" + _t(self.lang, "inner_scans_title"))
            for inner in report["inner_archive_scans"]:
                in_risk_lbl = _localize_risk_level(inner["risk"]["level"], self.lang)
                pe_lines.append(
                    f"   - {inner['name']} ({inner['size_bytes']} {b_unit}, {_t(self.lang, 'entropy_label')}: {inner['entropy']}) -> "
                    f"{inner['risk']['score']}/100 ({in_risk_lbl}), {_t(self.lang, 'finding_short')}: {inner['finding_count']}"
                )

        if report["zip_contents"]:
            pe_lines.append("\n" + _t(self.lang, "zip_contents_title"))
            for z in report["zip_contents"]:
                if "error" in z:
                    pe_lines.append(f"   ! {z['error']}")
                elif z.get("note"):
                    pe_lines.append(f"   - {z['name']} ({z['size_bytes']} {b_unit}) -> {z['note']}")
                else:
                    pe_lines.append(f"   - {z['name']} ({z['size_bytes']} {b_unit}, {_t(self.lang, 'entropy_label')}: {z['entropy']})")

        self._set_text(self.pe_txt, "\n".join(pe_lines))
        self._set_text(self.json_txt, json.dumps(report, ensure_ascii=False, indent=2))

    def export_html(self):
        if not self.current_report:
            messagebox.showinfo(_t(self.lang, "app_title"), _t(self.lang, "info_first_analyze"))
            return
        out_path = filedialog.asksaveasfilename(
            title=_t(self.lang, "save_html_title"),
            defaultextension=".html",
            initialfile="static_guard_rapor.html",
            filetypes=[(_t(self.lang, "html_filetype"), "*.html")],
        )
        if out_path:
            with open(out_path, "w", encoding="utf-8") as f:
                f.write(build_html_report(self.current_report, lang=self.lang))
            messagebox.showinfo(_t(self.lang, "app_title"), _t(self.lang, "html_saved", path=out_path))

    def export_json(self):
        if not self.current_report:
            messagebox.showinfo(_t(self.lang, "app_title"), _t(self.lang, "info_first_analyze"))
            return
        out_path = filedialog.asksaveasfilename(
            title=_t(self.lang, "save_json_title"),
            defaultextension=".json",
            initialfile="static_guard_rapor.json",
            filetypes=[(_t(self.lang, "json_filetype"), "*.json")],
        )
        if out_path:
            with open(out_path, "w", encoding="utf-8") as f:
                json.dump(self.current_report, f, ensure_ascii=False, indent=2)
            messagebox.showinfo(_t(self.lang, "app_title"), _t(self.lang, "json_saved", path=out_path))


def main():
    root = tk.Tk()
    StaticGuardGUI(root)
    root.mainloop()


if __name__ == "__main__":
    main()