# StaticGuard

**StaticGuard** is a desktop analysis tool that statically inspects suspicious files or archives **without executing them**, presenting technical findings and a risk score in a structured decision-support report. It provides Turkish (`TR`) and English (`EN`) interface support and delivers preliminary assessments by analyzing single files, both unencrypted and password-protected `.zip` archives, and Windows PE (`MZ` / `PE\x00\x00`) structures.

---

## 1. Purpose of the Tool and What It Is Used For

The core purpose of StaticGuard is to inspect **static indicators, header structure, potential behavior/persistence patterns, and hash reputation** before running an unknown or untrusted file directly and exposing the system to risk.

Users can use StaticGuard for:
- **Preliminary triage and decision support:** Seeing at a glance which high-risk technical traits a downloaded binary, script, or archive exhibits.
- **Archive inspection:** Scanning files inside unencrypted or encrypted `.zip` packages within a temporary workspace to surface hidden or suspicious contents.
- **Extension and header verification:** Catching mismatches between a file's extension and its actual header (`magic bytes`).
- **PE and code/text inspection:** Consolidating section structure, `RWX` permissions, entropy, suspicious API imports, and text/command patterns for Windows executables in a single view.
- **Reporting and sharing:** Reviewing analysis results across in-app tabs and exporting them in `HTML` or `JSON` format.

---

## 2. Limitations of the Tool (What It Does Not Do and Does Not Guarantee)

To remain a reliable and realistic security tool, StaticGuard's boundaries are explicit:

- **Not a definitive antivirus or EDR:** StaticGuard does not issue absolute verdicts such as "this file is 100% clean" or "this file is definitely malicious." Static findings and scores serve as **decision support**.
- **No dynamic (runtime) analysis:** Because the file is not executed, runtime-decrypted memory payloads, dynamically established network connections, or trigger-based behaviors are not directly observed.
- **Heavy obfuscation and packers can weaken signals:** Samples using strong packing, encryption, or evasion techniques may partially hide plaintext patterns or standard import tables; in such cases, entropy, section attributes, and VirusTotal data become critical.
- **May produce higher scores on legitimate tools:** Administrative tools, system utilities, developer tools, or security/automation scripts can also contain `CreateProcess`, network access, registry, or command-line patterns, occasionally resulting in medium or high scores (**false positive** risk).
- **May produce lower scores on novel/unknown samples:** Previously unseen samples or samples with minimal static footprint may not trigger static rules (**false negative** risk).

---

## 3. Features and How They Work

### A. File and Archive Analysis (Single File & Encrypted/Unencrypted ZIP)
- **Purpose:** Statically reads the selected file; for `.zip` archives, also scans inner files to expose findings tucked inside an archive.
- **How it works:** Runs header, entropy, structural, and rule analysis on single files. For `.zip` files—both unencrypted and password-protected archives—it handles inner entries within a safe temporary directory, passes each file through static rules, and correlates findings in the report.

### B. File Extension / Content Mismatch (`Magic Bytes`)
- **Purpose:** Detects whether a different file type is actually disguised behind a file extension (for example `.txt`, `.jpg`, `.pdf`, or another non-executable/mismatched extension).
- **How it works:** Reads the leading bytes (`MZ`, `PK\x03\x04`, `\x7fELF`, etc.) and checks whether the file extension conflicts with the expected format—for instance, flagging a mismatch when a non-executable extension carries an `MZ` header.

### C. Windows PE Structure, Section Entropy, and `RWX` Analysis
- **Purpose:** Uncovers potential manipulation, packing, or dangerous memory permissions inside Windows executable (`PE`) structures.
- **How it works:** Parses `MZ` and `PE\x00\x00` headers to extract core details such as architecture and compile timestamp; calculates section sizes and **Shannon entropy** (high entropy can indicate compressed, encrypted, or packed regions); and flags sections that are both writable and executable (**`RWX`**).

### D. Suspicious Behavior, Command, and Pattern Detection (`SUSPICIOUS_RULES`)
- **Purpose:** Scans for indicators of persistence, stealth, remote download, memory/process access, and encoding techniques commonly seen in malware.
- **How it works:** Searches file contents and parseable text/import data for scheduled tasks (`schtasks`), startup/registry persistence (`CurrentVersion\Run`, `reg add`), hidden or encoded command lines (`powershell -enc`, `-w hidden`), shell commands, memory/injection APIs (`VirtualAlloc`, `WriteProcessMemory`, `CreateRemoteThread`), network/download calls, dynamic loading (`LoadLibraryA`, `GetProcAddress`), Base64/encoded blocks, and direct IP addresses or target path patterns such as `%TEMP%` or `%APPDATA%`.

### E. Hash Calculation and VirusTotal Integration
- **Purpose:** Computes a cryptographic fingerprint of the file and brings community/engine detection history into the same view when available.
- **How it works:** Calculates the `SHA-256` digest of the file; if a VirusTotal API key is provided by the user, queries that hash and appends detection counts and related summary details to the report.

### F. Bilingual Interface (`TR` / `EN`) and Report Tabs
- **Purpose:** Lets you switch UI strings and report labels between Turkish and English, inspect findings by layer, and export results.
- **How it works:** Updates UI and report headings through the central `I18N` layer; displays results across **Suspicious Code & Scheduled Tasks**, **PE / Archive Details**, **Summary & VirusTotal**, and **Raw JSON Report** tabs; and generates `HTML` and `JSON` exports.

---

## 4. How to Read the Scoring System

StaticGuard calculates a **risk score** based on the severity and count of findings, structural/entropy signals, and additional context (when present). Treat this score not as a standalone "certainty percentage of malice," but as an indicator of **investigation priority and signal density**:

- **Low Score / Low Risk:** Indicates no prominent high-risk patterns, `RWX` sections, or critical mismatches were detected. You should still verify the file's source and perform VirusTotal or isolated checks when in doubt.
- **Medium Score / Medium Risk:** Indicates that notable patterns, elevated entropy, an encrypted/nested archive, or isolated suspicious signals appear together. Always examine what the file does, who produced it, and the context in which it arrived.
- **High Score / High Risk:** Indicates that multiple critical signals have accumulated (such as an extension-header mismatch, `RWX` section, high entropy, risky API imports, persistence/hidden command patterns, or VirusTotal detections). Do **not** execute such files directly; evaluate them thoroughly in an isolated environment.

**Reading rule:** Always interpret the score alongside **which specific findings drove it up**. For example, a score raised by a single legitimate administrative command should not be weighed the same way as a combination of an `MZ` mismatch, an `RWX` section, and injection or download patterns.

---

## 5. Installation and Usage

### Running from Source
```bash
git clone <REPO_URL>
cd <PROJECT_FOLDER>
python static_guard.py

Building a Standalone .exe (PyInstaller)
To build a standalone executable from the latest code inside the project directory:

Bash
python -m py_compile static_guard.py
pyinstaller --clean --noconfirm --onefile --windowed --name StaticGuard static_guard

```

Basic Usage Workflow
Open the application and select TR or EN from the top menu.

Enter a VirusTotal API key if desired.

Click Select File and choose the target file or .zip archive.

Click Analyze Without Running.

Review the findings across the tabs and save the report as HTML or JSON if needed.

6. How to Resolve Windows Defender / SmartScreen Warnings
Self-built .exe files or newly released standalone executables may be blocked or quarantined by Windows Defender or Microsoft Defender SmartScreen with a "Windows protected your PC" prompt or an unknown/unwanted file warning because they do not carry a commercial code-signing certificate and have not yet established broad reputation.

When using your own build or a release you trust, you can follow these steps:

Proceeding past a SmartScreen prompt (only for your own trusted build):

When the "Windows protected your PC" dialog appears, click More info.

If you are sure of the file's origin, select Run anyway.

Restoring a quarantined file and adding an exclusion:

Open Windows Security → Virus & threat protection → Protection history.

Select the blocked or quarantined StaticGuard.exe entry and choose Actions → Restore or Allow.

You can add your development/test directory (such as the project or dist folder) under Virus & threat protection settings → Exclusions → Add an exclusion → Folder (avoid broad exclusions on general system folders).

Unblocking downloaded files (Unblock):

For .exe or .zip files obtained from external sources, Windows may mark the file as coming from another computer. Right-click the file → Properties → check Unblock at the bottom and click Apply.

Security note: Apply these steps only to a StaticGuard build you compiled yourself or whose source you have strictly verified; do not create Defender exclusions for suspicious files under analysis, and never run them on your host system.

7. Safe Testing and Contribution Note
When working with suspicious samples or malware analysis scenarios, always operate inside an isolated virtual machine (VM) and without executing the files.

Feel free to open an issue or submit a pull request for bug reports, new detection rules, or improvement ideas.
