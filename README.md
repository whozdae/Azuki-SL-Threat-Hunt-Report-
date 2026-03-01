# Threat Hunt Report: AZUKI-SL Compromise

## Overview
This report documents the investigation of the `azuki-sl` compromise, detailing the timeline, investigative thought process, and KQL queries used to uncover the attacker's Tactics, Techniques, and Procedures (TTPs).

---

## Phase 1: Initial Access & Execution

### 🚩 Flag 1 & 2: INITIAL ACCESS
* **Objective:** Identify the source IP address of the Remote Access connection and the compromised user account.
* **Context:** Remote Desktop Protocol connections leave network traces that identify the source of unauthorized access. Identifying compromised credentials determines the scope of access.
* **Hunt Strategy:** Query logon events for interactive sessions from external sources during the incident timeframe. Cross-reference the logon event timestamp with the external IP connection.
* **Target Format:** `xxx.xxx.xxx.xxx` (IP) | `firstname.lastname` (User)


---

## Phase 2: Discovery & Defense Evasion

### 🚩 Flag 3: DISCOVERY - Network Reconnaissance
* **Objective:** Identify the command and argument used to enumerate network neighbors.
* **Context:** Attackers enumerate network topology to identify lateral movement opportunities.
* **Hunt Strategy:** Check `DeviceProcessEvents` for network enumeration utilities executed after initial access (e.g., commands revealing MAC/IP addresses).
* **Target Format:** `command argument`

### 🚩 Flag 4: DEFENCE EVASION - Malware Staging Directory
* **Objective:** Identify the PRIMARY staging directory where malware was stored.
* **Context:** Attackers establish staging locations to organize tools and stolen data.
* **Hunt Strategy:** Search for newly created directories in system folders that were hidden from normal view using `mkdir` or `New-Item` followed by `attrib`.
* **Target Format:** `C:\Path\To\Folder`

### 🚩 Flags 5 & 6: DEFENCE EVASION - Windows Defender Exclusions
* **Objective:** Determine the number of file extensions and the specific temporary folder path excluded from Windows Defender.
* **Context:** Attackers add exclusions to prevent scanning of malicious files and directories.
* **Hunt Strategy:** Search `DeviceRegistryEvents` for registry modifications to `Exclusions\Extensions` and `Exclusions\Paths`.
* **Target Format:** `Number` (Extensions) | `C:\Path\To\Folder` (Path)
* **KQL Query:**
    ```kusto
    DeviceRegistryEvents
    | where Timestamp between (datetime(2025-11-19) .. datetime(2025-11-20))
    | where DeviceName == "azuki-sl"
    | project TimeGenerated, DeviceName, InitiatingProcessAccountName, RegistryValueName, RegistryKey
    | distinct RegistryValueName
    ```

### 🚩 Flag 7: DEFENCE EVASION - Download Utility Abuse
* **Objective:** Identify the Windows-native binary the attacker abused to download files.
* **Context:** Legitimate system utilities (Living Off The Land Binaries) are weaponized to download malware while evading detection.
* **Hunt Strategy:** Search `DeviceProcessEvents` for processes with command lines containing URLs and output file paths.
* **Target Format:** `executable.exe`

---

## Phase 3: Persistence & Command and Control (C2)

### 🚩 Flags 8 & 9: PERSISTENCE - Scheduled Tasks
* **Objective:** Identify the name of the scheduled task created for persistence and its executable target path.
* **Context:** Scheduled tasks provide reliable persistence across system reboots.
* **Hunt Strategy:** Look for `schtasks.exe` with the `/create` parameter in `DeviceProcessEvents`. Extract the `/tr` parameter value for the executable path.
* **Target Format:** `Task Name` | `C:\Path\To\executable.exe`

### 🚩 Flags 10 & 11: COMMAND & CONTROL
* **Objective:** Identify the IP address and destination port of the C2 server.
* **Context:** C2 infrastructure allows remote control. Identifying it enables network blocking.
* **Hunt Strategy:** Use `DeviceNetworkEvents` to analyze outbound connections initiated by the suspicious executable (staged in `c:\programdata\windowscache\svchost.exe`).
* **Target Format:** `xxx.xxx.xxx.xxx` (IP) | `XXXX` (Port)
* **KQL Query:**
    ```kusto
    DeviceNetworkEvents
    | where Timestamp between (datetime(2025-11-19) .. datetime(2025-11-20))
    | where DeviceName == "azuki-sl"
    | where InitiatingProcessFolderPath == "c:\\programdata\\windowscache\\svchost.exe"
    | project TimeGenerated, ActionType, DeviceName, InitiatingProcessFolderPath, RemoteIP, LocalIP, RemotePort
    ```

---

## Phase 4: Credential Access, Collection & Exfiltration

### 🚩 Flags 12 & 13: CREDENTIAL ACCESS
* **Objective:** Identify the filename of the credential dumping tool and the specific memory extraction module used.
* **Context:** Credential dumping tools (like Mimikatz) extract authentication secrets from system memory.
* **Hunt Strategy:** Search for short filenames created shortly before LSASS memory access events. Examine command line arguments for `module::command` syntax.
* **Target Format:** `filename.exe` | `module::command`
* **KQL Query:**
    ```kusto
    DeviceProcessEvents
    | where Timestamp between (datetime(2025-11-19) .. datetime(2025-11-20))
    | where DeviceName == "azuki-sl"
    | where FileName == "mm.exe"
    ```

### 🚩 Flags 14 & 15: COLLECTION & EXFILTRATION
* **Objective:** Identify the compressed archive filename used for staging and the cloud service used for exfiltration.
* **Context:** Attackers compress stolen data for efficient exfiltration to abused cloud services.
* **Hunt Strategy:** Search `DeviceFileEvents` for ZIP file creation. Analyze outbound HTTPS connections in `DeviceNetworkEvents` following the archive creation.
* **Target Format:** `filename.zip` | `ServiceName`
* **KQL Query:**
    ```kusto
    DeviceFileEvents
    | where Timestamp between (datetime(2025-11-19) .. datetime(2025-11-20))
    | where DeviceName == "azuki-sl"
    | where FileName contains ".zip"
    ```

---

## Phase 5: Anti-Forensics, Impact & Lateral Movement

### 🚩 Flag 16: ANTI-FORENSICS - Log Tampering
* **Objective:** Identify the first Windows event log cleared by the attacker.
* **Context:** Clearing event logs destroys forensic evidence.
* **Hunt Strategy:** Search `DeviceProcessEvents` for `wevtutil.exe` executions near the end of the timeline.
* **Target Format:** `LogName`
* **KQL Query:**
    ```kusto
    DeviceProcessEvents
    | where Timestamp between (datetime(2025-11-19) .. datetime(2025-11-20))
    | where ProcessCommandLine contains "wevtutil.exe"
    | where DeviceName == "azuki-sl"
    ```

### 🚩 Flag 17: IMPACT - Persistence Account
* **Objective:** Identify the backdoor account username created by the attacker.
* **Context:** Hidden administrator accounts provide alternative access.
* **Hunt Strategy:** Search for commands with the `/add` parameter followed by administrator group additions.
* **Target Format:** `username`
* **KQL Query:**
    ```kusto
    DeviceProcessEvents
    | where Timestamp between (datetime(2025-11-19) .. datetime(2025-11-20))
    | where DeviceName == "azuki-sl"
    | where ProcessCommandLine contains "account"
    ```

    ### 🚩 Flag 18: EXECUTION - Malicious Script
* **Objective:** Identify the PowerShell script file used to automate the attack chain.
* **Context:** Attackers often use scripting languages to automate their attack chain. Identifying the initial attack script reveals the entry point.
* **Hunt Strategy:** Search `DeviceFileEvents` for script files created in temporary directories during the initial compromise phase. Look for `.ps1` files executed by the compromised user.
* **Target Format:** `filename.ext`
* **KQL Query:**
    ```kusto
    DeviceProcessEvents
    | where Timestamp between (datetime(2025-11-19) .. datetime(2025-11-20))
    | where DeviceName == "azuki-sl"
    | where ProcessCommandLine endswith ".ps1"
    | project TimeGenerated, AccountName, DeviceName, FileName, ProcessCommandLine, InitiatingProcessCommandLine, ActionType
    ```

### 🚩 Flags 19 & 20: LATERAL MOVEMENT
* **Objective:** Identify the targeted IP address and the remote access tool used for lateral movement.
* **Context:** Built-in remote access tools are preferred for lateral movement to blend with legitimate activity.
* **Hunt Strategy:** Search for remote desktop connection utilities executed near the end of the attack timeline. Extract the target IP from the command line arguments.
* **Target Format:** `xxx.xxx.xxx.xxx` (IP) | `executable.exe` (Tool)
* **KQL Query:**
    ```kusto
    DeviceProcessEvents
    | where Timestamp between (datetime(2025-11-19) .. datetime(2025-11-20))
    | where DeviceName == "azuki-sl"
    | where ProcessCommandLine contains "mstsc"
    | project TimeGenerated, AccountName, DeviceName, FileName, ProcessCommandLine, InitiatingProcessCommandLine, ActionType
    ```
