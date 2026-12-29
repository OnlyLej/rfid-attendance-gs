<div align="center">

<img src="https://raw.githubusercontent.com/OnlyLej/rfid-attendance-portal/main/app/icon.svg" alt="RFID Attendance icon" width="120" />

# 📜 RFID Attendance: Apps Script Backend

### One script. Google Sheets as the database.

![Apps Script](https://img.shields.io/badge/Google-Apps%20Script-4285F4?style=for-the-badge&logo=googleappsscript&logoColor=white)
![Sheets](https://img.shields.io/badge/Database-Google%20Sheets-34A853?style=for-the-badge&logo=googlesheets&logoColor=white)
![Timezone](https://img.shields.io/badge/timezone-Asia%2FManila-0ea5e9?style=for-the-badge)
![Last commit](https://img.shields.io/github/last-commit/OnlyLej/rfid-attendance-gs?style=for-the-badge)

</div>

> [!IMPORTANT]
> **Archived.** This is now combined into [ridap-api](https://github.com/OnlyLej/ridap-api) and is kept for reference.

> [!CAUTION]
> These sheets hold **students' personal data**. Keep them private, and never commit real spreadsheet IDs, API keys or passwords.

## ✨ Features

- API for the portal, the ESP32 and the Messenger bot
- Parent alerts, approved by teachers or admins
- Login lockout (5 failures, 15 minutes), rate limits, salted SHA-256 hashes
- 30-minute app sessions, 2-hour tech admin sessions
- Tech admin panel at the root `/exec` URL
- Permanent data deletion for portal admins

## 🗂️ Sheets

| Tab | Columns, in order |
|---|---|
| `Students` | CardUID, StudentId, Name, Class |
| `Logs` | Timestamp, CardUID, StudentId, Name, Class, Status, DeviceId |
| `Users` | Username, PasswordHash, UserType, FullName, StudentIds, AssignedClasses, AdvisoryClasses |
| `Sessions` | Created by `createSessionsSheet()` |
| `ParentLinks` | Created by `createParentLinksSheet()` |

Create the first three yourself, with a header row. `ParentLinks` lives in the Users spreadsheet.

## 🚀 Setup

1. Set the project time zone to **Asia/Manila**.
2. Put your spreadsheet IDs in the constants at the top.
3. Type an admin password in `setupAdminPassword()`, run it, then restore `CHANGE_ME`.
4. Run `setupDeviceApiKey()`, `createSessionsSheet()` and `createParentLinksSheet()`.
5. Deploy as a Web App: **Execute as Me**, **Access: Anyone**.
6. Open the `/exec` URL, sign in, and set the **Worker URL** and **Bot secret**.

> [!IMPORTANT]
> Any function without a trailing `_` can be called from the served admin page. Keep new internal functions ending in `_`.

## 🔗 API

| Caller | Auth | Actions |
|---|---|---|
| ESP32 | Device API key | `getStudentWhitelist`, `getLatestStatuses`, `markAttendance`, `batchMarkAttendance` |
| Portal | Session token | `getDashboardStats`, `getLogs`, `getStudents`, `getClasses`, `getLiveCounts`, `getParentLinks`, `reviewParentLink`, `portalRoster`, `portalSaveStudent` |
| Portal admin | Session token | `portalGetUsers`, `portalSaveUser`, `portalDeleteUser`, `portalDeleteData`, `portalMarkAttendance` |
| Messenger bot | Bot secret | `bot*` actions |
| Public | None | `authenticateUser`, `getPublicLiveStats`, `logout` |

## 🧩 The Ecosystem

[![Portal](https://img.shields.io/badge/repo-Web_Portal-000000?style=for-the-badge&logo=nextdotjs)](https://github.com/OnlyLej/rfid-attendance-portal)
[![API](https://img.shields.io/badge/repo-API-f38020?style=for-the-badge&logo=cloudflare&logoColor=white)](https://github.com/OnlyLej/ridap-api)
[![PCB](https://img.shields.io/badge/repo-PCB-16a34a?style=for-the-badge&logo=kicad&logoColor=white)](https://github.com/OnlyLej/rfid-attendance-pcb)
[![ESP32](https://img.shields.io/badge/repo-ESP32-e7352c?style=for-the-badge&logo=espressif&logoColor=white)](https://github.com/OnlyLej/rfid-attendance-esp)
[![Bot](https://img.shields.io/badge/archived-Messenger_Bot-f38020?style=for-the-badge&logo=cloudflare&logoColor=white)](https://github.com/OnlyLej/rfid-attendance-cf-workers)
[![Script](https://img.shields.io/badge/archived-Apps_Script-4285F4?style=for-the-badge&logo=googleappsscript&logoColor=white)](https://github.com/OnlyLej/rfid-attendance-gs)
