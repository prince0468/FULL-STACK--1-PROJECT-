# 🔐 SIMS — Security Incident Management System

A relational database application built to help organizations **log, track, and resolve cybersecurity incidents** from a single centralized platform. Developed as a DBMS course project.

---

## 📋 Table of Contents

- [Overview](#overview)
- [Features](#features)
- [Database Design](#database-design)
- [Project Structure](#project-structure)
- [Setup & Installation](#setup--installation)
- [API Endpoints](#api-endpoints)
- [Sample Queries](#sample-queries)
- [Tech Stack](#tech-stack)
- [Author](#author)

---

## Overview

Security teams often track incidents across spreadsheets, emails, and sticky notes — a recipe for chaos during a crisis. SIMS solves this by providing a structured, normalized database system covering:

- End-to-end incident lifecycle (`New → Investigating → Contained → Closed`)
- SLA monitoring and deadline tracking per priority level
- Asset management and threat intelligence linkage
- Full audit trail for compliance reporting
- MTTD / MTTR analytics

---

## Features

| Feature | Details |
|---|---|
| Incident Tracking | Full lifecycle from detection to closure |
| Auto Incident Numbering | Format: `INC-YYYY-XXXX` |
| SLA Management | P1: 1hr / P2: 4hr / P3: 24hr / P4: 72hr response deadlines |
| Asset Risk Scoring | Identifies chronically affected systems |
| Threat Intelligence | IOC tracking and threat actor linkage |
| Audit Log | Every change recorded for compliance |
| Role-Based Access | Analyst, Manager, Admin roles with granular permissions |

---

## Database Design

### Schema Overview

The database consists of **15 normalized tables** organized into functional groups:

```
Core Entities        → incidents, users, assets, roles, departments, incident_categories
Threat Intelligence  → indicators_of_compromise, threat_actors
Activity             → incident_timeline, action_items, incident_comments
Junction Tables      → incident_affected_assets, incident_iocs
Audit                → audit_log
```

### Normalization

The schema is normalized to **Third Normal Form (3NF)**:
- **1NF** — No repeating groups; IOCs stored in a separate table with a junction
- **2NF** — All non-key attributes fully depend on the entire composite key
- **3NF** — No transitive dependencies; role details separated into `roles` table

> ℹ️ `systems_affected_count` is deliberately denormalized and maintained via trigger for dashboard performance.

### Key Relationships

```
Users       →  Incidents       (1 : Many)
Incidents   →  Categories      (Many : 1)
Incidents  ↔   Assets          (Many : Many via incident_affected_assets)
Incidents  ↔   IOCs            (Many : Many via incident_iocs)
Incidents   →  Timeline        (1 : Many)
```

### Views

| View | Purpose |
|---|---|
| `v_active_incidents` | Live incidents with SLA status and hours open |
| `v_incident_metrics` | 30-day summary for executive dashboards |
| `v_asset_risk` | Asset risk scoring based on incident history |

### Stored Procedures

| Procedure | Description |
|---|---|
| `sp_create_incident` | Creates incident, auto-generates number, sets SLA deadlines |
| `sp_assign_incident` | Assigns analyst, updates status to `Investigating` |
| `sp_close_incident` | Closes incident, logs root cause and resolution |

### Triggers

| Trigger | Event | Action |
|---|---|---|
| `trg_incidents_after_update` | AFTER UPDATE on incidents | Writes to audit_log |
| `trg_incidents_status_change` | AFTER UPDATE on incidents | Logs status change in timeline |
| `trg_update_affected_count` | AFTER INSERT on incident_affected_assets | Updates `systems_affected_count` |

---

## Project Structure

```
sims/
├── sims_schema.sql              # Full database schema (tables, views, procedures, triggers)
├── sims_sample_data.sql         # Sample/seed data for testing
├── create_incident_backend.php  # PHP backend API (POST to create, GET for dashboard)
├── README.md
└── .gitignore
```

---

## Setup & Installation

### Prerequisites

- MySQL 8.0+
- PHP 7.4+ with PDO extension (for the backend API)
- A local server like XAMPP / WAMP / Laragon (optional)

### Step 1 — Create the Database

```sql
CREATE DATABASE sims_db CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE sims_db;
```

### Step 2 — Run the Schema

```bash
mysql -u root -p sims_db < sims_schema.sql
```

### Step 3 — Load Sample Data

```bash
mysql -u root -p sims_db < sims_sample_data.sql
```

### Step 4 — Configure the Backend

Open `create_incident_backend.php` and update the credentials:

```php
$host     = 'localhost';
$dbname   = 'sims_db';
$username = 'root';
$password = 'your_password_here';   // ← update this
```

> ⚠️ **Never commit real credentials.** Use environment variables or a `config.php` file (already listed in `.gitignore`).

### Step 5 — Test the API

```bash
# Create a new incident
curl -X POST http://localhost/sims/create_incident_backend.php \
  -H "Content-Type: application/json" \
  -d '{
    "title": "Ransomware detected on Finance Server",
    "description": "LockBit variant found on FS-01",
    "category_id": 1,
    "severity": "Critical",
    "detected_at": "2026-05-01 10:30:00",
    "reported_by_user_id": 4
  }'

# Get active incidents
curl http://localhost/sims/create_incident_backend.php?action=incidents

# Get dashboard stats
curl http://localhost/sims/create_incident_backend.php?action=stats
```

---

## API Endpoints

### `POST /create_incident_backend.php`

Creates a new security incident.

**Request Body (JSON):**

| Field | Type | Required | Description |
|---|---|---|---|
| `title` | string | ✅ | Short incident title |
| `description` | string | ✅ | Detailed description |
| `category_id` | int | ✅ | FK to `incident_categories` |
| `severity` | enum | ✅ | `Critical / High / Medium / Low / Info` |
| `detected_at` | datetime | ✅ | When incident was first detected |
| `reported_by_user_id` | int | ✅ | FK to `users` |
| `assigned_to_user_id` | int | ❌ | FK to `users` |
| `attack_vector` | string | ❌ | e.g., `Phishing`, `RDP Exploit` |
| `data_compromised` | boolean | ❌ | Default: `false` |
| `affected_assets` | string[] | ❌ | Array of asset names |

**Success Response:**
```json
{
  "success": true,
  "incident_id": 42,
  "incident_number": "INC-2026-0042",
  "message": "Incident created successfully!"
}
```

### `GET /create_incident_backend.php?action=incidents`

Returns all active incidents from the `v_active_incidents` view.

### `GET /create_incident_backend.php?action=stats`

Returns aggregated counts: total, open, closed, and critical incidents.

---

## Sample Queries

```sql
-- All Critical incidents, most recent first
SELECT incident_number, title, status, detected_at
FROM incidents
WHERE severity = 'Critical'
ORDER BY detected_at DESC;

-- Assets affected by more than one incident
SELECT a.asset_name, COUNT(iaa.incident_id) AS incident_count
FROM assets a
JOIN incident_affected_assets iaa ON a.asset_id = iaa.asset_id
GROUP BY a.asset_id
HAVING incident_count > 1
ORDER BY incident_count DESC;

-- Monthly incident trend with avg resolution time
SELECT DATE_FORMAT(detected_at, '%Y-%m') AS month,
       COUNT(*) AS total,
       SUM(CASE WHEN severity = 'Critical' THEN 1 ELSE 0 END) AS critical,
       AVG(TIMESTAMPDIFF(HOUR, detected_at, closed_at)) AS avg_res_hours
FROM incidents
WHERE detected_at >= DATE_SUB(NOW(), INTERVAL 12 MONTH)
GROUP BY month
ORDER BY month DESC;
```

---

## Tech Stack

- **Database:** MySQL 8.0
- **Backend API:** PHP 7.4+ (PDO)
- **Query Language:** SQL (Stored Procedures, Triggers, Views, Window Functions)

---

## Author

**Prince**  
UID: 24BCY70019  
Subject: Full Stack-1

---

> *"Organizations that detect and respond faster to incidents see significantly lower damage."*  
> — IBM Cost of a Data Breach Report, 2024
