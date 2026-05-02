-- ============================================================================
-- SAMPLE DATA FOR SECURITY INCIDENT MANAGEMENT SYSTEM
-- ============================================================================
-- This file contains realistic test data for demonstration purposes
-- ============================================================================

-- Insert Departments
INSERT INTO departments (department_name, description) VALUES
('Information Security', 'Security Operations and Incident Response'),
('IT Operations', 'Infrastructure and Systems Management'),
('Human Resources', 'Employee Management and Relations'),
('Finance', 'Financial Operations and Accounting'),
('Legal & Compliance', 'Legal Affairs and Regulatory Compliance'),
('Engineering', 'Software Development and Engineering');

-- Insert Roles
INSERT INTO roles (role_name, description, can_create_incident, can_assign_incident, can_close_incident, can_view_all_incidents, can_delete_incident) VALUES
('Security Analyst', 'Junior security analyst', TRUE, FALSE, FALSE, TRUE, FALSE),
('Senior Security Analyst', 'Senior security analyst', TRUE, TRUE, TRUE, TRUE, FALSE),
('Incident Response Manager', 'Manages incident response team', TRUE, TRUE, TRUE, TRUE, TRUE),
('SOC Manager', 'Security Operations Center Manager', TRUE, TRUE, TRUE, TRUE, TRUE),
('CISO', 'Chief Information Security Officer', TRUE, TRUE, TRUE, TRUE, TRUE),
('System Administrator', 'System and network administrator', TRUE, FALSE, FALSE, FALSE, FALSE);

-- Insert Incident Categories
INSERT INTO incident_categories (category_name, description, default_severity, requires_external_notification) VALUES
('Malware Infection', 'Virus, trojan, ransomware, or other malicious software', 'High', TRUE),
('Phishing Attack', 'Social engineering via email or messaging', 'Medium', FALSE),
('Data Breach', 'Unauthorized access or exfiltration of sensitive data', 'Critical', TRUE),
('Unauthorized Access', 'Improper access to systems or data', 'High', TRUE),
('Denial of Service', 'DDoS or DoS attack affecting availability', 'High', FALSE),
('Insider Threat', 'Malicious or negligent insider activity', 'Critical', TRUE),
('Vulnerability Exploitation', 'Exploitation of known or zero-day vulnerabilities', 'High', FALSE),
('Lost/Stolen Device', 'Missing laptop, phone, or storage device', 'Medium', FALSE),
('Policy Violation', 'Breach of security policies or procedures', 'Low', FALSE),
('Web Application Attack', 'SQL injection, XSS, or other web attacks', 'Medium', FALSE);

-- Insert Threat Actors
INSERT INTO threat_actors (actor_name, aliases, description, sophistication_level, primary_motivation, first_observed, target_industries) VALUES
('APT29', 'Cozy Bear, The Dukes', 'Russian state-sponsored advanced persistent threat', 'Nation-State', 'Espionage', '2008-01-15', 'Government, Defense, Energy'),
('Lazarus Group', 'Hidden Cobra, APT38', 'North Korean state-sponsored group', 'Nation-State', 'Financial Gain, Espionage', '2009-06-01', 'Finance, Cryptocurrency, Defense'),
('FIN7', 'Carbanak Group', 'Financially motivated cybercrime group', 'Advanced', 'Financial Gain', '2013-08-01', 'Retail, Hospitality, Finance'),
('LockBit', 'LockBit Ransomware', 'Ransomware-as-a-service operation', 'Advanced', 'Financial Gain', '2019-09-01', 'All Sectors'),
('Script Kiddies', 'Various amateur attackers', 'Low-skill opportunistic attackers', 'Beginner', 'Notoriety', '2000-01-01', 'All Sectors');

-- Insert Asset Types
INSERT INTO asset_types (type_name, description) VALUES
('Server', 'Physical or virtual server'),
('Workstation', 'Desktop or laptop computer'),
('Network Device', 'Router, switch, firewall, etc.'),
('Database', 'Database server or instance'),
('Web Application', 'Web-based application or service'),
('Mobile Device', 'Smartphone or tablet'),
('Cloud Service', 'Cloud-hosted service or platform'),
('IoT Device', 'Internet of Things device');

-- Insert Users
INSERT INTO users (username, email, full_name, password_hash, role_id, department_id, phone) VALUES
('jdoe', 'john.doe@company.com', 'John Doe', '$2a$12$LQv3c1yqBWVHxkd0LHAkCOYz6TtxMQJqhN8/LewY5lW4Y.8xKTqOu', 4, 1, '+1-555-0101'),
('asmith', 'alice.smith@company.com', 'Alice Smith', '$2a$12$LQv3c1yqBWVHxkd0LHAkCOYz6TtxMQJqhN8/LewY5lW4Y.8xKTqOu', 5, 1, '+1-555-0102'),
('bwilson', 'bob.wilson@company.com', 'Bob Wilson', '$2a$12$LQv3c1yqBWVHxkd0LHAkCOYz6TtxMQJqhN8/LewY5lW4Y.8xKTqOu', 2, 1, '+1-555-0103'),
('cjohnson', 'carol.johnson@company.com', 'Carol Johnson', '$2a$12$LQv3c1yqBWVHxkd0LHAkCOYz6TtxMQJqhN8/LewY5lW4Y.8xKTqOu', 1, 1, '+1-555-0104'),
('dlee', 'david.lee@company.com', 'David Lee', '$2a$12$LQv3c1yqBWVHxkd0LHAkCOYz6TtxMQJqhN8/LewY5lW4Y.8xKTqOu', 6, 2, '+1-555-0105'),
('ebrown', 'emily.brown@company.com', 'Emily Brown', '$2a$12$LQv3c1yqBWVHxkd0LHAkCOYz6TtxMQJqhN8/LewY5lW4Y.8xKTqOu', 3, 1, '+1-555-0106');

-- Insert Assets
INSERT INTO assets (asset_name, asset_type_id, ip_address, hostname, operating_system, department_id, owner_user_id, criticality, location) VALUES
('Web Server - Production', 1, '10.0.1.50', 'web-prod-01', 'Ubuntu 22.04', 2, 5, 'Critical', 'Data Center - Rack A5'),
('Database Server - Primary', 4, '10.0.1.100', 'db-prod-01', 'RHEL 8', 2, 5, 'Critical', 'Data Center - Rack A7'),
('Employee Workstation #42', 2, '10.0.10.42', 'ws-hr-042', 'Windows 11 Pro', 3, 5, 'Medium', 'Office Floor 3'),
('Firewall - Main', 3, '10.0.0.1', 'fw-main-01', 'pfSense 2.7', 2, 5, 'Critical', 'Data Center - Rack A1'),
('CRM Application', 5, '10.0.1.75', 'crm-app-01', 'Docker/Linux', 4, 5, 'High', 'Cloud - AWS us-east-1'),
('CEO Laptop', 2, '10.0.10.10', 'laptop-ceo', 'macOS Sonoma', 1, 1, 'Critical', 'Executive Office'),
('Finance Database', 4, '10.0.1.105', 'db-finance-01', 'MS SQL Server 2022', 4, 5, 'Critical', 'Data Center - Rack B3'),
('HR Portal', 5, '10.0.1.80', 'hr-portal-01', 'Ubuntu 22.04', 3, 5, 'High', 'Cloud - AWS us-west-2');

-- Insert Indicators of Compromise
INSERT INTO indicators_of_compromise (ioc_type, ioc_value, description, threat_level, threat_actor_id, source) VALUES
('IP Address', '185.220.101.45', 'Known C2 server for LockBit ransomware', 'Critical', 4, 'Threat Intel Feed'),
('Domain', 'malicious-login.tk', 'Phishing domain mimicking corporate login', 'High', 5, 'Internal Detection'),
('File Hash (SHA256)', 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855', 'Known malware sample', 'Critical', 4, 'VirusTotal'),
('Email Address', 'ceo@company-security-team.com', 'Spoofed executive email for BEC', 'High', 3, 'Email Gateway'),
('URL', 'http://secure-update-now.info/download', 'Malicious software distribution site', 'Medium', 5, 'Web Filter'),
('File Hash (MD5)', '5d41402abc4b2a76b9719d911017c592', 'Backdoor trojan variant', 'High', 1, 'EDR Solution'),
('IP Address', '192.0.2.123', 'Scanning activity from this IP', 'Low', 5, 'IDS'),
('Domain', 'api.legitimate-service.xyz', 'Data exfiltration domain', 'Critical', 2, 'Network Monitor');

-- Insert Sample Incidents
-- Incident 1: Ransomware Attack (Critical, Closed)
CALL sp_create_incident(
    'LockBit Ransomware Detected on Finance Server',
    'EDR solution detected ransomware activity on db-finance-01. Multiple files encrypted with .lockbit extension. Ransom note found demanding payment.',
    1, -- Malware Infection
    'Critical',
    '2024-01-15 14:32:00',
    4, -- Reported by Carol Johnson
    @incident1_id
);

UPDATE incidents SET 
    assigned_to_user_id = 1,
    threat_actor_id = 4,
    attack_vector = 'Phishing Email with Malicious Attachment',
    data_compromised = TRUE,
    systems_affected_count = 1,
    estimated_impact_cost = 250000.00,
    status = 'Closed',
    responded_at = '2024-01-15 14:45:00',
    closed_at = '2024-01-18 16:30:00',
    closed_by_user_id = 1,
    root_cause = 'User clicked on phishing email attachment, bypassing email security filters.',
    resolution_summary = 'System isolated, malware removed, data restored from backup. User security training completed.',
    regulatory_reported_at = '2024-01-16 10:00:00',
    requires_regulatory_reporting = TRUE
WHERE incident_id = @incident1_id;

-- Incident 2: Data Breach (Critical, Active)
CALL sp_create_incident(
    'Unauthorized Access to Customer Database',
    'Database logs show suspicious query activity from unknown IP address. Potential data exfiltration of customer PII detected.',
    3, -- Data Breach
    'Critical',
    '2024-02-01 09:15:00',
    3, -- Reported by Bob Wilson
    @incident2_id
);

UPDATE incidents SET 
    assigned_to_user_id = 2,
    attack_vector = 'SQL Injection',
    data_compromised = TRUE,
    systems_affected_count = 2,
    estimated_impact_cost = 500000.00,
    status = 'Investigating',
    responded_at = '2024-02-01 09:30:00'
WHERE incident_id = @incident2_id;

-- Incident 3: Phishing Campaign (Medium, Active)
CALL sp_create_incident(
    'Spear Phishing Campaign Targeting Executives',
    'Multiple executives received emails impersonating IT support requesting password resets. Two users clicked the link before emails were blocked.',
    2, -- Phishing Attack
    'Medium',
    '2024-02-03 11:20:00',
    4,
    @incident3_id
);

UPDATE incidents SET 
    assigned_to_user_id = 3,
    attack_vector = 'Spear Phishing Email',
    systems_affected_count = 2,
    status = 'Contained',
    responded_at = '2024-02-03 11:35:00'
WHERE incident_id = @incident3_id;

-- Incident 4: DDoS Attack (High, Active)
CALL sp_create_incident(
    'DDoS Attack on Web Services',
    'Website experiencing abnormal traffic patterns. Legitimate users unable to access services. Attack originating from multiple international IPs.',
    5, -- Denial of Service
    'High',
    '2024-02-04 16:45:00',
    5,
    @incident4_id
);

UPDATE incidents SET 
    assigned_to_user_id = 1,
    systems_affected_count = 3,
    status = 'Investigating',
    responded_at = '2024-02-04 17:00:00'
WHERE incident_id = @incident4_id;

-- Incident 5: Insider Threat (Critical, New)
CALL sp_create_incident(
    'Unusual Data Access by Departing Employee',
    'Employee scheduled for termination tomorrow accessed and downloaded large volumes of proprietary data from file servers after business hours.',
    6, -- Insider Threat
    'Critical',
    '2024-02-05 08:30:00',
    2,
    @incident5_id
);

UPDATE incidents SET 
    data_compromised = TRUE,
    systems_affected_count = 1,
    requires_regulatory_reporting = FALSE
WHERE incident_id = @incident5_id;

-- Link IOCs to Incidents
INSERT INTO incident_iocs (incident_id, ioc_id, notes) VALUES
(@incident1_id, 1, 'C2 server communication detected'),
(@incident1_id, 3, 'Ransomware payload hash matched'),
(@incident2_id, 8, 'Data exfiltration to this domain'),
(@incident3_id, 2, 'Phishing domain used in campaign'),
(@incident3_id, 4, 'Spoofed sender email address');

-- Link Affected Assets to Incidents
INSERT INTO incident_affected_assets (incident_id, asset_id, impact_level, compromised, notes) VALUES
(@incident1_id, 7, 'Critical', TRUE, 'Primary infection point - ransomware encrypted database files'),
(@incident2_id, 2, 'Critical', TRUE, 'Database compromised via SQL injection'),
(@incident2_id, 5, 'Medium', FALSE, 'Application logs accessed'),
(@incident3_id, 6, 'High', FALSE, 'CEO clicked phishing link but did not enter credentials'),
(@incident3_id, 3, 'Medium', TRUE, 'HR employee entered credentials on fake site'),
(@incident4_id, 1, 'High', FALSE, 'Web server overwhelmed by traffic'),
(@incident4_id, 4, 'Medium', FALSE, 'Firewall processing high volume'),
(@incident5_id, 7, 'High', TRUE, 'Large data download detected');

-- Add Timeline Entries
INSERT INTO incident_timeline (incident_id, event_timestamp, event_type, event_description, performed_by_user_id) VALUES
(@incident1_id, '2024-01-15 14:45:00', 'Investigation', 'Incident assigned to John Doe. Initial triage started.', 1),
(@incident1_id, '2024-01-15 15:00:00', 'Containment', 'Finance server isolated from network to prevent spread.', 1),
(@incident1_id, '2024-01-15 16:30:00', 'Investigation', 'Forensic analysis confirmed LockBit ransomware variant. Encryption key not recoverable.', 1),
(@incident1_id, '2024-01-16 09:00:00', 'Eradication', 'Server reimaged with clean OS. Malware removed.', 5),
(@incident1_id, '2024-01-16 14:00:00', 'Recovery', 'Data restored from backup taken 2024-01-14 23:00. Minimal data loss (8 hours).', 5),
(@incident1_id, '2024-01-17 10:00:00', 'Communication', 'Incident reported to regulatory authorities per breach notification requirements.', 2),
(@incident1_id, '2024-01-18 16:30:00', 'Recovery', 'System validated and returned to production. Incident closed.', 1),

(@incident2_id, '2024-02-01 09:30:00', 'Investigation', 'Alice Smith assigned. Beginning database log analysis.', 2),
(@incident2_id, '2024-02-01 11:00:00', 'Investigation', 'SQL injection vulnerability identified in customer search function.', 2),
(@incident2_id, '2024-02-01 14:30:00', 'Containment', 'Database access restricted. Vulnerable endpoint disabled.', 2),
(@incident2_id, '2024-02-02 09:00:00', 'Investigation', 'Forensic analysis shows approximately 50,000 customer records accessed.', 2),

(@incident3_id, '2024-02-03 11:35:00', 'Investigation', 'Bob Wilson assigned. Analyzing email headers and phishing site.', 3),
(@incident3_id, '2024-02-03 12:00:00', 'Containment', 'Phishing domain blocked at firewall. Emails quarantined.', 3),
(@incident3_id, '2024-02-03 14:00:00', 'Containment', 'Passwords reset for affected users. MFA enforced.', 3),

(@incident4_id, '2024-02-04 17:00:00', 'Investigation', 'John Doe assigned. DDoS mitigation service activated.', 1),
(@incident4_id, '2024-02-04 17:30:00', 'Containment', 'Rate limiting applied. Traffic patterns analyzed.', 1);

-- Add Action Items
INSERT INTO action_items (incident_id, action_title, action_description, assigned_to_user_id, priority, status, due_date) VALUES
(@incident1_id, 'Update EDR signatures', 'Deploy latest ransomware signatures to all endpoints', 4, 'High', 'Completed', '2024-01-16 17:00:00'),
(@incident1_id, 'Conduct user security training', 'Mandatory phishing awareness training for all staff', 6, 'High', 'Completed', '2024-01-20 17:00:00'),
(@incident1_id, 'Review email security policies', 'Enhance email filtering rules to block similar attachments', 3, 'Medium', 'Completed', '2024-01-25 17:00:00'),

(@incident2_id, 'Patch SQL injection vulnerability', 'Apply security patch to customer portal application', 5, 'Critical', 'In Progress', '2024-02-02 17:00:00'),
(@incident2_id, 'Implement WAF rules', 'Deploy Web Application Firewall rules to prevent SQL injection', 5, 'Critical', 'In Progress', '2024-02-03 17:00:00'),
(@incident2_id, 'Notify affected customers', 'Prepare breach notification for customers whose data was accessed', 2, 'Critical', 'Pending', '2024-02-05 17:00:00'),

(@incident3_id, 'Reset compromised credentials', 'Force password reset for all affected accounts', 3, 'High', 'Completed', '2024-02-03 17:00:00'),
(@incident3_id, 'Enable MFA for executives', 'Implement mandatory MFA for all executive accounts', 5, 'High', 'In Progress', '2024-02-07 17:00:00'),

(@incident4_id, 'Implement rate limiting', 'Configure advanced rate limiting on load balancer', 5, 'High', 'In Progress', '2024-02-05 17:00:00'),
(@incident4_id, 'Engage DDoS mitigation service', 'Activate Cloudflare DDoS protection service', 1, 'Critical', 'Completed', '2024-02-04 18:00:00'),

(@incident5_id, 'Disable user account immediately', 'Revoke all access for departing employee', 5, 'Critical', 'Pending', '2024-02-05 09:00:00'),
(@incident5_id, 'Review data access logs', 'Audit all files accessed by employee in past 30 days', 3, 'High', 'Pending', '2024-02-06 17:00:00');

-- Add Comments
INSERT INTO incident_comments (incident_id, user_id, comment_text, is_internal) VALUES
(@incident1_id, 1, 'Initial analysis shows this is LockBit 3.0 variant. No decryption key available. Will proceed with backup restoration.', TRUE),
(@incident1_id, 2, 'Good job on quick containment. Recommend we review our backup retention policy to ensure 72-hour recovery point.', TRUE),
(@incident1_id, 1, 'Agreed. Also recommend enhanced email filtering rules to catch similar threats.', TRUE),

(@incident2_id, 2, 'The vulnerability appears to have been present for approximately 3 months. Checking logs for any prior exploitation attempts.', TRUE),
(@incident2_id, 3, 'Legal team notified. Working on breach notification template. May need to engage external counsel.', TRUE),

(@incident3_id, 3, 'Two users clicked the link. One entered credentials before realizing it was fake. Accounts secured.', TRUE),
(@incident3_id, 6, 'This is the third phishing campaign this month. We need to accelerate security awareness training rollout.', TRUE),

(@incident4_id, 1, 'Attack peaked at 2.4 Gbps. Cloudflare mitigation successfully absorbed the traffic.', TRUE),
(@incident4_id, 1, 'Attack subsided after 3 hours. Monitoring for potential follow-up attacks.', TRUE);

-- ============================================================================
-- USEFUL QUERIES FOR TESTING AND DEMONSTRATION
-- ============================================================================

-- View all active incidents with key details
SELECT * FROM v_active_incidents ORDER BY severity DESC, detected_at DESC;

-- View incident metrics
SELECT * FROM v_incident_metrics;

-- View high-risk assets
SELECT * FROM v_asset_risk WHERE incident_count > 0 ORDER BY incident_count DESC;

-- Get full incident details with timeline
SELECT 
    i.incident_number,
    i.title,
    i.severity,
    i.status,
    ic.category_name,
    u.full_name AS assigned_to,
    COUNT(DISTINCT iaa.asset_id) AS affected_assets,
    COUNT(DISTINCT it.timeline_id) AS timeline_events,
    COUNT(DISTINCT ai.action_id) AS action_items
FROM incidents i
LEFT JOIN incident_categories ic ON i.category_id = ic.category_id
LEFT JOIN users u ON i.assigned_to_user_id = u.user_id
LEFT JOIN incident_affected_assets iaa ON i.incident_id = iaa.incident_id
LEFT JOIN incident_timeline it ON i.incident_id = it.incident_id
LEFT JOIN action_items ai ON i.incident_id = ai.incident_id
GROUP BY i.incident_id
ORDER BY i.detected_at DESC;

-- SLA compliance report
SELECT 
    incident_number,
    title,
    severity,
    status,
    detected_at,
    responded_at,
    TIMESTAMPDIFF(MINUTE, detected_at, responded_at) AS response_time_minutes,
    sla_response_deadline,
    CASE 
        WHEN responded_at IS NULL AND sla_response_deadline < NOW() THEN 'OVERDUE'
        WHEN responded_at IS NULL THEN 'PENDING'
        WHEN responded_at > sla_response_deadline THEN 'VIOLATED'
        ELSE 'MET'
    END AS sla_status
FROM incidents
WHERE status NOT IN ('Closed', 'False Positive')
ORDER BY sla_status DESC, detected_at DESC;

-- Top 5 most affected assets
SELECT 
    a.asset_name,
    at.type_name,
    a.criticality,
    COUNT(iaa.incident_id) AS incident_count
FROM assets a
JOIN asset_types at ON a.asset_type_id = at.asset_type_id
LEFT JOIN incident_affected_assets iaa ON a.asset_id = iaa.asset_id
GROUP BY a.asset_id
ORDER BY incident_count DESC
LIMIT 5;

-- Incidents by category (last 30 days)
SELECT 
    ic.category_name,
    COUNT(i.incident_id) AS incident_count,
    AVG(TIMESTAMPDIFF(HOUR, i.detected_at, i.closed_at)) AS avg_resolution_hours
FROM incident_categories ic
LEFT JOIN incidents i ON ic.category_id = i.category_id 
    AND i.detected_at >= DATE_SUB(NOW(), INTERVAL 30 DAY)
GROUP BY ic.category_id
ORDER BY incident_count DESC;

-- Analyst workload
SELECT 
    u.full_name,
    r.role_name,
    COUNT(CASE WHEN i.status NOT IN ('Closed', 'False Positive') THEN 1 END) AS active_incidents,
    COUNT(CASE WHEN i.status = 'Closed' THEN 1 END) AS closed_incidents,
    COUNT(CASE WHEN i.severity = 'Critical' THEN 1 END) AS critical_incidents
FROM users u
JOIN roles r ON u.role_id = r.role_id
LEFT JOIN incidents i ON u.user_id = i.assigned_to_user_id
WHERE u.is_active = TRUE
GROUP BY u.user_id
ORDER BY active_incidents DESC;

-- ============================================================================
-- END OF SAMPLE DATA
-- ============================================================================
