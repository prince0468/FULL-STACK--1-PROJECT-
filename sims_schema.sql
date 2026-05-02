-- ============================================================================
-- SECURITY INCIDENT MANAGEMENT SYSTEM (SIMS) - DATABASE SCHEMA
-- ============================================================================
-- Database: PostgreSQL/MySQL compatible
-- Author: DBMS Project
-- Purpose: Track and manage security incidents, threats, and responses
-- ============================================================================

-- Drop existing tables (in reverse order of dependencies)
DROP TABLE IF EXISTS audit_log CASCADE;
DROP TABLE IF EXISTS incident_comments CASCADE;
DROP TABLE IF EXISTS action_items CASCADE;
DROP TABLE IF EXISTS incident_timeline CASCADE;
DROP TABLE IF EXISTS incident_affected_assets CASCADE;
DROP TABLE IF EXISTS incident_iocs CASCADE;
DROP TABLE IF EXISTS indicators_of_compromise CASCADE;
DROP TABLE IF EXISTS incidents CASCADE;
DROP TABLE IF EXISTS assets CASCADE;
DROP TABLE IF EXISTS asset_types CASCADE;
DROP TABLE IF EXISTS threat_actors CASCADE;
DROP TABLE IF EXISTS incident_categories CASCADE;
DROP TABLE IF EXISTS users CASCADE;
DROP TABLE IF EXISTS roles CASCADE;
DROP TABLE IF EXISTS departments CASCADE;

-- ============================================================================
-- REFERENCE/LOOKUP TABLES
-- ============================================================================

-- Departments within the organization
CREATE TABLE departments (
    department_id INT PRIMARY KEY AUTO_INCREMENT,
    department_name VARCHAR(100) NOT NULL UNIQUE,
    description TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- User roles and permissions
CREATE TABLE roles (
    role_id INT PRIMARY KEY AUTO_INCREMENT,
    role_name VARCHAR(50) NOT NULL UNIQUE,
    description TEXT,
    can_create_incident BOOLEAN DEFAULT FALSE,
    can_assign_incident BOOLEAN DEFAULT FALSE,
    can_close_incident BOOLEAN DEFAULT FALSE,
    can_view_all_incidents BOOLEAN DEFAULT FALSE,
    can_delete_incident BOOLEAN DEFAULT FALSE,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Incident categories/types
CREATE TABLE incident_categories (
    category_id INT PRIMARY KEY AUTO_INCREMENT,
    category_name VARCHAR(100) NOT NULL UNIQUE,
    description TEXT,
    default_severity ENUM('Critical', 'High', 'Medium', 'Low', 'Info') DEFAULT 'Medium',
    requires_external_notification BOOLEAN DEFAULT FALSE,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Known threat actors and groups
CREATE TABLE threat_actors (
    actor_id INT PRIMARY KEY AUTO_INCREMENT,
    actor_name VARCHAR(100) NOT NULL,
    aliases TEXT,
    description TEXT,
    sophistication_level ENUM('Nation-State', 'Advanced', 'Intermediate', 'Beginner') DEFAULT 'Intermediate',
    primary_motivation VARCHAR(100),
    first_observed DATE,
    last_activity DATE,
    target_industries TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Asset types
CREATE TABLE asset_types (
    asset_type_id INT PRIMARY KEY AUTO_INCREMENT,
    type_name VARCHAR(50) NOT NULL UNIQUE,
    description TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- ============================================================================
-- CORE ENTITY TABLES
-- ============================================================================

-- System users (security team members)
CREATE TABLE users (
    user_id INT PRIMARY KEY AUTO_INCREMENT,
    username VARCHAR(50) NOT NULL UNIQUE,
    email VARCHAR(100) NOT NULL UNIQUE,
    full_name VARCHAR(100) NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    role_id INT NOT NULL,
    department_id INT,
    phone VARCHAR(20),
    is_active BOOLEAN DEFAULT TRUE,
    last_login TIMESTAMP NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    FOREIGN KEY (role_id) REFERENCES roles(role_id),
    FOREIGN KEY (department_id) REFERENCES departments(department_id),
    INDEX idx_username (username),
    INDEX idx_email (email),
    INDEX idx_role (role_id)
);

-- IT Assets (servers, workstations, applications, databases)
CREATE TABLE assets (
    asset_id INT PRIMARY KEY AUTO_INCREMENT,
    asset_name VARCHAR(100) NOT NULL,
    asset_type_id INT NOT NULL,
    ip_address VARCHAR(45),
    hostname VARCHAR(100),
    operating_system VARCHAR(100),
    department_id INT,
    owner_user_id INT,
    criticality ENUM('Critical', 'High', 'Medium', 'Low') DEFAULT 'Medium',
    location VARCHAR(100),
    description TEXT,
    is_active BOOLEAN DEFAULT TRUE,
    last_scan_date TIMESTAMP NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    FOREIGN KEY (asset_type_id) REFERENCES asset_types(asset_type_id),
    FOREIGN KEY (department_id) REFERENCES departments(department_id),
    FOREIGN KEY (owner_user_id) REFERENCES users(user_id),
    INDEX idx_ip (ip_address),
    INDEX idx_hostname (hostname),
    INDEX idx_criticality (criticality)
);

-- Main incidents table
CREATE TABLE incidents (
    incident_id INT PRIMARY KEY AUTO_INCREMENT,
    incident_number VARCHAR(20) NOT NULL UNIQUE,
    title VARCHAR(200) NOT NULL,
    description TEXT NOT NULL,
    category_id INT NOT NULL,
    severity ENUM('Critical', 'High', 'Medium', 'Low', 'Info') NOT NULL,
    status ENUM('New', 'Investigating', 'Contained', 'Eradicated', 'Recovered', 'Closed', 'False Positive') DEFAULT 'New',
    priority ENUM('P1', 'P2', 'P3', 'P4') DEFAULT 'P3',
    
    -- Detection information
    detected_at TIMESTAMP NOT NULL,
    detection_method VARCHAR(100),
    reported_by_user_id INT,
    
    -- Assignment
    assigned_to_user_id INT,
    assigned_at TIMESTAMP NULL,
    
    -- Threat information
    threat_actor_id INT,
    attack_vector VARCHAR(100),
    attack_phase VARCHAR(50),
    
    -- Impact assessment
    data_compromised BOOLEAN DEFAULT FALSE,
    systems_affected_count INT DEFAULT 0,
    estimated_impact_cost DECIMAL(15,2),
    
    -- Resolution
    root_cause TEXT,
    resolution_summary TEXT,
    closed_at TIMESTAMP NULL,
    closed_by_user_id INT,
    
    -- SLA tracking
    sla_response_deadline TIMESTAMP NULL,
    sla_resolution_deadline TIMESTAMP NULL,
    responded_at TIMESTAMP NULL,
    
    -- Compliance
    requires_regulatory_reporting BOOLEAN DEFAULT FALSE,
    regulatory_reported_at TIMESTAMP NULL,
    
    -- Timestamps
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    
    FOREIGN KEY (category_id) REFERENCES incident_categories(category_id),
    FOREIGN KEY (reported_by_user_id) REFERENCES users(user_id),
    FOREIGN KEY (assigned_to_user_id) REFERENCES users(user_id),
    FOREIGN KEY (closed_by_user_id) REFERENCES users(user_id),
    FOREIGN KEY (threat_actor_id) REFERENCES threat_actors(actor_id),
    
    INDEX idx_incident_number (incident_number),
    INDEX idx_status (status),
    INDEX idx_severity (severity),
    INDEX idx_detected_at (detected_at),
    INDEX idx_assigned_to (assigned_to_user_id),
    INDEX idx_category (category_id),
    FULLTEXT INDEX idx_fulltext_search (title, description)
);

-- Indicators of Compromise (IOCs)
CREATE TABLE indicators_of_compromise (
    ioc_id INT PRIMARY KEY AUTO_INCREMENT,
    ioc_type ENUM('IP Address', 'Domain', 'URL', 'File Hash (MD5)', 'File Hash (SHA1)', 'File Hash (SHA256)', 'Email Address', 'Registry Key', 'Mutex', 'User Agent') NOT NULL,
    ioc_value VARCHAR(500) NOT NULL,
    description TEXT,
    threat_level ENUM('Critical', 'High', 'Medium', 'Low') DEFAULT 'Medium',
    first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    last_seen TIMESTAMP NULL,
    is_active BOOLEAN DEFAULT TRUE,
    threat_actor_id INT,
    source VARCHAR(100),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (threat_actor_id) REFERENCES threat_actors(actor_id),
    INDEX idx_ioc_value (ioc_value),
    INDEX idx_ioc_type (ioc_type),
    INDEX idx_threat_level (threat_level)
);

-- ============================================================================
-- JUNCTION/RELATIONSHIP TABLES
-- ============================================================================

-- Link incidents to IOCs
CREATE TABLE incident_iocs (
    incident_ioc_id INT PRIMARY KEY AUTO_INCREMENT,
    incident_id INT NOT NULL,
    ioc_id INT NOT NULL,
    detected_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    notes TEXT,
    FOREIGN KEY (incident_id) REFERENCES incidents(incident_id) ON DELETE CASCADE,
    FOREIGN KEY (ioc_id) REFERENCES indicators_of_compromise(ioc_id),
    UNIQUE KEY unique_incident_ioc (incident_id, ioc_id)
);

-- Link incidents to affected assets
CREATE TABLE incident_affected_assets (
    affected_asset_id INT PRIMARY KEY AUTO_INCREMENT,
    incident_id INT NOT NULL,
    asset_id INT NOT NULL,
    impact_level ENUM('Critical', 'High', 'Medium', 'Low') DEFAULT 'Medium',
    compromised BOOLEAN DEFAULT FALSE,
    notes TEXT,
    added_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (incident_id) REFERENCES incidents(incident_id) ON DELETE CASCADE,
    FOREIGN KEY (asset_id) REFERENCES assets(asset_id),
    UNIQUE KEY unique_incident_asset (incident_id, asset_id)
);

-- ============================================================================
-- ACTIVITY/TRACKING TABLES
-- ============================================================================

-- Incident timeline (chronological events)
CREATE TABLE incident_timeline (
    timeline_id INT PRIMARY KEY AUTO_INCREMENT,
    incident_id INT NOT NULL,
    event_timestamp TIMESTAMP NOT NULL,
    event_type ENUM('Detection', 'Investigation', 'Containment', 'Eradication', 'Recovery', 'Communication', 'Other') NOT NULL,
    event_description TEXT NOT NULL,
    performed_by_user_id INT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (incident_id) REFERENCES incidents(incident_id) ON DELETE CASCADE,
    FOREIGN KEY (performed_by_user_id) REFERENCES users(user_id),
    INDEX idx_incident_timeline (incident_id, event_timestamp)
);

-- Action items and remediation tasks
CREATE TABLE action_items (
    action_id INT PRIMARY KEY AUTO_INCREMENT,
    incident_id INT NOT NULL,
    action_title VARCHAR(200) NOT NULL,
    action_description TEXT,
    assigned_to_user_id INT NOT NULL,
    priority ENUM('Critical', 'High', 'Medium', 'Low') DEFAULT 'Medium',
    status ENUM('Pending', 'In Progress', 'Completed', 'Cancelled') DEFAULT 'Pending',
    due_date TIMESTAMP NULL,
    completed_at TIMESTAMP NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    FOREIGN KEY (incident_id) REFERENCES incidents(incident_id) ON DELETE CASCADE,
    FOREIGN KEY (assigned_to_user_id) REFERENCES users(user_id),
    INDEX idx_assigned_to (assigned_to_user_id),
    INDEX idx_status (status),
    INDEX idx_due_date (due_date)
);

-- Comments and collaboration
CREATE TABLE incident_comments (
    comment_id INT PRIMARY KEY AUTO_INCREMENT,
    incident_id INT NOT NULL,
    user_id INT NOT NULL,
    comment_text TEXT NOT NULL,
    is_internal BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    FOREIGN KEY (incident_id) REFERENCES incidents(incident_id) ON DELETE CASCADE,
    FOREIGN KEY (user_id) REFERENCES users(user_id),
    INDEX idx_incident_comments (incident_id, created_at)
);

-- Audit log (tracks all changes)
CREATE TABLE audit_log (
    audit_id INT PRIMARY KEY AUTO_INCREMENT,
    table_name VARCHAR(50) NOT NULL,
    record_id INT NOT NULL,
    action_type ENUM('INSERT', 'UPDATE', 'DELETE') NOT NULL,
    user_id INT,
    old_values JSON,
    new_values JSON,
    ip_address VARCHAR(45),
    user_agent VARCHAR(255),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(user_id),
    INDEX idx_table_record (table_name, record_id),
    INDEX idx_user_action (user_id, created_at),
    INDEX idx_created_at (created_at)
);

-- ============================================================================
-- VIEWS FOR COMMON QUERIES
-- ============================================================================

-- Active incidents view with key details
CREATE VIEW v_active_incidents AS
SELECT 
    i.incident_id,
    i.incident_number,
    i.title,
    i.severity,
    i.status,
    i.priority,
    ic.category_name,
    i.detected_at,
    CONCAT(u1.full_name) AS reported_by,
    CONCAT(u2.full_name) AS assigned_to,
    i.systems_affected_count,
    TIMESTAMPDIFF(HOUR, i.detected_at, COALESCE(i.closed_at, NOW())) AS hours_open,
    CASE 
        WHEN i.sla_response_deadline < NOW() AND i.responded_at IS NULL THEN 'Response Overdue'
        WHEN i.sla_resolution_deadline < NOW() AND i.closed_at IS NULL THEN 'Resolution Overdue'
        ELSE 'On Track'
    END AS sla_status
FROM incidents i
LEFT JOIN incident_categories ic ON i.category_id = ic.category_id
LEFT JOIN users u1 ON i.reported_by_user_id = u1.user_id
LEFT JOIN users u2 ON i.assigned_to_user_id = u2.user_id
WHERE i.status NOT IN ('Closed', 'False Positive');

-- Incident metrics summary
CREATE VIEW v_incident_metrics AS
SELECT 
    COUNT(*) AS total_incidents,
    SUM(CASE WHEN status = 'New' THEN 1 ELSE 0 END) AS new_incidents,
    SUM(CASE WHEN status IN ('Investigating', 'Contained', 'Eradicated', 'Recovered') THEN 1 ELSE 0 END) AS active_incidents,
    SUM(CASE WHEN status = 'Closed' THEN 1 ELSE 0 END) AS closed_incidents,
    SUM(CASE WHEN severity = 'Critical' THEN 1 ELSE 0 END) AS critical_incidents,
    AVG(TIMESTAMPDIFF(HOUR, detected_at, responded_at)) AS avg_response_time_hours,
    AVG(TIMESTAMPDIFF(HOUR, detected_at, closed_at)) AS avg_resolution_time_hours,
    SUM(CASE WHEN sla_response_deadline < NOW() AND responded_at IS NULL THEN 1 ELSE 0 END) AS sla_violations
FROM incidents
WHERE detected_at >= DATE_SUB(NOW(), INTERVAL 30 DAY);

-- Asset risk view
CREATE VIEW v_asset_risk AS
SELECT 
    a.asset_id,
    a.asset_name,
    a.asset_type_id,
    a.criticality,
    COUNT(DISTINCT iaa.incident_id) AS incident_count,
    MAX(i.severity) AS highest_severity_incident,
    MAX(i.detected_at) AS last_incident_date
FROM assets a
LEFT JOIN incident_affected_assets iaa ON a.asset_id = iaa.asset_id
LEFT JOIN incidents i ON iaa.incident_id = i.incident_id AND i.detected_at >= DATE_SUB(NOW(), INTERVAL 90 DAY)
WHERE a.is_active = TRUE
GROUP BY a.asset_id, a.asset_name, a.asset_type_id, a.criticality;

-- ============================================================================
-- STORED PROCEDURES
-- ============================================================================

DELIMITER //

-- Procedure to create a new incident
CREATE PROCEDURE sp_create_incident(
    IN p_title VARCHAR(200),
    IN p_description TEXT,
    IN p_category_id INT,
    IN p_severity ENUM('Critical', 'High', 'Medium', 'Low', 'Info'),
    IN p_detected_at TIMESTAMP,
    IN p_reported_by_user_id INT,
    OUT p_incident_id INT
)
BEGIN
    DECLARE v_incident_number VARCHAR(20);
    DECLARE v_year VARCHAR(4);
    DECLARE v_counter INT;
    
    -- Generate incident number (format: INC-2024-0001)
    SET v_year = YEAR(p_detected_at);
    SELECT COALESCE(MAX(CAST(SUBSTRING(incident_number, -4) AS UNSIGNED)), 0) + 1 
    INTO v_counter
    FROM incidents 
    WHERE incident_number LIKE CONCAT('INC-', v_year, '-%');
    
    SET v_incident_number = CONCAT('INC-', v_year, '-', LPAD(v_counter, 4, '0'));
    
    -- Set priority based on severity
    SET @priority = CASE 
        WHEN p_severity = 'Critical' THEN 'P1'
        WHEN p_severity = 'High' THEN 'P2'
        WHEN p_severity = 'Medium' THEN 'P3'
        ELSE 'P4'
    END;
    
    -- Set SLA deadlines based on priority
    SET @sla_response = CASE 
        WHEN @priority = 'P1' THEN DATE_ADD(p_detected_at, INTERVAL 1 HOUR)
        WHEN @priority = 'P2' THEN DATE_ADD(p_detected_at, INTERVAL 4 HOUR)
        WHEN @priority = 'P3' THEN DATE_ADD(p_detected_at, INTERVAL 24 HOUR)
        ELSE DATE_ADD(p_detected_at, INTERVAL 72 HOUR)
    END;
    
    SET @sla_resolution = CASE 
        WHEN @priority = 'P1' THEN DATE_ADD(p_detected_at, INTERVAL 4 HOUR)
        WHEN @priority = 'P2' THEN DATE_ADD(p_detected_at, INTERVAL 24 HOUR)
        WHEN @priority = 'P3' THEN DATE_ADD(p_detected_at, INTERVAL 7 DAY)
        ELSE DATE_ADD(p_detected_at, INTERVAL 14 DAY)
    END;
    
    -- Insert incident
    INSERT INTO incidents (
        incident_number, title, description, category_id, severity, 
        status, priority, detected_at, reported_by_user_id,
        sla_response_deadline, sla_resolution_deadline
    ) VALUES (
        v_incident_number, p_title, p_description, p_category_id, p_severity,
        'New', @priority, p_detected_at, p_reported_by_user_id,
        @sla_response, @sla_resolution
    );
    
    SET p_incident_id = LAST_INSERT_ID();
    
    -- Add initial timeline entry
    INSERT INTO incident_timeline (incident_id, event_timestamp, event_type, event_description, performed_by_user_id)
    VALUES (p_incident_id, p_detected_at, 'Detection', 'Incident created and logged in system', p_reported_by_user_id);
END //

-- Procedure to assign incident
CREATE PROCEDURE sp_assign_incident(
    IN p_incident_id INT,
    IN p_assigned_to_user_id INT,
    IN p_assigned_by_user_id INT
)
BEGIN
    UPDATE incidents 
    SET assigned_to_user_id = p_assigned_to_user_id,
        assigned_at = NOW(),
        status = CASE WHEN status = 'New' THEN 'Investigating' ELSE status END
    WHERE incident_id = p_incident_id;
    
    INSERT INTO incident_timeline (incident_id, event_timestamp, event_type, event_description, performed_by_user_id)
    VALUES (p_incident_id, NOW(), 'Investigation', 
            CONCAT('Incident assigned to user ID: ', p_assigned_to_user_id), 
            p_assigned_by_user_id);
END //

-- Procedure to close incident
CREATE PROCEDURE sp_close_incident(
    IN p_incident_id INT,
    IN p_closed_by_user_id INT,
    IN p_resolution_summary TEXT,
    IN p_root_cause TEXT
)
BEGIN
    UPDATE incidents 
    SET status = 'Closed',
        closed_at = NOW(),
        closed_by_user_id = p_closed_by_user_id,
        resolution_summary = p_resolution_summary,
        root_cause = p_root_cause
    WHERE incident_id = p_incident_id;
    
    INSERT INTO incident_timeline (incident_id, event_timestamp, event_type, event_description, performed_by_user_id)
    VALUES (p_incident_id, NOW(), 'Recovery', 'Incident closed', p_closed_by_user_id);
END //

DELIMITER ;

-- ============================================================================
-- TRIGGERS
-- ============================================================================

DELIMITER //

-- Trigger to log incident updates
CREATE TRIGGER trg_incidents_after_update
AFTER UPDATE ON incidents
FOR EACH ROW
BEGIN
    INSERT INTO audit_log (table_name, record_id, action_type, old_values, new_values)
    VALUES (
        'incidents',
        NEW.incident_id,
        'UPDATE',
        JSON_OBJECT(
            'status', OLD.status,
            'severity', OLD.severity,
            'assigned_to', OLD.assigned_to_user_id
        ),
        JSON_OBJECT(
            'status', NEW.status,
            'severity', NEW.severity,
            'assigned_to', NEW.assigned_to_user_id
        )
    );
END //

-- Trigger to automatically log timeline entry on status change
CREATE TRIGGER trg_incidents_status_change
AFTER UPDATE ON incidents
FOR EACH ROW
BEGIN
    IF OLD.status != NEW.status THEN
        INSERT INTO incident_timeline (incident_id, event_timestamp, event_type, event_description)
        VALUES (
            NEW.incident_id,
            NOW(),
            'Investigation',
            CONCAT('Status changed from ', OLD.status, ' to ', NEW.status)
        );
    END IF;
END //

-- Trigger to update incident systems_affected_count
CREATE TRIGGER trg_update_affected_count
AFTER INSERT ON incident_affected_assets
FOR EACH ROW
BEGIN
    UPDATE incidents 
    SET systems_affected_count = (
        SELECT COUNT(*) 
        FROM incident_affected_assets 
        WHERE incident_id = NEW.incident_id
    )
    WHERE incident_id = NEW.incident_id;
END //

DELIMITER ;

-- ============================================================================
-- INDEXES FOR PERFORMANCE
-- ============================================================================

-- Additional indexes for common queries
CREATE INDEX idx_incidents_date_severity ON incidents(detected_at, severity);
CREATE INDEX idx_incidents_status_assigned ON incidents(status, assigned_to_user_id);
CREATE INDEX idx_timeline_incident_date ON incident_timeline(incident_id, event_timestamp DESC);
CREATE INDEX idx_action_items_user_status ON action_items(assigned_to_user_id, status);

-- ============================================================================
-- END OF SCHEMA
-- ============================================================================
