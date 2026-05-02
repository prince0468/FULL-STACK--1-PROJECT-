<?php

$host = 'localhost';
$dbname = 'sims_db';
$username = 'root';
$password = 'your_password_here';  

// Set response header
header('Content-Type: application/json');

// Enable CORS (for local testing)
header('Access-Control-Allow-Origin: *');
header('Access-Control-Allow-Methods: POST, GET, OPTIONS');
header('Access-Control-Allow-Headers: Content-Type');

if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
    exit(0);
}

try {
    // Connect to database
    $pdo = new PDO("mysql:host=$host;dbname=$dbname;charset=utf8mb4", $username, $password);
    $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    
    if ($_SERVER['REQUEST_METHOD'] === 'POST') {
        // Get JSON data from request
        $json = file_get_contents('php://input');
        $data = json_decode($json, true);
        
        // Extract form data
        $title = $data['title'];
        $description = $data['description'];
        $category_id = $data['category_id'];
        $severity = $data['severity'];
        $detected_at = $data['detected_at'];
        $reported_by = $data['reported_by_user_id'];
        $assigned_to = $data['assigned_to_user_id'] ?? null;
        $attack_vector = $data['attack_vector'] ?? null;
        $data_compromised = $data['data_compromised'] ? 1 : 0;
        
        // Call stored procedure to create incident
        $stmt = $pdo->prepare("CALL sp_create_incident(?, ?, ?, ?, ?, ?, @incident_id)");
        $stmt->execute([
            $title,
            $description,
            $category_id,
            $severity,
            $detected_at,
            $reported_by
        ]);
        
        // Get the generated incident ID
        $result = $pdo->query("SELECT @incident_id as incident_id")->fetch(PDO::FETCH_ASSOC);
        $incident_id = $result['incident_id'];
        
        // Get the incident number
        $stmt = $pdo->prepare("SELECT incident_number FROM incidents WHERE incident_id = ?");
        $stmt->execute([$incident_id]);
        $incident = $stmt->fetch(PDO::FETCH_ASSOC);
        
        // Update additional fields if provided
        if ($assigned_to || $attack_vector) {
            $update_sql = "UPDATE incidents SET ";
            $update_params = [];
            
            if ($assigned_to) {
                $update_sql .= "assigned_to_user_id = ?, ";
                $update_params[] = $assigned_to;
            }
            
            if ($attack_vector) {
                $update_sql .= "attack_vector = ?, ";
                $update_params[] = $attack_vector;
            }
            
            $update_sql .= "data_compromised = ? WHERE incident_id = ?";
            $update_params[] = $data_compromised;
            $update_params[] = $incident_id;
            
            $stmt = $pdo->prepare($update_sql);
            $stmt->execute($update_params);
        }
        
        // Handle affected assets if provided
        if (!empty($data['affected_assets'])) {
            foreach ($data['affected_assets'] as $asset_name) {
                // Find asset by name
                $stmt = $pdo->prepare("SELECT asset_id FROM assets WHERE asset_name = ? LIMIT 1");
                $stmt->execute([$asset_name]);
                $asset = $stmt->fetch(PDO::FETCH_ASSOC);
                
                if ($asset) {
                    // Link asset to incident
                    $stmt = $pdo->prepare("INSERT INTO incident_affected_assets (incident_id, asset_id, impact_level) VALUES (?, ?, 'High')");
                    $stmt->execute([$incident_id, $asset['asset_id']]);
                }
            }
        }
        
        // Return success response
        echo json_encode([
            'success' => true,
            'incident_id' => $incident_id,
            'incident_number' => $incident['incident_number'],
            'message' => 'Incident created successfully!'
        ]);
        
    } elseif ($_SERVER['REQUEST_METHOD'] === 'GET') {
        // Get all active incidents for dashboard
        $action = $_GET['action'] ?? 'incidents';
        
        if ($action === 'incidents') {
            $stmt = $pdo->query("SELECT * FROM v_active_incidents ORDER BY detected_at DESC");
            $incidents = $stmt->fetchAll(PDO::FETCH_ASSOC);
            
            echo json_encode([
                'success' => true,
                'data' => $incidents
            ]);
        } elseif ($action === 'stats') {
            // Get dashboard statistics
            $stmt = $pdo->query("
                SELECT 
                    COUNT(*) as total_incidents,
                    SUM(CASE WHEN status IN ('New', 'Investigating', 'Contained') THEN 1 ELSE 0 END) as open_incidents,
                    SUM(CASE WHEN status = 'Closed' THEN 1 ELSE 0 END) as closed_incidents,
                    SUM(CASE WHEN severity = 'Critical' THEN 1 ELSE 0 END) as critical_incidents
                FROM incidents
            ");
            $stats = $stmt->fetch(PDO::FETCH_ASSOC);
            
            echo json_encode([
                'success' => true,
                'data' => $stats
            ]);
        }
    }
    
} catch (PDOException $e) {
    // Return error response
    echo json_encode([
        'success' => false,
        'error' => 'Database error: ' . $e->getMessage()
    ]);
} catch (Exception $e) {
    echo json_encode([
        'success' => false,
        'error' => $e->getMessage()
    ]);
}
?>
