import sqlite3
import aiosqlite
import json
import uuid
import logging
from datetime import datetime, timedelta
from typing import List, Dict, Any, Optional
from dataclasses import dataclass
import hashlib
import os

logger = logging.getLogger(__name__)

@dataclass
class ScanRecord:
    """Scan record data structure"""
    scan_id: str
    targets: List[str]
    scan_types: List[str]
    status: str
    results: Dict[str, Any]
    created_at: str
    completed_at: Optional[str] = None
    requester_token: Optional[str] = None

class DatabaseManager:
    """Manages SQLite database operations"""
    
    def __init__(self, db_path: str = "./secureintel_hub.db"):
        self.db_path = db_path
        self.connection = None
        
    async def initialize(self):
        """Initialize database and create tables"""
        try:
            # Create database directory if it doesn't exist
            os.makedirs(os.path.dirname(self.db_path) if os.path.dirname(self.db_path) else ".", exist_ok=True)
            
            # Create tables
            await self._create_tables()
            
            # Create indexes for performance
            await self._create_indexes()
            
            logger.info(f"Database initialized at {self.db_path}")
            
        except Exception as e:
            logger.error(f"Failed to initialize database: {str(e)}")
            raise
            
    async def _create_tables(self):
        """Create database tables"""
        async with aiosqlite.connect(self.db_path) as db:
            # Scan requests table
            await db.execute("""
                CREATE TABLE IF NOT EXISTS scan_requests (
                    scan_id TEXT PRIMARY KEY,
                    targets TEXT NOT NULL,
                    scan_types TEXT NOT NULL,
                    priority TEXT DEFAULT 'medium',
                    status TEXT DEFAULT 'initiated',
                    requester_token TEXT,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)
            
            # Scan results table
            await db.execute("""
                CREATE TABLE IF NOT EXISTS scan_results (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id TEXT NOT NULL,
                    target TEXT NOT NULL,
                    scanner TEXT NOT NULL,
                    vulnerabilities TEXT,
                    metadata TEXT,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY (scan_id) REFERENCES scan_requests (scan_id)
                )
            """)
            
            # Vulnerabilities table
            await db.execute("""
                CREATE TABLE IF NOT EXISTS vulnerabilities (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    vuln_id TEXT UNIQUE,
                    scan_id TEXT NOT NULL,
                    target TEXT NOT NULL,
                    scanner TEXT NOT NULL,
                    title TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    description TEXT,
                    solution TEXT,
                    cvss_score REAL,
                    cve_id TEXT,
                    first_detected TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    last_detected TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    status TEXT DEFAULT 'open',
                    FOREIGN KEY (scan_id) REFERENCES scan_requests (scan_id)
                )
            """)
            
            # Query audit table
            await db.execute("""
                CREATE TABLE IF NOT EXISTS query_audit (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    query_id TEXT UNIQUE DEFAULT (lower(hex(randomblob(16)))),
                    query_text TEXT NOT NULL,
                    query_context TEXT,
                    response TEXT,
                    sources TEXT,
                    confidence REAL,
                    requester_token TEXT,
                    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    processing_time REAL
                )
            """)
            
            # Provenance certificates table  
            await db.execute("""
                CREATE TABLE IF NOT EXISTS provenance_certificates (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    cert_id TEXT UNIQUE DEFAULT (lower(hex(randomblob(16)))),
                    scan_ids TEXT NOT NULL,
                    report_path TEXT,
                    digital_signature TEXT,
                    hash_algorithm TEXT DEFAULT 'SHA256',
                    content_hash TEXT,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    requester_token TEXT,
                    metadata TEXT
                )
            """)
            
            # Assets table
            await db.execute("""
                CREATE TABLE IF NOT EXISTS assets (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    asset_id TEXT UNIQUE,
                    hostname TEXT,
                    ip_address TEXT,
                    asset_type TEXT,
                    operating_system TEXT,
                    services TEXT,
                    criticality TEXT DEFAULT 'medium',
                    first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    metadata TEXT
                )
            """)
            
            # Threat intelligence table
            await db.execute("""
                CREATE TABLE IF NOT EXISTS threat_intelligence (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    intel_id TEXT UNIQUE,
                    intel_type TEXT NOT NULL,
                    indicator_value TEXT NOT NULL,
                    threat_type TEXT,
                    confidence REAL,
                    source TEXT,
                    first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    metadata TEXT
                )
            """)
            
            # Attack paths table (for Neo4j-style data in SQLite)
            await db.execute("""
                CREATE TABLE IF NOT EXISTS attack_paths (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    path_id TEXT UNIQUE,
                    source_asset TEXT NOT NULL,
                    target_asset TEXT NOT NULL,
                    path_data TEXT,
                    risk_score REAL,
                    attack_techniques TEXT,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)
            
            await db.commit()
            
    async def _create_indexes(self):
        """Create database indexes for performance"""
        async with aiosqlite.connect(self.db_path) as db:
            indexes = [
                "CREATE INDEX IF NOT EXISTS idx_scan_requests_status ON scan_requests(status)",
                "CREATE INDEX IF NOT EXISTS idx_scan_requests_created ON scan_requests(created_at)",
                "CREATE INDEX IF NOT EXISTS idx_scan_results_scan_id ON scan_results(scan_id)",
                "CREATE INDEX IF NOT EXISTS idx_vulnerabilities_scan_id ON vulnerabilities(scan_id)",
                "CREATE INDEX IF NOT EXISTS idx_vulnerabilities_severity ON vulnerabilities(severity)",
                "CREATE INDEX IF NOT EXISTS idx_vulnerabilities_status ON vulnerabilities(status)",
                "CREATE INDEX IF NOT EXISTS idx_query_audit_timestamp ON query_audit(timestamp)",
                "CREATE INDEX IF NOT EXISTS idx_assets_ip ON assets(ip_address)",
                "CREATE INDEX IF NOT EXISTS idx_threat_intel_type ON threat_intelligence(intel_type)",
                "CREATE INDEX IF NOT EXISTS idx_attack_paths_source ON attack_paths(source_asset)",
                "CREATE INDEX IF NOT EXISTS idx_attack_paths_target ON attack_paths(target_asset)"
            ]
            
            for index_sql in indexes:
                await db.execute(index_sql)
                
            await db.commit()
            
    async def store_scan_request(self, scan_id: str, scan_data: Dict[str, Any], requester_token: str):
        """Store scan request in database"""
        try:
            async with aiosqlite.connect(self.db_path) as db:
                await db.execute("""
                    INSERT INTO scan_requests 
                    (scan_id, targets, scan_types, priority, requester_token)
                    VALUES (?, ?, ?, ?, ?)
                """, (
                    scan_id,
                    json.dumps(scan_data.get("targets", [])),
                    json.dumps(scan_data.get("scan_types", [])),
                    scan_data.get("priority", "medium"),
                    requester_token
                ))
                await db.commit()
                
        except Exception as e:
            logger.error(f"Failed to store scan request: {str(e)}")
            raise
            
    async def update_scan_status(self, scan_id: str, status: str, results: Optional[Dict[str, Any]] = None):
        """Update scan status and results"""
        try:
            async with aiosqlite.connect(self.db_path) as db:
                if results:
                    # Store detailed results
                    await self._store_scan_results(db, scan_id, results)
                    
                    # Update scan request status
                    await db.execute("""
                        UPDATE scan_requests 
                        SET status = ?, updated_at = CURRENT_TIMESTAMP
                        WHERE scan_id = ?
                    """, (status, scan_id))
                    
                    if status == "completed":
                        await db.execute("""
                            UPDATE scan_requests 
                            SET updated_at = CURRENT_TIMESTAMP
                            WHERE scan_id = ?
                        """, (scan_id,))
                else:
                    await db.execute("""
                        UPDATE scan_requests 
                        SET status = ?, updated_at = CURRENT_TIMESTAMP
                        WHERE scan_id = ?
                    """, (status, scan_id))
                
                await db.commit()
                
        except Exception as e:
            logger.error(f"Failed to update scan status: {str(e)}")
            raise
            
    async def _store_scan_results(self, db: aiosqlite.Connection, scan_id: str, results: Dict[str, Any]):
        """Store detailed scan results"""
        try:
            # Store vulnerabilities
            vulnerabilities = results.get("vulnerabilities", [])
            for vuln in vulnerabilities:
                vuln_id = vuln.get("id", str(uuid.uuid4()))
                
                await db.execute("""
                    INSERT OR REPLACE INTO vulnerabilities
                    (vuln_id, scan_id, target, scanner, title, severity, description, 
                     solution, cvss_score, cve_id, status)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    vuln_id,
                    scan_id,
                    vuln.get("target", "unknown"),
                    vuln.get("scanner", "unknown"),
                    vuln.get("title", "Unknown Vulnerability"),
                    vuln.get("severity", "info"),
                    vuln.get("description", ""),
                    vuln.get("solution", ""),
                    vuln.get("cvss_score"),
                    vuln.get("cve_id"),
                    "open"
                ))
            
            # Store asset information
            assets = results.get("assets", {})
            for target, asset_info in assets.items():
                asset_id = hashlib.sha256(target.encode()).hexdigest()[:16]
                
                await db.execute("""
                    INSERT OR REPLACE INTO assets
                    (asset_id, hostname, ip_address, asset_type, services, metadata, last_seen)
                    VALUES (?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
                """, (
                    asset_id,
                    target if not target.replace(".", "").isdigit() else None,
                    target if target.replace(".", "").isdigit() else None,
                    "host",
                    json.dumps(asset_info.get("services", [])),
                    json.dumps(asset_info)
                ))
                
        except Exception as e:
            logger.error(f"Failed to store scan results: {str(e)}")
            raise
            
    async def get_scan_results(self, scan_id: str) -> Optional[Dict[str, Any]]:
        """Get scan results by ID"""
        try:
            async with aiosqlite.connect(self.db_path) as db:
                # Get scan request
                async with db.execute("""
                    SELECT * FROM scan_requests WHERE scan_id = ?
                """, (scan_id,)) as cursor:
                    scan_data = await cursor.fetchone()
                    
                if not scan_data:
                    return None
                
                # Get vulnerabilities
                async with db.execute("""
                    SELECT * FROM vulnerabilities WHERE scan_id = ?
                """, (scan_id,)) as cursor:
                    vulns = await cursor.fetchall()
                    
                # Get assets
                async with db.execute("""
                    SELECT DISTINCT a.* FROM assets a
                    JOIN vulnerabilities v ON a.hostname = v.target OR a.ip_address = v.target
                    WHERE v.scan_id = ?
                """, (scan_id,)) as cursor:
                    assets = await cursor.fetchall()
                
                # Format response
                columns = [desc[0] for desc in cursor.description] if cursor.description else []
                
                return {
                    "scan_id": scan_data[0],
                    "targets": json.loads(scan_data[1]),
                    "scan_types": json.loads(scan_data[2]),
                    "status": scan_data[4],
                    "created_at": scan_data[6],
                    "updated_at": scan_data[7],
                    "vulnerabilities": [dict(zip([
                        "id", "vuln_id", "scan_id", "target", "scanner", "title", 
                        "severity", "description", "solution", "cvss_score", "cve_id",
                        "first_detected", "last_detected", "status"
                    ], vuln)) for vuln in vulns],
                    "assets": [dict(zip([
                        "id", "asset_id", "hostname", "ip_address", "asset_type",
                        "operating_system", "services", "criticality", "first_seen",
                        "last_seen", "metadata"
                    ], asset)) for asset in assets]
                }
                
        except Exception as e:
            logger.error(f"Failed to get scan results: {str(e)}")
            return None
            
    async def list_scans(self, status: Optional[str] = None, limit: int = 50, offset: int = 0) -> List[Dict[str, Any]]:
        """List scans with optional filtering"""
        try:
            async with aiosqlite.connect(self.db_path) as db:
                if status:
                    query = """
                        SELECT scan_id, targets, scan_types, priority, status, created_at, updated_at
                        FROM scan_requests 
                        WHERE status = ?
                        ORDER BY created_at DESC 
                        LIMIT ? OFFSET ?
                    """
                    params = (status, limit, offset)
                else:
                    query = """
                        SELECT scan_id, targets, scan_types, priority, status, created_at, updated_at
                        FROM scan_requests 
                        ORDER BY created_at DESC 
                        LIMIT ? OFFSET ?
                    """
                    params = (limit, offset)
                
                async with db.execute(query, params) as cursor:
                    rows = await cursor.fetchall()
                    
                return [
                    {
                        "scan_id": row[0],
                        "targets": json.loads(row[1]),
                        "scan_types": json.loads(row[2]),
                        "priority": row[3],
                        "status": row[4],
                        "created_at": row[5],
                        "updated_at": row[6]
                    }
                    for row in rows
                ]
                
        except Exception as e:
            logger.error(f"Failed to list scans: {str(e)}")
            return []
            
    async def store_query(self, query_data: Dict[str, Any], response: Dict[str, Any], requester_token: str):
        """Store query audit information"""
        try:
            async with aiosqlite.connect(self.db_path) as db:
                await db.execute("""
                    INSERT INTO query_audit 
                    (query_text, query_context, response, sources, confidence, requester_token)
                    VALUES (?, ?, ?, ?, ?, ?)
                """, (
                    query_data.get("query", ""),
                    query_data.get("context", ""),
                    json.dumps(response),
                    json.dumps(response.get("sources", [])),
                    response.get("confidence", 0.0),
                    requester_token
                ))
                await db.commit()
                
        except Exception as e:
            logger.error(f"Failed to store query: {str(e)}")
            
    async def get_dashboard_stats(self) -> Dict[str, Any]:
        """Get dashboard statistics"""
        try:
            async with aiosqlite.connect(self.db_path) as db:
                stats = {}
                
                # Total scans
                async with db.execute("SELECT COUNT(*) FROM scan_requests") as cursor:
                    stats["total_scans"] = (await cursor.fetchone())[0]
                
                # Scans by status
                async with db.execute("""
                    SELECT status, COUNT(*) FROM scan_requests GROUP BY status
                """) as cursor:
                    status_counts = await cursor.fetchall()
                    stats["scans_by_status"] = dict(status_counts)
                
                # Total vulnerabilities
                async with db.execute("SELECT COUNT(*) FROM vulnerabilities") as cursor:
                    stats["total_vulnerabilities"] = (await cursor.fetchone())[0]
                
                # Vulnerabilities by severity
                async with db.execute("""
                    SELECT severity, COUNT(*) FROM vulnerabilities GROUP BY severity
                """) as cursor:
                    severity_counts = await cursor.fetchall()
                    stats["vulnerabilities_by_severity"] = dict(severity_counts)
                
                # Recent activity (last 24 hours)
                async with db.execute("""
                    SELECT COUNT(*) FROM scan_requests 
                    WHERE created_at > datetime('now', '-24 hours')
                """) as cursor:
                    stats["recent_scans"] = (await cursor.fetchone())[0]
                
                # Top targets
                async with db.execute("""
                    SELECT target, COUNT(*) as count FROM vulnerabilities 
                    GROUP BY target ORDER BY count DESC LIMIT 10
                """) as cursor:
                    top_targets = await cursor.fetchall()
                    stats["top_targets"] = [{"target": t[0], "count": t[1]} for t in top_targets]
                
                return stats
                
        except Exception as e:
            logger.error(f"Failed to get dashboard stats: {str(e)}")
            return {}
            
    async def get_report_data(self, scan_ids: List[str]) -> Dict[str, Any]:
        """Get data for report generation"""
        try:
            async with aiosqlite.connect(self.db_path) as db:
                report_data = {
                    "scans": [],
                    "vulnerabilities": [],
                    "assets": [],
                    "summary": {}
                }
                
                placeholders = ",".join(["?" for _ in scan_ids])
                
                # Get scan information
                async with db.execute(f"""
                    SELECT * FROM scan_requests WHERE scan_id IN ({placeholders})
                """, scan_ids) as cursor:
                    scans = await cursor.fetchall()
                    report_data["scans"] = [dict(zip([
                        "scan_id", "targets", "scan_types", "priority", "status",
                        "requester_token", "created_at", "updated_at"
                    ], scan)) for scan in scans]
                
                # Get vulnerabilities
                async with db.execute(f"""
                    SELECT * FROM vulnerabilities WHERE scan_id IN ({placeholders})
                """, scan_ids) as cursor:
                    vulns = await cursor.fetchall()
                    report_data["vulnerabilities"] = [dict(zip([
                        "id", "vuln_id", "scan_id", "target", "scanner", "title",
                        "severity", "description", "solution", "cvss_score", "cve_id",
                        "first_detected", "last_detected", "status"
                    ], vuln)) for vuln in vulns]
                
                # Generate summary
                report_data["summary"] = {
                    "total_scans": len(report_data["scans"]),
                    "total_vulnerabilities": len(report_data["vulnerabilities"]),
                    "severity_breakdown": {},
                    "generated_at": self.get_timestamp()
                }
                
                # Count by severity
                for vuln in report_data["vulnerabilities"]:
                    severity = vuln["severity"]
                    report_data["summary"]["severity_breakdown"][severity] = \
                        report_data["summary"]["severity_breakdown"].get(severity, 0) + 1
                
                return report_data
                
        except Exception as e:
            logger.error(f"Failed to get report data: {str(e)}")
            return {}
            
    async def health_check(self) -> bool:
        """Check database health"""
        try:
            async with aiosqlite.connect(self.db_path) as db:
                await db.execute("SELECT 1")
                return True
        except Exception:
            return False
            
    async def close(self):
        """Close database connections"""
        # SQLite connections are closed automatically with context managers
        pass
        
    def get_timestamp(self) -> str:
        """Get current timestamp"""
        return datetime.utcnow().isoformat()
