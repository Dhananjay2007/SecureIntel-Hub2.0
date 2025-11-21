import nmap
import subprocess
import shutil
import asyncio
import json
import uuid
import subprocess
import xml.etree.ElementTree as ET
from datetime import datetime
from typing import List, Dict, Any, Optional
import logging
import tempfile
import os
import nmap3
import requests
from dataclasses import dataclass

logger = logging.getLogger(__name__)

@dataclass
class ScanConfiguration:
    """Scanner configuration settings"""
    nmap_options: List[str]
    nuclei_templates: List[str]
    nikto_options: List[str]
    openvas_config: Dict[str, Any]
    nessus_config: Dict[str, Any]

class NmapScanner:
    """Nmap integration for port scanning and service detection"""

    def __init__(self):
        # Ensure nmap is resolvable
        self.nmap_path = shutil.which("nmap")
        if not self.nmap_path:
            logger.warning("Nmap binary not found in PATH")
        # Prefer python-nmap PortScanner for structured results
        self.scanner = nmap.PortScanner()

    async def scan(self, targets: List[str], options: List[str] = None) -> Dict[str, Any]:
        """Execute Nmap scan"""
        try:
            if not self.nmap_path:
                return {
                    "scanner": "nmap",
                    "status": "failed",
                    "error": "Nmap binary not found in PATH",
                    "metadata": {
                        "engine": "python-nmap",
                        "timestamp": datetime.utcnow().isoformat()
                    }
                }

            results = {}
            # Reasonable defaults: TCP SYN, timing T4, no ping, top 1000 ports, version + default scripts
            default_args = "-sS -T4 -Pn --top-ports 1000 -sV -sC"
            scan_args = " ".join(options) if options else default_args

            for target in targets:
                logger.info(f"Starting Nmap scan for {target}")
                # Main scan via python-nmap
                scan_data = self.scanner.scan(hosts=target, arguments=scan_args)

                # Vuln scripts via subprocess to get XML or text output
                vuln_xml = await self._run_vuln_scripts(target)

                results[target] = {
                    "ports": scan_data,
                    "services": scan_data,            # version info included in scan_data
                    "vulnerabilities": vuln_xml,      # raw XML string; parse later if needed
                    "timestamp": datetime.utcnow().isoformat(),
                    "metadata": {
                        "engine": "python-nmap+subprocess",
                        "args": scan_args,
                        "target": target
                    }
                }

            return {
                "scanner": "nmap",
                "status": "completed",
                "results": results,
                "metadata": {
                    "engine": "python-nmap+subprocess",
                    "timestamp": datetime.utcnow().isoformat()
                }
            }

        except Exception as e:
            logger.error(f"Nmap scan failed: {str(e)}")
            return {
                "scanner": "nmap",
                "status": "failed",
                "error": str(e),
                "metadata": {
                    "engine": "python-nmap+subprocess",
                    "timestamp": datetime.utcnow().isoformat()
                }
            }

    async def _run_vuln_scripts(self, target: str) -> str:
        """Run Nmap vuln scripts via subprocess and return XML output as string"""
        cmd = [
            self.nmap_path or "nmap",
            "-Pn",
            "--script", "vuln",
            "-oX", "-",   # XML to stdout
            target
        ]
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE
        )
        stdout, stderr = await proc.communicate()
        if proc.returncode != 0:
            # Return stderr text so UI/debug can see reason
            return f"<error>{stderr.decode().strip()}</error>"
        return stdout.decode()

class NucleiScanner:
    """Nuclei integration for template-based vulnerability scanning"""
    
    def __init__(self):
        self.binary_path = self._find_nuclei_binary()
        
    def _find_nuclei_binary(self) -> str:
        """Find nuclei binary in system PATH"""
        import shutil
        nuclei_path = shutil.which("nuclei")
        if not nuclei_path:
            logger.warning("Nuclei binary not found in PATH")
            return None
        return nuclei_path
        
    async def scan(self, targets: List[str], templates: List[str] = None) -> Dict[str, Any]:
        """Execute Nuclei scan"""
        try:
            if not self.binary_path:
                return {
                    "scanner": "nuclei",
                    "status": "failed",
                    "error": "Nuclei binary not found"
                }
                
            results = {}
            default_templates = ["cves/", "vulnerabilities/", "misconfiguration/"]
            scan_templates = templates or default_templates
            
            for target in targets:
                logger.info(f"Starting Nuclei scan for {target}")
                
                # Create temporary output file
                with tempfile.NamedTemporaryFile(mode='w+', suffix='.json', delete=False) as tmp_file:
                    cmd = [
                        self.binary_path,
                        "-u", target,
                        "-t", ",".join(scan_templates),
                        "-json",
                        "-o", tmp_file.name
                    ]
                    
                    process = await asyncio.create_subprocess_exec(
                        *cmd,
                        stdout=asyncio.subprocess.PIPE,
                        stderr=asyncio.subprocess.PIPE
                    )
                    
                    stdout, stderr = await process.communicate()
                    
                    if process.returncode == 0:
                        # Read results from output file
                        with open(tmp_file.name, 'r') as f:
                            scan_results = []
                            for line in f:
                                if line.strip():
                                    scan_results.append(json.loads(line))
                        
                        results[target] = {
                            "findings": scan_results,
                            "timestamp": datetime.utcnow().isoformat()
                        }
                    else:
                        logger.error(f"Nuclei scan failed for {target}: {stderr.decode()}")
                        results[target] = {
                            "error": stderr.decode(),
                            "timestamp": datetime.utcnow().isoformat()
                        }
                    
                    # Cleanup
                    os.unlink(tmp_file.name)
                    
            return {
                "scanner": "nuclei",
                "status": "completed",
                "results": results
            }
            
        except Exception as e:
            logger.error(f"Nuclei scan failed: {str(e)}")
            return {
                "scanner": "nuclei",
                "status": "failed",
                "error": str(e)
            }

class NiktoScanner:
    """Nikto integration for web vulnerability scanning"""
    
    def __init__(self):
        self.binary_path = self._find_nikto_binary()
        
    def _find_nikto_binary(self) -> str:
        """Find nikto binary in system PATH"""
        import shutil
        nikto_path = shutil.which("nikto")
        if not nikto_path:
            logger.warning("Nikto binary not found in PATH")
            return None
        return nikto_path
        
    async def scan(self, targets: List[str], options: List[str] = None) -> Dict[str, Any]:
        """Execute Nikto scan"""
        try:
            if not self.binary_path:
                return {
                    "scanner": "nikto",
                    "status": "failed",
                    "error": "Nikto binary not found"
                }
                
            results = {}
            default_options = ["-Format", "json", "-Plugins", "@@ALL"]
            scan_options = options or default_options
            
            for target in targets:
                logger.info(f"Starting Nikto scan for {target}")
                
                with tempfile.NamedTemporaryFile(mode='w+', suffix='.json', delete=False) as tmp_file:
                    cmd = [
                        self.binary_path,
                        "-h", target,
                        "-output", tmp_file.name
                    ] + scan_options
                    
                    process = await asyncio.create_subprocess_exec(
                        *cmd,
                        stdout=asyncio.subprocess.PIPE,
                        stderr=asyncio.subprocess.PIPE
                    )
                    
                    stdout, stderr = await process.communicate()
                    
                    if process.returncode == 0:
                        # Read results
                        with open(tmp_file.name, 'r') as f:
                            try:
                                scan_results = json.load(f)
                            except json.JSONDecodeError:
                                # Fallback to text parsing if JSON fails
                                f.seek(0)
                                scan_results = {"raw_output": f.read()}
                        
                        results[target] = {
                            "findings": scan_results,
                            "timestamp": datetime.utcnow().isoformat()
                        }
                    else:
                        results[target] = {
                            "error": stderr.decode(),
                            "timestamp": datetime.utcnow().isoformat()
                        }
                    
                    # Cleanup
                    os.unlink(tmp_file.name)
                    
            return {
                "scanner": "nikto",
                "status": "completed",
                "results": results
            }
            
        except Exception as e:
            logger.error(f"Nikto scan failed: {str(e)}")
            return {
                "scanner": "nikto",
                "status": "failed",
                "error": str(e)
            }

class OpenVASScanner:
    """OpenVAS integration via GMP (Greenbone Management Protocol)"""
    
    def __init__(self, config: Dict[str, Any]):
        self.host = config.get("host", "localhost")
        self.port = config.get("port", 9390)
        self.username = config.get("username")
        self.password = config.get("password")
        
    async def scan(self, targets: List[str]) -> Dict[str, Any]:
        """Execute OpenVAS scan"""
        try:
            # This is a simplified implementation
            # In production, use python-gvm library for full integration
            logger.info(f"Starting OpenVAS scan for targets: {targets}")
            
            # Mock implementation for demo
            results = {}
            for target in targets:
                results[target] = {
                    "scan_id": str(uuid.uuid4()),
                    "status": "completed",
                    "vulnerabilities": [
                        {
                            "name": "Sample OpenVAS Finding",
                            "severity": "Medium",
                            "description": "OpenVAS vulnerability finding for demonstration",
                            "solution": "Apply security patches"
                        }
                    ],
                    "timestamp": datetime.utcnow().isoformat()
                }
            
            return {
                "scanner": "openvas",
                "status": "completed",
                "results": results
            }
            
        except Exception as e:
            logger.error(f"OpenVAS scan failed: {str(e)}")
            return {
                "scanner": "openvas",
                "status": "failed",
                "error": str(e)
            }

class NessusScanner:
    """Nessus integration via REST API"""
    
    def __init__(self, config: Dict[str, Any]):
        self.host = config.get("host", "localhost")
        self.port = config.get("port", 8834)
        self.access_key = config.get("access_key")
        self.secret_key = config.get("secret_key")
        self.base_url = f"https://{self.host}:{self.port}"
        
    async def scan(self, targets: List[str]) -> Dict[str, Any]:
        """Execute Nessus scan"""
        try:
            logger.info(f"Starting Nessus scan for targets: {targets}")
            
            # Mock implementation for demo
            results = {}
            for target in targets:
                results[target] = {
                    "scan_id": str(uuid.uuid4()),
                    "status": "completed",
                    "vulnerabilities": [
                        {
                            "plugin_name": "Sample Nessus Plugin",
                            "severity": "High",
                            "description": "Nessus vulnerability finding for demonstration",
                            "solution": "Update software to latest version"
                        }
                    ],
                    "timestamp": datetime.utcnow().isoformat()
                }
            
            return {
                "scanner": "nessus",
                "status": "completed",
                "results": results
            }
            
        except Exception as e:
            logger.error(f"Nessus scan failed: {str(e)}")
            return {
                "scanner": "nessus",
                "status": "failed",
                "error": str(e)
            }

class ScannerOrchestrator:
    """Orchestrates multiple vulnerability scanners"""
    
    def __init__(self):
        self.scanners = {}
        self.active_scans = {}
        self._initialize_scanners()
        
    def _initialize_scanners(self):
        """Initialize all available scanners"""
        self.scanners["nmap"] = NmapScanner()
        self.scanners["nuclei"] = NucleiScanner()
        self.scanners["nikto"] = NiktoScanner()
        
        # Initialize OpenVAS and Nessus with config
        openvas_config = {
            "host": os.getenv("OPENVAS_HOST", "localhost"),
            "username": os.getenv("OPENVAS_USER"),
            "password": os.getenv("OPENVAS_PASS")
        }
        self.scanners["openvas"] = OpenVASScanner(openvas_config)
        
        nessus_config = {
            "host": os.getenv("NESSUS_HOST", "localhost"),
            "access_key": os.getenv("NESSUS_ACCESS_KEY"),
            "secret_key": os.getenv("NESSUS_SECRET_KEY")
        }
        self.scanners["nessus"] = NessusScanner(nessus_config)
        
    async def initiate_scan(
        self, 
        targets: List[str], 
        scan_types: List[str], 
        priority: str = "medium"
    ) -> str:
        """Initiate a new vulnerability scan"""
        scan_id = str(uuid.uuid4())

        scan_config = {
            "scan_id": scan_id,
            "targets": targets,
            "scan_types": scan_types,
            "priority": priority,
            "status": "initiated",
            "timestamp": datetime.utcnow().isoformat(),
            "results": {},
            "vulnerabilities": [],
            "assets": [],
            "metadata": {
                "orchestrator": "SecureIntel-Hub",
                "created_at": datetime.utcnow().isoformat()
            }
        }

        self.active_scans[scan_id] = scan_config
        logger.info(f"Initiated scan {scan_id} for targets: {targets}")
        
        return scan_id
        
    async def execute_scan_pipeline(self, scan_id: str) -> Dict[str, Any]:
        """Execute the complete scan pipeline"""
        try:
            if scan_id not in self.active_scans:
                raise ValueError(f"Scan {scan_id} not found")
                
            scan_config = self.active_scans[scan_id]
            scan_config["status"] = "running"
            
            targets = scan_config["targets"]
            scan_types = scan_config["scan_types"]
            
            results = {}
            
            # Execute scans in parallel
            tasks = []
            for scan_type in scan_types:
                if scan_type in self.scanners:
                    scanner = self.scanners[scan_type]
                    task = asyncio.create_task(
                        scanner.scan(targets),
                        name=f"{scan_type}_scan"
                    )
                    tasks.append(task)
                    
            # Wait for all scans to complete
            scan_results = await asyncio.gather(*tasks, return_exceptions=True)
            
            # Process results
            for i, result in enumerate(scan_results):
                if isinstance(result, Exception):
                    logger.error(f"Scanner task failed: {str(result)}")
                    continue
                    
                scanner_name = result.get("scanner", f"unknown_{i}")
                results[scanner_name] = result
                
            # Normalize and merge results
            normalized_results = await self._normalize_results(results)

            
            # Update scan status
            scan_config["status"] = "completed"
            scan_config["results"] = normalized_results
            scan_config["completed_at"] = datetime.utcnow().isoformat()
            scan_config["metadata"] = {
                "orchestrator": "SecureIntel-Hub",
                "completed_at": scan_config["completed_at"],
                "scanner_versions": {
                    "nmap": "python-nmap+subprocess"  # optionally fill dynamically
                }
            }
            return scan_config
            
        except Exception as e:
            logger.error(f"Scan pipeline failed for {scan_id}: {str(e)}")
            if scan_id in self.active_scans:
                self.active_scans[scan_id]["status"] = "failed"
                self.active_scans[scan_id]["error"] = str(e)
            raise
            
    async def _normalize_results(self, raw_results: Dict[str, Any]) -> Dict[str, Any]:
        """Normalize results from different scanners into common format"""
        normalized = {
            "vulnerabilities": [],
            "assets": {},
            "summary": {
                "total_vulnerabilities": 0,
                "critical": 0,
                "high": 0,
                "medium": 0,
                "low": 0,
                "info": 0
            }
        }

        for scanner_name, scanner_results in raw_results.items():
            if scanner_results.get("status") != "completed":
                continue
                
            results = scanner_results.get("results", {})
            
            for target, target_results in results.items():
                if target not in normalized["assets"]:
                    normalized["assets"][target] = {
                        "target": target,
                        "scanners": [],
                        "services": [],
                        "vulnerabilities": []
                    }
                    
                normalized["assets"][target]["scanners"].append(scanner_name)
                
                # Extract vulnerabilities based on scanner type
                vulns = self._extract_vulnerabilities(scanner_name, target_results)
                normalized["assets"][target]["vulnerabilities"].extend(vulns)
                normalized["vulnerabilities"].extend(vulns)
                
        # Update summary counts
        for vuln in normalized["vulnerabilities"]:
            severity = vuln.get("severity", "info").lower()
            if severity in normalized["summary"]:
                normalized["summary"][severity] += 1
            normalized["summary"]["total_vulnerabilities"] += 1
        normalized.setdefault("metadata", {})
        return normalized
        
    def _extract_vulnerabilities(self, scanner_name: str, results: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Extract vulnerabilities from scanner-specific results"""
        vulnerabilities = []
        
        if scanner_name == "nmap":
            # Extract from Nmap results
            if "vulnerabilities" in results:
                vulns = results["vulnerabilities"]
                # Process Nmap vulnerability script results
                for vuln_data in vulns if isinstance(vulns, list) else [vulns]:
                    vulnerabilities.append({
                        "scanner": "nmap",
                        "id": f"nmap_{len(vulnerabilities)}",
                        "title": "Network Vulnerability",
                        "severity": "medium",
                        "description": str(vuln_data),
                        "timestamp": results.get("timestamp")
                    })
                    
        elif scanner_name == "nuclei":
            # Extract from Nuclei results
            findings = results.get("findings", [])
            for finding in findings:
                vulnerabilities.append({
                    "scanner": "nuclei",
                    "id": finding.get("template-id", "unknown"),
                    "title": finding.get("info", {}).get("name", "Unknown"),
                    "severity": finding.get("info", {}).get("severity", "info"),
                    "description": finding.get("info", {}).get("description", ""),
                    "matched_at": finding.get("matched-at"),
                    "timestamp": results.get("timestamp")
                })
                
        elif scanner_name == "nikto":
            # Extract from Nikto results
            findings = results.get("findings", {})
            if isinstance(findings, dict) and "vulnerabilities" in findings:
                for vuln in findings["vulnerabilities"]:
                    vulnerabilities.append({
                        "scanner": "nikto",
                        "id": f"nikto_{vuln.get('id', len(vulnerabilities))}",
                        "title": vuln.get("msg", "Web Vulnerability"),
                        "severity": "medium",
                        "description": vuln.get("msg", ""),
                        "uri": vuln.get("uri"),
                        "timestamp": results.get("timestamp")
                    })
                    
        return vulnerabilities
        
    def get_scan_status(self, scan_id: str) -> Dict[str, Any]:
        """Get current scan status"""
        if scan_id not in self.active_scans:
            return {"error": "Scan not found"}
            
        return self.active_scans[scan_id]
        
    def health_check(self) -> bool:
        """Check if orchestrator is healthy"""
        try:
            # Check if essential scanners are available
            essential_scanners = ["nmap"]
            for scanner in essential_scanners:
                if scanner not in self.scanners:
                    return False
            return True
        except Exception:
            return False
