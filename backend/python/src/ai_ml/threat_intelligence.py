import asyncio
import logging
from typing import Dict, Any, List, Optional
from datetime import datetime, timedelta
import json
import hashlib
import requests
from collections import defaultdict

logger = logging.getLogger(__name__)

class ThreatIntelligenceEngine:
    """Manages threat intelligence enrichment and analysis"""

    def __init__(self):
        self.cve_cache = {}
        self.mitre_attack_data = {}
        self.ioc_database = {}
        self.threat_feeds = []

        # Initialize threat intelligence sources
        self._initialize_threat_sources()

    def _initialize_threat_sources(self):
        """Initialize threat intelligence data sources"""
        try:
            # Load MITRE ATT&CK data
            self._load_mitre_attack()

            # Load CVE data
            self._load_cve_database()

            # Load IOC feeds
            self._load_ioc_feeds()

            logger.info("Threat intelligence sources initialized")

        except Exception as e:
            logger.error(f"Failed to initialize threat sources: {str(e)}")

    def _load_mitre_attack(self):
        """Load MITRE ATT&CK framework data"""
        # Mock MITRE ATT&CK data for demonstration
        self.mitre_attack_data = {
            "T1055": {
                "technique_id": "T1055",
                "technique_name": "Process Injection",
                "tactic": "Defense Evasion",
                "description": "Adversaries may inject code into processes to evade detection",
                "platforms": ["Windows", "Linux", "macOS"],
                "data_sources": ["Process monitoring", "API monitoring"],
                "mitigations": [
                    "Behavior Prevention on Endpoint",
                    "Privileged Account Management"
                ],
                "detection": "Monitor for suspicious process behavior and API calls"
            },
            "T1190": {
                "technique_id": "T1190",
                "technique_name": "Exploit Public-Facing Application",
                "tactic": "Initial Access",
                "description": "Adversaries may exploit vulnerabilities in public-facing applications",
                "platforms": ["Linux", "Windows", "Network"],
                "data_sources": ["Application logs", "Network traffic"],
                "mitigations": [
                    "Application Isolation and Sandboxing",
                    "Exploit Protection",
                    "Network Segmentation",
                    "Update Software"
                ],
                "detection": "Monitor for unusual network traffic and application behavior"
            },
            "T1059": {
                "technique_id": "T1059",
                "technique_name": "Command and Scripting Interpreter",
                "tactic": "Execution",
                "description": "Adversaries may abuse command interpreters to execute commands",
                "platforms": ["Linux", "macOS", "Windows"],
                "data_sources": ["Process monitoring", "Command execution logs"],
                "mitigations": [
                    "Execution Prevention",
                    "Privileged Account Management"
                ],
                "detection": "Monitor for execution of suspicious commands"
            },
            "T1078": {
                "technique_id": "T1078",
                "technique_name": "Valid Accounts",
                "tactic": "Defense Evasion",
                "description": "Adversaries may obtain and abuse valid credentials",
                "platforms": ["Windows", "Linux", "macOS", "Cloud"],
                "data_sources": ["Authentication logs", "User account monitoring"],
                "mitigations": [
                    "Multi-factor Authentication",
                    "Password Policies",
                    "Account Use Policies"
                ],
                "detection": "Monitor for anomalous account behavior"
            },
            "T1003": {
                "technique_id": "T1003",
                "technique_name": "OS Credential Dumping",
                "tactic": "Credential Access",
                "description": "Adversaries may attempt to dump credentials from memory",
                "platforms": ["Windows", "Linux", "macOS"],
                "data_sources": ["Process monitoring", "File monitoring"],
                "mitigations": [
                    "Credential Access Protection",
                    "Privileged Account Management"
                ],
                "detection": "Monitor for access to credential storage locations"
            }
        }

        logger.info(f"Loaded {len(self.mitre_attack_data)} MITRE ATT&CK techniques")

    def _load_cve_database(self):
        """Load CVE database"""
        # Mock CVE data for demonstration
        self.cve_cache = {
            "CVE-2023-12345": {
                "cve_id": "CVE-2023-12345",
                "description": "Remote code execution vulnerability in web application framework",
                "cvss_v3_score": 9.8,
                "cvss_v3_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                "severity": "Critical",
                "published_date": "2023-10-01",
                "last_modified_date": "2023-10-15",
                "cwe": "CWE-94: Improper Control of Generation of Code",
                "affected_products": [
                    "Example Framework 1.0 to 2.5"
                ],
                "references": [
                    "https://nvd.nist.gov/vuln/detail/CVE-2023-12345",
                    "https://example.com/security-advisory"
                ],
                "exploit_available": True,
                "patch_available": True,
                "exploitation_likelihood": "High",
                "trending": True
            },
            "CVE-2023-12346": {
                "cve_id": "CVE-2023-12346",
                "description": "SQL injection vulnerability in database connector",
                "cvss_v3_score": 8.1,
                "cvss_v3_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
                "severity": "High",
                "published_date": "2023-09-15",
                "last_modified_date": "2023-10-01",
                "cwe": "CWE-89: SQL Injection",
                "affected_products": [
                    "Database Connector 3.0 to 3.8"
                ],
                "references": [
                    "https://nvd.nist.gov/vuln/detail/CVE-2023-12346"
                ],
                "exploit_available": False,
                "patch_available": True,
                "exploitation_likelihood": "Medium",
                "trending": False
            },
            "CVE-2023-44487": {
                "cve_id": "CVE-2023-44487",
                "description": "HTTP/2 Rapid Reset Attack vulnerability",
                "cvss_v3_score": 7.5,
                "cvss_v3_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
                "severity": "High",
                "published_date": "2023-10-10",
                "last_modified_date": "2023-10-13",
                "cwe": "CWE-400: Uncontrolled Resource Consumption",
                "affected_products": [
                    "Multiple HTTP/2 implementations"
                ],
                "references": [
                    "https://nvd.nist.gov/vuln/detail/CVE-2023-44487",
                    "https://blog.cloudflare.com/http2-rapid-reset-ddos-attack/"
                ],
                "exploit_available": True,
                "patch_available": True,
                "exploitation_likelihood": "Very High",
                "trending": True,
                "active_exploitation": True
            },
            "CVE-2021-44228": {
                "cve_id": "CVE-2021-44228",
                "description": "Apache Log4j2 Remote Code Execution (Log4Shell)",
                "cvss_v3_score": 10.0,
                "cvss_v3_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                "severity": "Critical",
                "published_date": "2021-12-10",
                "last_modified_date": "2023-08-01",
                "cwe": "CWE-502: Deserialization of Untrusted Data",
                "affected_products": [
                    "Apache Log4j 2.0-beta9 to 2.14.1"
                ],
                "references": [
                    "https://nvd.nist.gov/vuln/detail/CVE-2021-44228",
                    "https://logging.apache.org/log4j/2.x/security.html"
                ],
                "exploit_available": True,
                "patch_available": True,
                "exploitation_likelihood": "Very High",
                "trending": False,
                "active_exploitation": True,
                "historical_significance": "Major widespread vulnerability"
            }
        }

        logger.info(f"Loaded {len(self.cve_cache)} CVE entries")

    def _load_ioc_feeds(self):
        """Load Indicators of Compromise"""
        # Mock IOC data for demonstration
        self.ioc_database = {
            "malicious-domain.com": {
                "type": "domain",
                "value": "malicious-domain.com",
                "threat_type": "C2",
                "first_seen": "2023-10-01",
                "last_seen": "2023-10-13",
                "confidence": 95,
                "tags": ["malware", "botnet", "c2"],
                "source": "Threat Intelligence Feed",
                "associated_malware": ["Emotet", "TrickBot"],
                "description": "Known command and control domain"
            },
            "192.168.100.50": {
                "type": "ip",
                "value": "192.168.100.50",
                "threat_type": "Scanning",
                "first_seen": "2023-10-10",
                "last_seen": "2023-10-13",
                "confidence": 80,
                "tags": ["scanning", "reconnaissance"],
                "source": "Internal Detection",
                "associated_campaigns": ["Mass Scanning Campaign"],
                "description": "IP address involved in network scanning"
            },
            "evil-payload.exe": {
                "type": "file_hash",
                "value": "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6",
                "threat_type": "Malware",
                "first_seen": "2023-09-15",
                "last_seen": "2023-10-05",
                "confidence": 99,
                "tags": ["ransomware", "trojan"],
                "source": "Malware Database",
                "associated_malware": ["WannaCry Variant"],
                "description": "Known ransomware sample"
            }
        }

        logger.info(f"Loaded {len(self.ioc_database)} IOCs")

    async def enrich_vulnerability(self, vulnerability: Dict[str, Any]) -> Dict[str, Any]:
        """Enrich vulnerability with threat intelligence"""
        try:
            enriched = vulnerability.copy()

            # Enrich with CVE data
            if vulnerability.get("cve_id"):
                cve_data = await self._get_cve_data(vulnerability["cve_id"])
                if cve_data:
                    enriched["cve_details"] = cve_data
                    enriched["cvss_score"] = cve_data.get("cvss_v3_score")
                    enriched["exploit_available"] = cve_data.get("exploit_available", False)
                    enriched["active_exploitation"] = cve_data.get("active_exploitation", False)

            # Enrich with MITRE ATT&CK mapping
            attack_techniques = await self._map_to_mitre_attack(vulnerability)
            if attack_techniques:
                enriched["mitre_attack"] = attack_techniques

            # Check for IOC matches
            ioc_matches = await self._check_ioc_match(vulnerability)
            if ioc_matches:
                enriched["ioc_matches"] = ioc_matches
                enriched["threat_level_elevated"] = True

            # Calculate risk score
            enriched["risk_score"] = self._calculate_risk_score(enriched)

            # Add remediation priority
            enriched["remediation_priority"] = self._determine_remediation_priority(enriched)

            return enriched

        except Exception as e:
            logger.error(f"Failed to enrich vulnerability: {str(e)}")
            return vulnerability

    async def _get_cve_data(self, cve_id: str) -> Optional[Dict[str, Any]]:
        """Retrieve CVE data from cache or external source"""
        try:
            # Check cache first
            if cve_id in self.cve_cache:
                return self.cve_cache[cve_id]

            # In production, fetch from NVD API
            # For now, return None for unknown CVEs
            logger.debug(f"CVE {cve_id} not found in cache")
            return None

        except Exception as e:
            logger.error(f"Failed to get CVE data: {str(e)}")
            return None

    async def _map_to_mitre_attack(self, vulnerability: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Map vulnerability to MITRE ATT&CK techniques"""
        try:
            techniques = []

            # Map based on vulnerability characteristics
            vuln_title = vulnerability.get("title", "").lower()
            vuln_desc = vulnerability.get("description", "").lower()

            # Common mappings
            if "remote code execution" in vuln_title or "rce" in vuln_title:
                if "T1190" in self.mitre_attack_data:
                    techniques.append(self.mitre_attack_data["T1190"])

            if "sql injection" in vuln_title or "sqli" in vuln_title:
                if "T1190" in self.mitre_attack_data:
                    techniques.append(self.mitre_attack_data["T1190"])

            if "command injection" in vuln_title or "command execution" in vuln_desc:
                if "T1059" in self.mitre_attack_data:
                    techniques.append(self.mitre_attack_data["T1059"])

            if "credential" in vuln_title or "password" in vuln_title:
                if "T1003" in self.mitre_attack_data:
                    techniques.append(self.mitre_attack_data["T1003"])

            return techniques

        except Exception as e:
            logger.error(f"Failed to map MITRE ATT&CK: {str(e)}")
            return []

    async def _check_ioc_match(self, vulnerability: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Check if vulnerability involves known IOCs"""
        try:
            matches = []

            target = vulnerability.get("target", "")

            # Check if target matches any IOC
            for ioc_value, ioc_data in self.ioc_database.items():
                if ioc_value in target:
                    matches.append(ioc_data)

            return matches

        except Exception as e:
            logger.error(f"Failed to check IOC match: {str(e)}")
            return []

    def _calculate_risk_score(self, vulnerability: Dict[str, Any]) -> float:
        """Calculate comprehensive risk score"""
        try:
            base_score = 0.0

            # Base CVSS score (0-10)
            cvss = vulnerability.get("cvss_score", 0)
            base_score += cvss

            # Severity multiplier
            severity_multipliers = {
                "critical": 2.0,
                "high": 1.5,
                "medium": 1.0,
                "low": 0.5,
                "info": 0.1
            }
            severity = vulnerability.get("severity", "info").lower()
            multiplier = severity_multipliers.get(severity, 1.0)

            # Exploit availability increases risk
            if vulnerability.get("exploit_available"):
                base_score += 2.0

            # Active exploitation dramatically increases risk
            if vulnerability.get("active_exploitation"):
                base_score += 3.0

            # IOC match increases risk
            if vulnerability.get("ioc_matches"):
                base_score += 2.0

            # MITRE ATT&CK techniques add context
            if vulnerability.get("mitre_attack"):
                base_score += len(vulnerability["mitre_attack"]) * 0.5

            # Apply multiplier
            final_score = base_score * multiplier

            # Normalize to 0-100 scale
            normalized_score = min(final_score * 5, 100)

            return round(normalized_score, 2)

        except Exception as e:
            logger.error(f"Failed to calculate risk score: {str(e)}")
            return 0.0

    def _determine_remediation_priority(self, vulnerability: Dict[str, Any]) -> str:
        """Determine remediation priority"""
        try:
            risk_score = vulnerability.get("risk_score", 0)

            if risk_score >= 90:
                return "Critical - Immediate Action Required"
            elif risk_score >= 70:
                return "High - Address Within 24 Hours"
            elif risk_score >= 50:
                return "Medium - Address Within 1 Week"
            elif risk_score >= 30:
                return "Low - Address Within 1 Month"
            else:
                return "Informational - Monitor"

        except Exception as e:
            logger.error(f"Failed to determine priority: {str(e)}")
            return "Unknown"

    async def enrich_response(self, rag_response: Dict[str, Any]) -> Dict[str, Any]:
        """Enrich RAG response with threat intelligence"""
        try:
            enriched = rag_response.copy()

            # Add threat context
            answer = enriched.get("answer", "")

            # Identify CVEs in response
            cve_ids = self._extract_cve_ids(answer)
            if cve_ids:
                cve_details = []
                for cve_id in cve_ids:
                    cve_data = await self._get_cve_data(cve_id)
                    if cve_data:
                        cve_details.append(cve_data)

                enriched["cve_intelligence"] = cve_details

            # Add MITRE context if attack techniques mentioned
            technique_ids = self._extract_mitre_ids(answer)
            if technique_ids:
                technique_details = []
                for tech_id in technique_ids:
                    if tech_id in self.mitre_attack_data:
                        technique_details.append(self.mitre_attack_data[tech_id])

                enriched["mitre_context"] = technique_details

            return enriched

        except Exception as e:
            logger.error(f"Failed to enrich response: {str(e)}")
            return rag_response

    def _extract_cve_ids(self, text: str) -> List[str]:
        """Extract CVE IDs from text"""
        import re
        pattern = r'CVE-\d{4}-\d{4,7}'
        return re.findall(pattern, text, re.IGNORECASE)

    def _extract_mitre_ids(self, text: str) -> List[str]:
        """Extract MITRE ATT&CK technique IDs from text"""
        import re
        pattern = r'T\d{4}'
        return re.findall(pattern, text)

    async def analyze_attack_paths(self, asset_id: str, max_hops: int = 10) -> List[Dict[str, Any]]:
        """Analyze potential attack paths to asset"""
        try:
            # Mock attack path analysis for demonstration
            attack_paths = [
                {
                    "path_id": "path_001",
                    "source_asset": "External Network",
                    "target_asset": asset_id,
                    "path_length": 3,
                    "risk_score": 85.5,
                    "techniques": ["T1190", "T1059", "T1078"],
                    "steps": [
                        {
                            "step": 1,
                            "action": "Exploit public-facing web application",
                            "technique": "T1190",
                            "vulnerability": "CVE-2023-12345",
                            "likelihood": "High"
                        },
                        {
                            "step": 2,
                            "action": "Execute commands via web shell",
                            "technique": "T1059",
                            "vulnerability": "Command Injection",
                            "likelihood": "Medium"
                        },
                        {
                            "step": 3,
                            "action": "Lateral movement using valid credentials",
                            "technique": "T1078",
                            "vulnerability": "Weak Authentication",
                            "likelihood": "Medium"
                        }
                    ],
                    "mitigation": "Patch CVE-2023-12345, implement WAF, enforce MFA",
                    "estimated_time_to_compromise": "2-4 hours"
                },
                {
                    "path_id": "path_002",
                    "source_asset": "DMZ Network",
                    "target_asset": asset_id,
                    "path_length": 2,
                    "risk_score": 72.0,
                    "techniques": ["T1055", "T1003"],
                    "steps": [
                        {
                            "step": 1,
                            "action": "Process injection for privilege escalation",
                            "technique": "T1055",
                            "vulnerability": "Memory Corruption",
                            "likelihood": "Medium"
                        },
                        {
                            "step": 2,
                            "action": "Credential dumping",
                            "technique": "T1003",
                            "vulnerability": "Insufficient Memory Protection",
                            "likelihood": "High"
                        }
                    ],
                    "mitigation": "Enable DEP/ASLR, implement credential guard",
                    "estimated_time_to_compromise": "4-8 hours"
                }
            ]

            logger.info(f"Identified {len(attack_paths)} attack paths to {asset_id}")
            return attack_paths

        except Exception as e:
            logger.error(f"Failed to analyze attack paths: {str(e)}")
            return []

    async def get_trending_threats(self, days: int = 7) -> List[Dict[str, Any]]:
        """Get trending threats from the last N days"""
        try:
            trending = []

            # Filter CVEs by trending status
            for cve_id, cve_data in self.cve_cache.items():
                if cve_data.get("trending") or cve_data.get("active_exploitation"):
                    trending.append({
                        "type": "cve",
                        "identifier": cve_id,
                        "severity": cve_data.get("severity"),
                        "cvss_score": cve_data.get("cvss_v3_score"),
                        "description": cve_data.get("description"),
                        "exploit_available": cve_data.get("exploit_available"),
                        "active_exploitation": cve_data.get("active_exploitation"),
                        "published_date": cve_data.get("published_date")
                    })

            # Sort by severity and CVSS score
            trending.sort(key=lambda x: (x.get("cvss_score", 0)), reverse=True)

            return trending[:10]  # Return top 10

        except Exception as e:
            logger.error(f"Failed to get trending threats: {str(e)}")
            return []

    def health_check(self) -> bool:
        """Check if threat intelligence engine is healthy"""
        try:
            return (
                len(self.cve_cache) > 0 and
                len(self.mitre_attack_data) > 0 and
                len(self.ioc_database) > 0
            )
        except Exception:
            return False
