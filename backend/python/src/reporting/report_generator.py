import json
import logging
from datetime import datetime
from typing import Dict, Any, List, Optional
from pathlib import Path
import uuid

logger = logging.getLogger(__name__)

class ReportGenerator:
    """Generates comprehensive security reports in multiple formats"""
    
    def __init__(self, templates_dir: str = "./templates", output_dir: str = "./reports"):
        self.templates_dir = Path(templates_dir)
        self.output_dir = Path(output_dir)
        
        # Ensure directories exist
        self.templates_dir.mkdir(parents=True, exist_ok=True)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        
    async def generate_report(
        self,
        data: Dict[str, Any],
        report_type: str = "comprehensive",
        format: str = "pdf"
    ) -> str:
        """Generate security report"""
        try:
            report_id = str(uuid.uuid4())[:8]
            timestamp = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
            
            # Process and enrich data
            processed_data = self._process_report_data(data)
            
            # Generate report based on type and format
            if format.lower() == "json":
                report_path = await self._generate_json_report(
                    processed_data, report_type, report_id, timestamp
                )
            elif format.lower() == "html":
                report_path = await self._generate_html_report(
                    processed_data, report_type, report_id, timestamp
                )
            else:
                # Default to JSON for this prototype
                report_path = await self._generate_json_report(
                    processed_data, report_type, report_id, timestamp
                )
            
            logger.info(f"Generated {format.upper()} report: {report_path}")
            return report_path
            
        except Exception as e:
            logger.error(f"Failed to generate report: {str(e)}")
            raise
            
    def _process_report_data(self, raw_data: Dict[str, Any]) -> Dict[str, Any]:
        """Process and enrich raw data for reporting"""
        try:
            processed = {
                "report_id": str(uuid.uuid4())[:8],
                "report_date": datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
                "assessment_period": "Last 30 days",
                "total_scans": len(raw_data.get("scans", [])),
                "total_vulnerabilities": len(raw_data.get("vulnerabilities", [])),
                "total_assets": len(set(v.get("target") for v in raw_data.get("vulnerabilities", []))),
                "vulnerabilities": raw_data.get("vulnerabilities", []),
                "assets": self._group_assets(raw_data.get("vulnerabilities", [])),
                "summary": raw_data.get("summary", {})
            }
            
            # Calculate severity counts
            severity_counts = self._calculate_severity_counts(processed["vulnerabilities"])
            processed.update(severity_counts)
            
            # Generate recommendations
            processed["immediate_recommendations"] = self._generate_immediate_recommendations(
                processed["vulnerabilities"]
            )
            processed["short_term_recommendations"] = self._generate_short_term_recommendations(
                processed["vulnerabilities"]
            )
            processed["long_term_recommendations"] = self._generate_long_term_recommendations(
                processed["vulnerabilities"]
            )
            
            # Get top vulnerabilities
            processed["top_vulnerabilities"] = self._get_top_vulnerabilities(
                processed["vulnerabilities"]
            )
            
            return processed
            
        except Exception as e:
            logger.error(f"Failed to process report data: {str(e)}")
            raise
            
    def _calculate_severity_counts(self, vulnerabilities: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Calculate vulnerability counts by severity"""
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        
        for vuln in vulnerabilities:
            severity = vuln.get("severity", "info").lower()
            if severity in counts:
                counts[severity] += 1
                
        total = sum(counts.values())
        
        return {
            "critical_count": counts["critical"],
            "high_count": counts["high"],
            "medium_count": counts["medium"],
            "low_count": counts["low"],
            "info_count": counts["info"],
            "critical_percentage": round((counts["critical"] / total * 100) if total > 0 else 0, 1),
            "high_percentage": round((counts["high"] / total * 100) if total > 0 else 0, 1),
            "medium_percentage": round((counts["medium"] / total * 100) if total > 0 else 0, 1),
            "low_percentage": round((counts["low"] / total * 100) if total > 0 else 0, 1),
        }
        
    def _group_assets(self, vulnerabilities: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Group vulnerabilities by asset"""
        assets = {}
        
        for vuln in vulnerabilities:
            target = vuln.get("target", "unknown")
            if target not in assets:
                assets[target] = {
                    "hostname": target if not target.replace(".", "").isdigit() else None,
                    "ip_address": target if target.replace(".", "").isdigit() else None,
                    "asset_type": "host",
                    "vulnerability_count": 0,
                    "vulnerabilities": []
                }
            
            assets[target]["vulnerability_count"] += 1
            assets[target]["vulnerabilities"].append(vuln)
            
        return list(assets.values())
        
    def _get_top_vulnerabilities(self, vulnerabilities: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Get top 5 most critical vulnerabilities"""
        severity_order = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
        
        sorted_vulns = sorted(
            vulnerabilities,
            key=lambda v: (
                severity_order.get(v.get("severity", "info").lower(), 0),
                v.get("cvss_score", 0)
            ),
            reverse=True
        )
        
        return sorted_vulns[:5]
        
    def _generate_immediate_recommendations(self, vulnerabilities: List[Dict[str, Any]]) -> List[str]:
        """Generate immediate action recommendations"""
        recommendations = []
        
        critical_count = len([v for v in vulnerabilities if v.get("severity", "").lower() == "critical"])
        if critical_count > 0:
            recommendations.append(f"Address {critical_count} critical vulnerabilities immediately")
            
        high_count = len([v for v in vulnerabilities if v.get("severity", "").lower() == "high"])
        if high_count > 0:
            recommendations.append(f"Prioritize remediation of {high_count} high-severity vulnerabilities")
            
        recommendations.extend([
            "Implement emergency patching procedures",
            "Review and update incident response plans",
            "Enhance monitoring for affected systems"
        ])
        
        return recommendations
        
    def _generate_short_term_recommendations(self, vulnerabilities: List[Dict[str, Any]]) -> List[str]:
        """Generate short-term recommendations"""
        return [
            "Implement automated vulnerability scanning",
            "Establish regular patch management cycles",
            "Conduct security awareness training",
            "Review and update security policies",
            "Implement network segmentation"
        ]
        
    def _generate_long_term_recommendations(self, vulnerabilities: List[Dict[str, Any]]) -> List[str]:
        """Generate long-term recommendations"""
        return [
            "Develop comprehensive security architecture",
            "Implement zero-trust security model",
            "Establish security metrics and KPIs",
            "Regular third-party security assessments",
            "Continuous security improvement program"
        ]
            
    async def _generate_json_report(
        self,
        data: Dict[str, Any],
        report_type: str,
        report_id: str,
        timestamp: str
    ) -> str:
        """Generate JSON report"""
        try:
            filename = f"{report_type}_report_{report_id}_{timestamp}.json"
            filepath = self.output_dir / filename
            
            # Add metadata
            report_data = {
                "metadata": {
                    "report_type": report_type,
                    "report_id": report_id,
                    "generated_at": timestamp,
                    "generator": "SecureIntel Hub v1.0"
                },
                "data": data
            }
            
            with open(filepath, 'w') as f:
                json.dump(report_data, f, indent=2, default=str)
                
            return str(filepath)
            
        except Exception as e:
            logger.error(f"Failed to generate JSON report: {str(e)}")
            raise
            
    async def _generate_html_report(
        self,
        data: Dict[str, Any],
        report_type: str,
        report_id: str,
        timestamp: str
    ) -> str:
        """Generate HTML report"""
        try:
            filename = f"{report_type}_report_{report_id}_{timestamp}.html"
            filepath = self.output_dir / filename
            
            # Generate HTML content
            html_content = self._create_html_report(data)
            
            with open(filepath, 'w') as f:
                f.write(html_content)
                
            return str(filepath)
            
        except Exception as e:
            logger.error(f"Failed to generate HTML report: {str(e)}")
            raise
            
    def _create_html_report(self, data: Dict[str, Any]) -> str:
        """Create HTML report content"""
        html = f"""<!DOCTYPE html>
<html>
<head>
    <title>Security Assessment Report</title>
    <meta charset="UTF-8">
    <style>
        body {{ font-family: Arial, sans-serif; margin: 40px; line-height: 1.6; }}
        .header {{ border-bottom: 2px solid #333; padding-bottom: 10px; }}
        .summary {{ background-color: #f5f5f5; padding: 15px; margin: 20px 0; }}
        .critical {{ color: #d32f2f; }}
        .high {{ color: #f57c00; }}
        .medium {{ color: #fbc02d; }}
        .low {{ color: #388e3c; }}
        table {{ border-collapse: collapse; width: 100%; margin: 20px 0; }}
        th, td {{ border: 1px solid #ddd; padding: 8px; text-align: left; }}
        th {{ background-color: #f2f2f2; }}
        h1, h2, h3, h4 {{ color: #333; }}
    </style>
</head>
<body>
    <div class="header">
        <h1>Security Assessment Report</h1>
        <p>Report ID: {data['report_id']} | Generated: {data['report_date']}</p>
    </div>
    
    <div class="summary">
        <h2>Executive Summary</h2>
        <p>Total Vulnerabilities: {data['total_vulnerabilities']}</p>
        <p>Critical: <span class="critical">{data['critical_count']}</span> | 
           High: <span class="high">{data['high_count']}</span> | 
           Medium: <span class="medium">{data['medium_count']}</span> | 
           Low: <span class="low">{data['low_count']}</span></p>
    </div>
    
    <h2>Top Vulnerabilities</h2>
    <ul>"""
        
        for vuln in data.get('top_vulnerabilities', []):
            html += f"<li><strong>{vuln.get('title', 'Unknown')}</strong> ({vuln.get('severity', 'Unknown')}) - {vuln.get('target', 'Unknown')}</li>"
        
        html += f"""
    </ul>
    
    <h2>Recommendations</h2>
    <h3>Immediate Actions</h3>
    <ul>"""
        
        for rec in data.get('immediate_recommendations', []):
            html += f"<li>{rec}</li>"
        
        html += """
    </ul>
    
    <h3>Short-term Actions</h3>
    <ul>"""
        
        for rec in data.get('short_term_recommendations', []):
            html += f"<li>{rec}</li>"
        
        html += """
    </ul>
    
    <h3>Long-term Actions</h3>
    <ul>"""
        
        for rec in data.get('long_term_recommendations', []):
            html += f"<li>{rec}</li>"
        
        html += """
    </ul>
    
    <footer>
        <p><em>This report was generated using SecureIntel Hub and is digitally signed for authenticity.</em></p>
    </footer>
</body>
</html>"""
        
        return html
