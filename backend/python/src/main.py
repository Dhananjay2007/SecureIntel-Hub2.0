# Create main Python FastAPI application

from fastapi import FastAPI, HTTPException, BackgroundTasks, Depends
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from contextlib import asynccontextmanager
import asyncio
import logging
from typing import List, Dict, Any, Optional
from pydantic import BaseModel
import uvicorn
import os
from dotenv import load_dotenv

from src.database.database import DatabaseManager
from src.scanners.scanner_orchestrator import ScannerOrchestrator
from src.ai_ml.rag_engine import RAGEngine
from src.ai_ml.threat_intelligence import ThreatIntelligenceEngine
from src.reporting.report_generator import ReportGenerator
from src.crypto.provenance import ProvenanceManager

# Load environment variables
load_dotenv()

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Initialize components
db_manager = DatabaseManager()
scanner_orchestrator = ScannerOrchestrator()
rag_engine = RAGEngine()
threat_intel = ThreatIntelligenceEngine()
report_generator = ReportGenerator()
provenance_manager = ProvenanceManager()

security = HTTPBearer()

@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan management"""
    # Startup
    logger.info("Starting SecureIntel Hub Python Backend...")
    await db_manager.initialize()
    await rag_engine.initialize()
    yield
    # Shutdown
    logger.info("Shutting down SecureIntel Hub Python Backend...")
    await db_manager.close()

# Create FastAPI app
app = FastAPI(
    title="SecureIntel Hub API",
    description="NTRO Centralized Vulnerability Detection and Intelligent Query Platform",
    version="1.0.0",
    lifespan=lifespan
)

# Add CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Configure for production
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Pydantic models
class ScanRequest(BaseModel):
    targets: List[str]
    scan_types: List[str] = ["nmap", "nuclei", "nikto"]
    priority: str = "medium"
    callback_url: Optional[str] = None

class ScanResult(BaseModel):
    scan_id: str
    status: str
    targets: List[str]
    vulnerabilities: List[Dict[str, Any]]
    metadata: Dict[str, Any]

class QueryRequest(BaseModel):
    query: str
    context: Optional[str] = None
    filters: Optional[Dict[str, Any]] = None

# Authentication dependency
async def verify_token(credentials: HTTPAuthorizationCredentials = Depends(security)):
    if not credentials.credentials:  # <-- This is CORRECT
        raise HTTPException(status_code=401, detail="Invalid token")
    return credentials.credentials


@app.get("/")
async def root():
    """Health check endpoint"""
    return {
        "status": "operational",
        "service": "SecureIntel Hub Python Backend",
        "version": "1.0.0"
    }

@app.get("/health")
async def health_check():
    """Detailed health check"""
    components = {
        "database": await db_manager.health_check(),
        "rag_engine": rag_engine.health_check(),
        "scanners": scanner_orchestrator.health_check()
    }

    overall_status = "healthy" if all(components.values()) else "degraded"

    return {
        "status": overall_status,
        "components": components,
        "timestamp": db_manager.get_timestamp()
    }

@app.post("/api/v1/scans", response_model=Dict[str, str])
async def initiate_scan(
    scan_request: ScanRequest,
    background_tasks: BackgroundTasks,
    token: str = Depends(verify_token)
):
    """Initiate a new vulnerability scan"""
    try:
        scan_id = await scanner_orchestrator.initiate_scan(
            targets=scan_request.targets,
            scan_types=scan_request.scan_types,
            priority=scan_request.priority
        )

        # Store scan request in database
        await db_manager.store_scan_request(scan_id, scan_request.dict(), token)

        # Add background task for scan execution
        background_tasks.add_task(
            scanner_orchestrator.execute_scan_pipeline,
            scan_id
        )

        return {"scan_id": scan_id, "status": "initiated"}

    except Exception as e:
        logger.error(f"Failed to initiate scan: {str(e)}")
        raise HTTPException(status_code=500, detail=f"Scan initiation failed: {str(e)}")

@app.get("/api/v1/scans/{scan_id}", response_model=ScanResult)
async def get_scan_results(
    scan_id: str,
    token: str = Depends(verify_token)
):
    """Get scan results by scan ID"""
    try:
        results = await db_manager.get_scan_results(scan_id)
        if not results:
            raise HTTPException(status_code=404, detail="Scan not found")

        return ScanResult(**results)

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to retrieve scan results: {str(e)}")
        raise HTTPException(status_code=500, detail="Failed to retrieve scan results")

@app.get("/api/v1/scans")
async def list_scans(
    status: Optional[str] = None,
    limit: int = 50,
    offset: int = 0,
    token: str = Depends(verify_token)
):
    """List all scans with optional filtering"""
    try:
        scans = await db_manager.list_scans(status=status, limit=limit, offset=offset)
        return {"scans": scans, "total": len(scans)}

    except Exception as e:
        logger.error(f"Failed to list scans: {str(e)}")
        raise HTTPException(status_code=500, detail="Failed to list scans")

@app.post("/api/v1/query")
async def intelligent_query(
    query_request: QueryRequest,
    token: str = Depends(verify_token)
):
    """Process intelligent queries using RAG"""
    try:
        # Use RAG engine to process query
        response = await rag_engine.process_query(
            query=query_request.query,
            context=query_request.context,
            filters=query_request.filters
        )

        # Enrich with threat intelligence
        enriched_response = await threat_intel.enrich_response(response)

        # Store query for audit
        await db_manager.store_query(query_request.dict(), enriched_response, token)

        return {
            "query": query_request.query,
            "response": enriched_response,
            "sources": response.get("sources", []),
            "confidence": response.get("confidence", 0.0)
        }

    except Exception as e:
        logger.error(f"Failed to process query: {str(e)}")
        raise HTTPException(status_code=500, detail="Query processing failed")

@app.post("/api/v1/reports/generate")
async def generate_report(
    scan_ids: List[str],
    report_type: str = "comprehensive",
    format: str = "pdf",
    token: str = Depends(verify_token)
):
    """Generate consolidated report"""
    try:
        report_data = await db_manager.get_report_data(scan_ids)

        report_path = await report_generator.generate_report(
            data=report_data,
            report_type=report_type,
            format=format
        )

        # Generate provenance certificate
        certificate = await provenance_manager.generate_certificate(
            report_path=report_path,
            scan_ids=scan_ids,
            requester_token=token
        )

        return {
            "report_path": report_path,
            "certificate": certificate,
            "timestamp": db_manager.get_timestamp()
        }

    except Exception as e:
        logger.error(f"Failed to generate report: {str(e)}")
        raise HTTPException(status_code=500, detail="Report generation failed")

@app.get("/api/v1/dashboard/stats")
async def get_dashboard_stats(token: str = Depends(verify_token)):
    """Get dashboard statistics"""
    try:
        stats = await db_manager.get_dashboard_stats()
        return stats

    except Exception as e:
        logger.error(f"Failed to get dashboard stats: {str(e)}")
        raise HTTPException(status_code=500, detail="Failed to get dashboard stats")

@app.get("/api/v1/attack-paths/{asset_id}")
async def get_attack_paths(
    asset_id: str,
    max_hops: int = 10,
    token: str = Depends(verify_token)
):
    """Get attack paths to a specific asset"""
    try:
        paths = await threat_intel.analyze_attack_paths(asset_id, max_hops)
        return {"asset_id": asset_id, "attack_paths": paths}

    except Exception as e:
        logger.error(f"Failed to analyze attack paths: {str(e)}")
        raise HTTPException(status_code=500, detail="Attack path analysis failed")

if __name__ == "__main__":
    uvicorn.run(
        "main:app",
        host="0.0.0.0",
        port=8000,
        reload=True,
        log_level="info"
    )
