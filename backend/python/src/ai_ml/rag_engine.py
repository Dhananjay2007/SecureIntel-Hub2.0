import asyncio
import logging
from typing import List, Dict, Any, Optional
import json
import os
from datetime import datetime

from langchain.llms.base import LLM
from typing import Optional, List, Mapping, Any
from langchain.text_splitter import RecursiveCharacterTextSplitter
from langchain.chains import RetrievalQA
from langchain.schema import Document
import chromadb
from chromadb.config import Settings
from langchain_community.embeddings import OpenAIEmbeddings
from langchain_chroma import Chroma
from langchain_community.llms import OpenAI
from langchain_community.document_loaders import TextLoader, JSONLoader


logger = logging.getLogger(__name__)

class ThreatIntelligenceDatabase:
    """Manages threat intelligence data for RAG"""
    
    def __init__(self):
        self.data_sources = {
            "cve_database": [],
            "mitre_attack": [],
            "iocs": [],
            "vulnerability_feeds": []
        }
        
    async def load_threat_intelligence(self):
        """Load threat intelligence data from various sources"""
        try:
            # Load CVE data
            await self._load_cve_data()
            
            # Load MITRE ATT&CK data
            await self._load_mitre_attack()
            
            # Load IOCs
            await self._load_iocs()
            
            # Load vulnerability feeds
            await self._load_vulnerability_feeds()
            
            logger.info("Threat intelligence data loaded successfully")
            
        except Exception as e:
            logger.error(f"Failed to load threat intelligence: {str(e)}")
            
    async def _load_cve_data(self):
        """Load CVE database"""
        # Mock CVE data for demonstration
        self.data_sources["cve_database"] = [
            {
                "id": "CVE-2023-12345",
                "description": "Remote code execution vulnerability in web application framework",
                "cvss_score": 9.1,
                "severity": "Critical",
                "published": "2023-10-01",
                "references": ["https://example.com/cve-2023-12345"]
            },
            {
                "id": "CVE-2023-12346",
                "description": "SQL injection vulnerability in database connector",
                "cvss_score": 7.5,
                "severity": "High",
                "published": "2023-09-15",
                "references": ["https://example.com/cve-2023-12346"]
            }
        ]
        
    async def _load_mitre_attack(self):
        """Load MITRE ATT&CK framework data"""
        self.data_sources["mitre_attack"] = [
            {
                "technique_id": "T1055",
                "technique_name": "Process Injection",
                "tactic": "Defense Evasion",
                "description": "Adversaries may inject code into processes to evade detection",
                "platforms": ["Windows", "Linux", "macOS"]
            },
            {
                "technique_id": "T1190",
                "technique_name": "Exploit Public-Facing Application",
                "tactic": "Initial Access",
                "description": "Adversaries may exploit vulnerabilities in public-facing applications",
                "platforms": ["Linux", "Windows", "Network"]
            }
        ]
        
    async def _load_iocs(self):
        """Load Indicators of Compromise"""
        self.data_sources["iocs"] = [
            {
                "type": "domain",
                "value": "malicious-domain.com",
                "threat_type": "C2",
                "first_seen": "2023-10-01",
                "last_seen": "2023-10-13"
            },
            {
                "type": "ip",
                "value": "192.168.1.100",
                "threat_type": "Scanning",
                "first_seen": "2023-10-10",
                "last_seen": "2023-10-13"
            }
        ]
        
    async def _load_vulnerability_feeds(self):
        """Load vulnerability feeds"""
        self.data_sources["vulnerability_feeds"] = [
            {
                "source": "National Vulnerability Database",
                "feed_type": "CVE",
                "last_updated": "2023-10-13",
                "total_entries": 150000
            }
        ]

class RAGEngine:
    """Retrieval-Augmented Generation engine for cybersecurity queries"""
    
    def __init__(self):
        self.embeddings = None
        self.vectorstore = None
        self.qa_chain = None
        self.threat_intel_db = ThreatIntelligenceDatabase()
        self.text_splitter = RecursiveCharacterTextSplitter(
            chunk_size=1000,
            chunk_overlap=200
        )
        
    async def initialize(self):
        """Initialize RAG components"""
        try:
            # Initialize embeddings
            openai_api_key = os.getenv("OPENAI_API_KEY")
            if not openai_api_key:
                logger.warning("OpenAI API key not found. Using mock embeddings.")
                self.embeddings = MockEmbeddings()
            else:
                self.embeddings = OpenAIEmbeddings(openai_api_key=openai_api_key)
            
            # Initialize vector store
            await self._initialize_vectorstore()
            
            # Load threat intelligence
            await self.threat_intel_db.load_threat_intelligence()
            
            # Create knowledge base
            await self._create_knowledge_base()
            
            # Initialize QA chain
            await self._initialize_qa_chain()
            
            logger.info("RAG Engine initialized successfully")
            
        except Exception as e:
            logger.error(f"Failed to initialize RAG Engine: {str(e)}")
            raise
            
    async def _initialize_vectorstore(self):
        """Initialize ChromaDB vector store"""
        try:
            # Create persistent directory
            persist_directory = "./chroma_db"
            os.makedirs(persist_directory, exist_ok=True)
            
            # Initialize ChromaDB
            self.vectorstore = Chroma(
                embedding_function=self.embeddings,
                persist_directory=persist_directory
            )
            
        except Exception as e:
            logger.error(f"Failed to initialize vector store: {str(e)}")
            # Fallback to in-memory store
            self.vectorstore = Chroma(embedding_function=self.embeddings)
            
    async def _create_knowledge_base(self):
        """Create knowledge base from threat intelligence"""
        try:
            documents = []
            
            # Convert threat intelligence to documents
            for source_name, data in self.threat_intel_db.data_sources.items():
                for item in data:
                    content = json.dumps(item)
                    doc = Document(
                        page_content=content,
                        metadata={
                            "source": source_name,
                            "type": "threat_intelligence",
                            "timestamp": datetime.utcnow().isoformat()
                        }
                    )
                    documents.append(doc)
            
            # Add cybersecurity knowledge documents
            kb_documents = await self._load_cybersecurity_knowledge()
            documents.extend(kb_documents)
            
            # Split documents
            split_docs = self.text_splitter.split_documents(documents)
            
            # Add to vector store
            if split_docs:
                self.vectorstore.add_documents(split_docs)
                logger.info(f"Added {len(split_docs)} documents to knowledge base")
            
        except Exception as e:
            logger.error(f"Failed to create knowledge base: {str(e)}")
            
    async def _load_cybersecurity_knowledge(self) -> List[Document]:
        """Load cybersecurity knowledge base"""
        documents = []
        
        # Cybersecurity best practices
        best_practices = [
            {
                "title": "Network Security Best Practices",
                "content": """
                Network security involves protecting network infrastructure from unauthorized access,
                misuse, malfunction, modification, destruction, or improper disclosure. Key practices include:
                - Implementing firewalls and intrusion detection systems
                - Regular vulnerability assessments and penetration testing
                - Network segmentation and access controls
                - Monitoring network traffic for anomalies
                - Keeping network devices updated with security patches
                """
            },
            {
                "title": "Vulnerability Management Process",
                "content": """
                Effective vulnerability management follows a structured process:
                1. Asset Discovery and Inventory
                2. Vulnerability Identification through scanning
                3. Risk Assessment and Prioritization
                4. Remediation Planning and Implementation
                5. Verification and Monitoring
                6. Reporting and Documentation
                The process should be continuous and automated where possible.
                """
            },
            {
                "title": "Incident Response Framework",
                "content": """
                A comprehensive incident response framework includes:
                - Preparation: Policies, procedures, and team establishment
                - Identification: Detection and analysis of potential incidents
                - Containment: Short-term and long-term containment strategies
                - Eradication: Removal of threats from the environment
                - Recovery: Restoration of systems and services
                - Lessons Learned: Post-incident analysis and improvement
                """
            }
        ]
        
        for doc_data in best_practices:
            doc = Document(
                page_content=f"{doc_data['title']}\\n\\n{doc_data['content']}",
                metadata={
                    "source": "cybersecurity_knowledge",
                    "type": "best_practices",
                    "title": doc_data["title"]
                }
            )
            documents.append(doc)
            
        return documents
        
    async def _initialize_qa_chain(self):
        """Initialize QA chain"""
        try:
            openai_api_key = os.getenv("OPENAI_API_KEY")
            if not openai_api_key:
                logger.warning("OpenAI API key not found. Using mock LLM.")
                llm = MockLLM()
            else:
                llm = OpenAI(
                    openai_api_key=openai_api_key,
                    temperature=0.1,
                    max_tokens=1000
                )
            
            # Create retrieval QA chain
            self.qa_chain = RetrievalQA.from_chain_type(
                llm=llm,
                chain_type="stuff",
                retriever=self.vectorstore.as_retriever(search_kwargs={"k": 5}),
                return_source_documents=True
            )
            
        except Exception as e:
            logger.error(f"Failed to initialize QA chain: {str(e)}")
            self.qa_chain = None
            
    async def process_query(
        self, 
        query: str, 
        context: Optional[str] = None,
        filters: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """Process intelligent query using RAG"""
        try:
            if not self.qa_chain:
                return {
                    "answer": "RAG system not properly initialized. Please check configuration.",
                    "sources": [],
                    "confidence": 0.0
                }
            
            # Enhance query with context
            enhanced_query = query
            if context:
                enhanced_query = f"Context: {context}\\n\\nQuery: {query}"
            
            # Process query through RAG
            result = await asyncio.get_event_loop().run_in_executor(
                None, self.qa_chain, {"query": enhanced_query}
            )
            
            # Extract sources
            sources = []
            if "source_documents" in result:
                for doc in result["source_documents"]:
                    sources.append({
                        "content": doc.page_content[:200] + "...",
                        "metadata": doc.metadata
                    })
            
            # Calculate confidence score (simplified)
            confidence = min(0.8 + (len(sources) * 0.05), 1.0)
            
            return {
                "answer": result.get("result", "No answer generated"),
                "sources": sources,
                "confidence": confidence,
                "query": query,
                "timestamp": datetime.utcnow().isoformat()
            }
            
        except Exception as e:
            logger.error(f"Failed to process query: {str(e)}")
            return {
                "answer": f"Error processing query: {str(e)}",
                "sources": [],
                "confidence": 0.0
            }
            
    async def add_scan_results_to_knowledge(self, scan_results: Dict[str, Any]):
        """Add scan results to knowledge base"""
        try:
            documents = []
            
            # Convert scan results to documents
            for target, results in scan_results.get("assets", {}).items():
                content = f"""
                Target: {target}
                Scanners Used: {', '.join(results.get('scanners', []))}
                Vulnerabilities Found: {len(results.get('vulnerabilities', []))}
                
                Vulnerability Details:
                """
                
                for vuln in results.get('vulnerabilities', []):
                    content += f"""
                    - {vuln.get('title', 'Unknown')} (Severity: {vuln.get('severity', 'Unknown')})
                      Scanner: {vuln.get('scanner', 'Unknown')}
                      Description: {vuln.get('description', 'No description')}
                    """
                
                doc = Document(
                    page_content=content,
                    metadata={
                        "source": "scan_results",
                        "target": target,
                        "type": "vulnerability_scan",
                        "timestamp": datetime.utcnow().isoformat()
                    }
                )
                documents.append(doc)
            
            # Add to vector store
            if documents:
                split_docs = self.text_splitter.split_documents(documents)
                self.vectorstore.add_documents(split_docs)
                logger.info(f"Added {len(split_docs)} scan result documents to knowledge base")
                
        except Exception as e:
            logger.error(f"Failed to add scan results to knowledge: {str(e)}")
            
    def health_check(self) -> bool:
        """Check if RAG engine is healthy"""
        try:
            return (
                self.embeddings is not None and
                self.vectorstore is not None and
                self.qa_chain is not None
            )
        except Exception:
            return False

class MockEmbeddings:
    """Mock embeddings for testing without OpenAI API"""
    
    def embed_documents(self, texts: List[str]) -> List[List[float]]:
        """Generate mock embeddings"""
        return [[0.1] * 1536 for _ in texts]
    
    def embed_query(self, text: str) -> List[float]:
        """Generate mock embedding for query"""
        return [0.1] * 1536



class MockLLM(LLM):
    def _call(self, prompt: str, stop: Optional[List[str]] = None) -> str:
        return f"Mock response for query: {prompt[:100]}..."

    @property
    def _identifying_params(self) -> Mapping[str, Any]:
        return {}

    @property
    def _llm_type(self) -> str:
        return "mock"

