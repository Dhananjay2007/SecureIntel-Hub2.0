import hashlib
import json
import uuid
from datetime import datetime
from typing import Dict, Any, Optional, List
import logging
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.fernet import Fernet
import base64
import os

logger = logging.getLogger(__name__)

class ProvenanceManager:
    """Manages cryptographic provenance and tamper-proof certificates"""
    
    def __init__(self, key_storage_path: str = "./data/keys"):
        self.key_storage_path = Path(key_storage_path)
        self.key_storage_path.mkdir(parents=True, exist_ok=True)
        
        # Initialize or load keys
        self.private_key = None
        self.public_key = None
        self._load_or_generate_keys()
        
    def _load_or_generate_keys(self):
        """Load existing keys or generate new ones"""
        private_key_path = self.key_storage_path / "private_key.pem"
        public_key_path = self.key_storage_path / "public_key.pem"
        
        try:
            if private_key_path.exists() and public_key_path.exists():
                # Load existing keys
                with open(private_key_path, 'rb') as f:
                    self.private_key = serialization.load_pem_private_key(
                        f.read(),
                        password=None
                    )
                
                with open(public_key_path, 'rb') as f:
                    self.public_key = serialization.load_pem_public_key(f.read())
                    
                logger.info("Loaded existing cryptographic keys")
            else:
                # Generate new keys
                self._generate_new_keys()
                
        except Exception as e:
            logger.error(f"Failed to load keys: {str(e)}")
            self._generate_new_keys()
            
    def _generate_new_keys(self):
        """Generate new RSA key pair"""
        try:
            # Generate private key
            self.private_key = rsa.generate_private_key(
                public_exponent=65537,
                key_size=2048
            )
            
            # Get public key
            self.public_key = self.private_key.public_key()
            
            # Save keys
            private_pem = self.private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption()
            )
            
            public_pem = self.public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo
            )
            
            # Write to files
            with open(self.key_storage_path / "private_key.pem", 'wb') as f:
                f.write(private_pem)
                
            with open(self.key_storage_path / "public_key.pem", 'wb') as f:
                f.write(public_pem)
                
            logger.info("Generated new RSA key pair")
            
        except Exception as e:
            logger.error(f"Failed to generate keys: {str(e)}")
            raise
            
    def calculate_file_hash(self, file_path: str, algorithm: str = "SHA256") -> str:
        """Calculate cryptographic hash of file"""
        try:
            hash_algo = getattr(hashlib, algorithm.lower())()
            
            with open(file_path, 'rb') as f:
                for chunk in iter(lambda: f.read(4096), b""):
                    hash_algo.update(chunk)
                    
            return hash_algo.hexdigest()
            
        except Exception as e:
            logger.error(f"Failed to calculate file hash: {str(e)}")
            raise
            
    def sign_data(self, data: bytes) -> str:
        """Create digital signature for data"""
        try:
            signature = self.private_key.sign(
                data,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH
                ),
                hashes.SHA256()
            )
            
            return base64.b64encode(signature).decode('utf-8')
            
        except Exception as e:
            logger.error(f"Failed to sign data: {str(e)}")
            raise
            
    def verify_signature(self, data: bytes, signature: str) -> bool:
        """Verify digital signature"""
        try:
            signature_bytes = base64.b64decode(signature.encode('utf-8'))
            
            self.public_key.verify(
                signature_bytes,
                data,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH
                ),
                hashes.SHA256()
            )
            
            return True
            
        except Exception as e:
            logger.debug(f"Signature verification failed: {str(e)}")
            return False
            
    async def generate_certificate(
        self,
        report_path: str,
        scan_ids: List[str],
        requester_token: str,
        metadata: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """Generate tamper-proof provenance certificate"""
        try:
            # Calculate file hash
            content_hash = self.calculate_file_hash(report_path)
            
            # Create certificate data
            cert_data = {
                "certificate_id": str(uuid.uuid4()),
                "report_path": report_path,
                "scan_ids": scan_ids,
                "content_hash": content_hash,
                "hash_algorithm": "SHA256",
                "timestamp": datetime.utcnow().isoformat(),
                "requester": hashlib.sha256(requester_token.encode()).hexdigest()[:16],
                "metadata": metadata or {},
                "version": "1.0"
            }
            
            # Convert to bytes for signing
            cert_json = json.dumps(cert_data, sort_keys=True)
            cert_bytes = cert_json.encode('utf-8')
            
            # Create digital signature
            digital_signature = self.sign_data(cert_bytes)
            
            # Add signature to certificate
            certificate = {
                **cert_data,
                "digital_signature": digital_signature,
                "public_key_fingerprint": self._get_public_key_fingerprint()
            }
            
            # Save certificate
            cert_path = self._save_certificate(certificate)
            
            logger.info(f"Generated provenance certificate: {certificate['certificate_id']}")
            
            return {
                "certificate_id": certificate["certificate_id"],
                "certificate_path": cert_path,
                "digital_signature": digital_signature,
                "content_hash": content_hash,
                "timestamp": cert_data["timestamp"]
            }
            
        except Exception as e:
            logger.error(f"Failed to generate certificate: {str(e)}")
            raise
            
    def _get_public_key_fingerprint(self) -> str:
        """Get public key fingerprint"""
        try:
            public_pem = self.public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo
            )
            
            fingerprint = hashlib.sha256(public_pem).hexdigest()[:16]
            return fingerprint
            
        except Exception as e:
            logger.error(f"Failed to get public key fingerprint: {str(e)}")
            return "unknown"
            
    def _save_certificate(self, certificate: Dict[str, Any]) -> str:
        """Save certificate to file"""
        try:
            cert_filename = f"cert_{certificate['certificate_id']}.json"
            cert_path = self.key_storage_path / cert_filename
            
            with open(cert_path, 'w') as f:
                json.dump(certificate, f, indent=2)
                
            return str(cert_path)
            
        except Exception as e:
            logger.error(f"Failed to save certificate: {str(e)}")
            raise
            
    async def verify_certificate(self, cert_path: str, report_path: str) -> Dict[str, Any]:
        """Verify provenance certificate"""
        try:
            # Load certificate
            with open(cert_path, 'r') as f:
                certificate = json.load(f)
                
            # Extract signature
            signature = certificate.pop("digital_signature")
            public_key_fingerprint = certificate.pop("public_key_fingerprint", "")
            
            # Verify signature
            cert_json = json.dumps(certificate, sort_keys=True)
            cert_bytes = cert_json.encode('utf-8')
            
            signature_valid = self.verify_signature(cert_bytes, signature)
            
            # Verify file hash
            current_hash = self.calculate_file_hash(report_path)
            hash_valid = current_hash == certificate["content_hash"]
            
            # Verify public key fingerprint
            current_fingerprint = self._get_public_key_fingerprint()
            key_valid = current_fingerprint == public_key_fingerprint
            
            verification_result = {
                "certificate_id": certificate["certificate_id"],
                "signature_valid": signature_valid,
                "hash_valid": hash_valid,
                "key_valid": key_valid,
                "overall_valid": signature_valid and hash_valid and key_valid,
                "timestamp": certificate["timestamp"],
                "scan_ids": certificate["scan_ids"],
                "verification_time": datetime.utcnow().isoformat()
            }
            
            logger.info(f"Certificate verification: {verification_result['overall_valid']}")
            
            return verification_result
            
        except Exception as e:
            logger.error(f"Failed to verify certificate: {str(e)}")
            return {
                "certificate_id": "unknown",
                "signature_valid": False,
                "hash_valid": False,
                "key_valid": False,
                "overall_valid": False,
                "error": str(e)
            }
            
    def generate_device_dna(self, asset_info: Dict[str, Any]) -> str:
        """Generate unique device DNA fingerprint"""
        try:
            # Extract stable device characteristics
            dna_components = [
                asset_info.get("hostname", ""),
                asset_info.get("ip_address", ""),
                asset_info.get("mac_address", ""),
                asset_info.get("operating_system", ""),
                str(asset_info.get("ports", [])),
                str(asset_info.get("services", []))
            ]
            
            # Create composite fingerprint
            dna_string = "|".join(dna_components)
            dna_hash = hashlib.sha256(dna_string.encode()).hexdigest()
            
            return dna_hash[:32]  # 32-character DNA
            
        except Exception as e:
            logger.error(f"Failed to generate device DNA: {str(e)}")
            return hashlib.sha256(str(asset_info).encode()).hexdigest()[:32]
            
    def encrypt_sensitive_data(self, data: str, password: str) -> str:
        """Encrypt sensitive data using password-based encryption"""
        try:
            # Generate salt
            salt = os.urandom(16)
            
            # Derive key from password
            kdf = PBKDF2HMAC(
                algorithm=hashes.SHA256(),
                length=32,
                salt=salt,
                iterations=100000,
            )
            key = base64.urlsafe_b64encode(kdf.derive(password.encode()))
            
            # Encrypt data
            fernet = Fernet(key)
            encrypted_data = fernet.encrypt(data.encode())
            
            # Combine salt and encrypted data
            result = base64.b64encode(salt + encrypted_data).decode()
            
            return result
            
        except Exception as e:
            logger.error(f"Failed to encrypt data: {str(e)}")
            raise
            
    def decrypt_sensitive_data(self, encrypted_data: str, password: str) -> str:
        """Decrypt sensitive data using password"""
        try:
            # Decode and separate salt and data
            combined = base64.b64decode(encrypted_data.encode())
            salt = combined[:16]
            encrypted = combined[16:]
            
            # Derive key from password
            kdf = PBKDF2HMAC(
                algorithm=hashes.SHA256(),
                length=32,
                salt=salt,
                iterations=100000,
            )
            key = base64.urlsafe_b64encode(kdf.derive(password.encode()))
            
            # Decrypt data
            fernet = Fernet(key)
            decrypted_data = fernet.decrypt(encrypted)
            
            return decrypted_data.decode()
            
        except Exception as e:
            logger.error(f"Failed to decrypt data: {str(e)}")
            raise

