import os
import hashlib
import base64
import logging
import requests
from googleapiclient.errors import HttpError

logger = logging.getLogger(__name__)

class AttachmentAnalyzer:
    def __init__(self, service, download_dir="downloads"):
        """
        Initializes the Attachment Analyzer.
        :param service: Authenticated Gmail API service object.
        :param download_dir: Directory to store downloaded attachments.
        """
        self.service = service
        self.download_dir = download_dir
        self.dangerous_extensions = {'.exe', '.js', '.bat', '.scr', '.zip', '.vbs', '.cmd', '.ps1'}
        self.vt_api_key = os.environ.get("VT_API_KEY", "ENTER_YOUR_VIRUSTOTAL_KEY_HERE")
        
        # Ensure download directory exists
        os.makedirs(self.download_dir, exist_ok=True)

    def extract_attachments_from_message(self, message_id):
        """
        Scans a Gmail message payload for attachments and initiates the analysis pipeline.
        :param message_id: The ID of the message to analyze.
        :return: A list of analysis results for each attachment.
        """
        attachment_results = []
        try:
            message = self.service.users().messages().get(userId='me', id=message_id).execute()
            parts = message.get('payload', {}).get('parts', [])
            
            # Message might be multipart or single part; standardizing to a list to check.
            # Handle nested parts recursively if needed, but for simplicity we check the first level of parts.
            def find_attachments(parts_list):
                found = []
                for part in parts_list:
                    if part.get('filename') and part.get('body', {}).get('attachmentId'):
                        found.append(part)
                    if 'parts' in part:
                        found.extend(find_attachments(part['parts']))
                return found

            attachments = find_attachments(parts)

            if not attachments:
                return []

            for att in attachments:
                file_name = att['filename']
                att_id = att['body']['attachmentId']
                size = att['body'].get('size', 0)
                
                # Basic size limit check (e.g., skip files > 20MB to avoid VT upload limits / memory issues)
                if size > 20 * 1024 * 1024:
                    logger.warning(f"Skipping attachment {file_name} due to size ({size} bytes).")
                    attachment_results.append({
                        "filename": file_name,
                        "error": "File too large for automated analysis",
                        "size": size
                    })
                    continue

                analysis = self._process_single_attachment(message_id, file_name, att_id)
                attachment_results.append(analysis)

            return attachment_results

        except HttpError as error:
            logger.error(f"Gmail API Error extracting attachments: {error}")
            return [{"error": f"API Error: {error}"}]
        except Exception as e:
            logger.error(f"Error extracting attachments: {e}")
            return [{"error": str(e)}]

    def _process_single_attachment(self, message_id, file_name, att_id):
        """Internal logic to handle a single attachment download and analysis."""
        result = {
            "filename": file_name,
            "security_flags": [],
            "hashes": {},
            "threat_intel": {}
        }

        # 1. Check Extensions
        ext = os.path.splitext(file_name)[1].lower()
        if ext in self.dangerous_extensions:
            result["security_flags"].append(f"Dangerous extension found: {ext}")
            
        # Detect double extensions (e.g., invoice.pdf.exe)
        parts = file_name.split('.')
        if len(parts) > 2:
            second_to_last = f".{parts[-2].lower()}"
            last = f".{parts[-1].lower()}"
            # If the actual extension is dangerous and masquerading
            if last in self.dangerous_extensions:
                result["security_flags"].append(f"Double extension detected masquerading as {second_to_last}: {file_name}")

        # 2. Download and Hash
        file_path = self.download_attachment(message_id, att_id, file_name)
        if file_path:
            hashes = self.generate_hash(file_path)
            result["hashes"] = hashes
            
            # 3. Threat Intel Check
            if "sha256" in hashes:
                vt_result = self.check_virustotal(hashes["sha256"])
                result["threat_intel"]["VirusTotal"] = vt_result
                
            # Optionally clean up file to save space after hashing
            # os.remove(file_path) 
        else:
            result["error"] = "Failed to download attachment."
            
        return result

    def download_attachment(self, message_id, attachment_id, file_name):
        """
        Downloads a specific attachment via the Gmail API and saves it locally.
        :return: Path to the downloaded file, or None if failed.
        """
        try:
            attachment_obj = self.service.users().messages().attachments().get(
                userId='me', messageId=message_id, id=attachment_id
            ).execute()
            
            file_data = base64.urlsafe_b64decode(attachment_obj['data'].encode('UTF-8'))
            
            # Sanitize filename just in case
            safe_name = "".join([c for c in file_name if c.isalpha() or c.isdigit() or c in (' ', '.', '_', '-')]).rstrip()
            file_path = os.path.join(self.download_dir, safe_name)
            
            with open(file_path, 'wb') as f:
                f.write(file_data)
                
            logger.info(f"Successfully downloaded attachment: {file_path}")
            return file_path
            
        except HttpError as error:
            logger.error(f"Gmail API Error downloading attachment {file_name}: {error}")
            return None
        except Exception as e:
            logger.error(f"Failed to save attachment {file_name}: {e}")
            return None

    def generate_hash(self, file_path):
        """
        Generates MD5 and SHA256 hashes for a given file.
        """
        md5_hash = hashlib.md5()
        sha256_hash = hashlib.sha256()

        try:
            with open(file_path, "rb") as f:
                # Read in chunks to handle large files efficiently
                for byte_block in iter(lambda: f.read(4096), b""):
                    md5_hash.update(byte_block)
                    sha256_hash.update(byte_block)
                    
            return {
                "md5": md5_hash.hexdigest(),
                "sha256": sha256_hash.hexdigest()
            }
        except Exception as e:
            logger.error(f"Error generating hash for {file_path}: {e}")
            return {}

    def check_virustotal(self, file_hash):
        """
        Queries the VirusTotal v3 API using a file hash.
        """
        if not self.vt_api_key or self.vt_api_key == "ENTER_YOUR_VIRUSTOTAL_KEY_HERE":
            return {"error": "Missing VirusTotal API Key", "status": "unknown"}

        try:
            url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
            headers = {"x-apikey": self.vt_api_key}
            response = requests.get(url, headers=headers, timeout=5)
            
            if response.status_code == 200:
                stats = response.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                malicious = stats.get("malicious", 0)
                suspicious = stats.get("suspicious", 0)
                
                status = "clean"
                if malicious > 0:
                    status = "malicious"
                elif suspicious > 0:
                    status = "suspicious"
                    
                return {
                    "status": status,
                    "malicious_hits": malicious,
                    "suspicious_hits": suspicious
                }
            elif response.status_code == 404:
                return {"status": "unknown", "note": "Hash not found in VirusTotal database"}
            elif response.status_code == 401:
                return {"error": "Invalid API Key", "status": "unknown"}
            elif response.status_code == 429:
                return {"error": "Rate limited", "status": "unknown"}
            else:
                return {"error": f"HTTP {response.status_code}", "status": "unknown"}
                
        except requests.exceptions.Timeout:
            logger.error("VirusTotal API request timed out.")
            return {"error": "Timeout", "status": "unknown"}
        except Exception as e:
            logger.error(f"VT Hash error: {e}")
            return {"error": str(e), "status": "unknown"}
