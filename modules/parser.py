import email
from email import policy
from bs4 import BeautifulSoup
import quopri

class EmailParser:
    def __init__(self, eml_path=None, raw_text=None):
        if eml_path:
            with open(eml_path, 'rb') as f:
                self.msg = email.message_from_binary_file(f, policy=policy.default)
        elif raw_text:
            if isinstance(raw_text, str):
                self.msg = email.message_from_string(raw_text, policy=policy.default)
            else:
                self.msg = email.message_from_bytes(raw_text, policy=policy.default)
        else:
            raise ValueError("Must provide eml_path or raw_text")
            
        self.parsed_data = {
            "metadata": {},
            "headers": {},
            "body": "",
            "attachments": []
        }
        
    def parse(self):
        # Extract headers
        for k, v in self.msg.items():
            self.parsed_data["headers"][k] = v
            
        self.parsed_data["metadata"] = {
            "subject": self.msg.get("Subject", "No Subject"),
            "from": self.msg.get("From", "Unknown Sender"),
            "to": self.msg.get("To", "Unknown Receiver"),
            "date": self.msg.get("Date", "Unknown Date"),
            "message_id": self.msg.get("Message-ID", "Unknown ID")
        }
        
        body_parts = []
        for part in self.msg.walk():
            content_type = part.get_content_type()
            content_disposition = str(part.get("Content-Disposition"))

            if content_type == "text/plain" and "attachment" not in content_disposition:
                try:
                    payload = part.get_payload(decode=True)
                    if payload:
                        body_parts.append(payload.decode(part.get_content_charset('utf-8') or 'utf-8', errors='replace'))
                except Exception as e:
                    pass
            elif content_type == "text/html" and "attachment" not in content_disposition:
                try:
                    payload = part.get_payload(decode=True)
                    if payload:
                        html = payload.decode(part.get_content_charset('utf-8') or 'utf-8', errors='replace')
                        soup = BeautifulSoup(html, "html.parser")
                        body_parts.append(soup.get_text(separator='\n'))
                except Exception as e:
                    pass
            elif "attachment" in content_disposition or part.get_filename():
                filename = part.get_filename()
                if filename:
                    self.parsed_data["attachments"].append({
                        "filename": filename,
                        "content_type": content_type,
                        "size": len(part.get_payload(decode=True) or b"")
                    })
                    
        self.parsed_data["body"] = "\n".join(body_parts)
        return self.parsed_data
