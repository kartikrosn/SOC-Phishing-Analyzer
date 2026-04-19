import os
import tempfile
import json
import threading
from dotenv import load_dotenv

from flask import Flask, request, render_template, jsonify, send_file
from werkzeug.utils import secure_filename

from modules.parser import EmailParser
from modules.header_analysis import HeaderAnalyzer
from modules.ioc_extractor import IOCExtractor
from modules.threat_intel import ThreatIntel
from modules.risk_scoring import RiskScorer
from modules.report_generator import ReportGenerator

# New production insertions
from modules.database import Database
from modules.logger import setup_logger
from modules.email_fetcher import EmailFetcher
from modules.attachment_analyzer import AttachmentAnalyzer

# Load env variables
load_dotenv()

app = Flask(__name__)
app.config['UPLOAD_FOLDER'] = 'uploads'
os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

logger = setup_logger("app", "app.log")
db = Database()
ti = ThreatIntel()

# Optional: Ensure Gmail OAuth finishes in main thread before spawning bg
fetcher = None
auth_service = None

def run_analysis_pipeline(email_data, source, is_json=False) -> dict:
    """Core analysis logic moved to a helper so both HTTP and IMAP can use it."""
    
    if is_json:
        # We got format='full' straight from Gmail API
        payload_headers = email_data.get('payload', {}).get('headers', [])
        
        headers_dict = {}
        metadata = {'subject': 'Unknown Subject', 'from': 'Unknown Sender', 'to': 'Unknown Receiver', 'date': 'Unknown Date', 'message_id': 'Unknown ID'}
        
        for header in payload_headers:
            h_name = header['name'].lower()
            h_value = header['value']
            if h_name not in headers_dict:
                headers_dict[h_name] = []
            headers_dict[h_name].append(h_value)
            
            # Map Metadata
            if h_name == 'subject': metadata['subject'] = h_value
            elif h_name == 'from': metadata['from'] = h_value
            elif h_name == 'to': metadata['to'] = h_value
            elif h_name == 'date': metadata['date'] = h_value
            elif h_name == 'message-id': metadata['message_id'] = h_value
            
        snippet = email_data.get('snippet', '')
        
        parsed_data = {
            "metadata": metadata,
            "headers": headers_dict,
            "body": snippet, # Extract full body later if needed, using snippet for basic IOC
            "attachments": []
        }
    else:
        parser = EmailParser(raw_text=email_data)
        try:
            parsed_data = parser.parse()
            # Convert single string headers to arrays to normalize them for HeaderAnalyzer
            for k, v in list(parsed_data["headers"].items()):
                parsed_data["headers"][k] = [v] if not isinstance(v, list) else v
        except Exception as e:
            logger.error(f"Failed to parse email: {e}")
            return {}

    header_analyzer = HeaderAnalyzer(parsed_data["headers"])
    header_results = header_analyzer.analyze()
    
    import json
    full_text = json.dumps(parsed_data["headers"]) + "\n" + str(parsed_data.get("body", ""))
    ioc_extractor = IOCExtractor(full_text)
    ioc_results = ioc_extractor.extract()
    ti_results = ti.analyze_iocs(ioc_results)
    
    # Process Attachments if service available (only works correctly on fetched items today unless extended)
    att_results = []
    if source.startswith("gmail_id:") and auth_service:
        msg_id = source.split(":")[1]
        try:
            att_analyzer = AttachmentAnalyzer(auth_service)
            att_results = att_analyzer.extract_attachments_from_message(msg_id)
            
            for att in att_results:
                if att.get("security_flags"):
                    ioc_results.setdefault("suspicious_flags", []).extend(att["security_flags"])
                vt = att.get("threat_intel", {}).get("VirusTotal", {})
                if vt.get("status") == "malicious":
                    ti_results["summary_risk"] += 40
                elif vt.get("status") == "suspicious":
                    ti_results["summary_risk"] += 15
        except Exception as e:
            logger.error(f"Attachment processing fail: {e}")

    scorer = RiskScorer(header_results, ioc_results, ti_results)
    score_results = scorer.calculate()
    
    analysis_data = {
        "metadata": parsed_data["metadata"],
        "headers": header_results,
        "iocs": ioc_results,
        "attachments": att_results,
        "threat_intel": ti_results,
        "risk_assessment": score_results
    }
    
    # Store to Database
    db.store_analysis(source, parsed_data["metadata"], score_results, analysis_data)
    return analysis_data

def background_fetch_callback(msg_id, full_msg):
    """Callback hit by the EmailFetcher thread"""
    logger.info(f"Background thread processing {msg_id}")
    run_analysis_pipeline(full_msg, f"gmail_id:{msg_id}", is_json=True)

def start_background_monitor():
    try:
        global fetcher, auth_service
        fetcher = EmailFetcher(analysis_callback=background_fetch_callback)
        auth_service = fetcher.service
        if auth_service:
            thread = threading.Thread(target=fetcher.start_monitoring, daemon=True)
            thread.start()
            logger.info("Background Email Monitor Thread Spawned.")
        else:
            logger.warning("Could not start background thread. Gmail auth fail.")
    except Exception as e:
        logger.error(f"Monitor init error: {e}")

@app.route('/')
def index():
    # Load recent emails for the dashboard
    recent_emails = db.get_recent_analyses(limit=50)
    return render_template('index.html', recent_emails=recent_emails)

@app.route('/analyze', methods=['POST'])
def analyze():
    file = request.files.get('file')
    raw_text = request.form.get('raw_text', '').strip()
    
    if not file and not raw_text:
        return "No input provided", 400
        
    analysis_data = {}
    
    if file and file.filename:
        filename = secure_filename(file.filename)
        filepath = os.path.join(app.config['UPLOAD_FOLDER'], filename)
        file.save(filepath)
        with open(filepath, 'rb') as f:
            analysis_data = run_analysis_pipeline(f.read(), f"upload:{filename}")
        os.remove(filepath)
    elif raw_text:
        analysis_data = run_analysis_pipeline(raw_text.encode('utf-8'), f"raw_text:{hash(raw_text)}")

    if not analysis_data:
        return "Failed to parse input", 500

    export_format = request.form.get('export')
    if export_format == 'json':
        return jsonify(analysis_data)
    elif export_format == 'txt':
        rg = ReportGenerator(analysis_data)
        txt = rg.generate_txt()
        tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".txt")
        tmp.write(txt.encode('utf-8'))
        tmp.close()
        return send_file(tmp.name, as_attachment=True, download_name="report.txt")
        
    return render_template('result.html', data=analysis_data)

if __name__ == '__main__':
    # Initialize background process before starting web loop
    start_background_monitor()
    app.run(debug=True, port=5000, use_reloader=False) # Disable reloader so we don't duplicate threads

