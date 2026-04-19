import time
import logging
import json
import os
from googleapiclient.errors import HttpError
from modules.gmail_auth import GmailAuthenticator

logger = logging.getLogger(__name__)

class EmailFetcher:
    def __init__(self, processed_db_path="processed_emails.json", poll_interval=30, analysis_callback=None):
        """
        Initializes the Email Fetcher.
        :param processed_db_path: Path to store processed email IDs to prevent duplicates.
        :param poll_interval: Sleep time between polls in seconds.
        :param analysis_callback: Function to call with raw email data.
        """
        self.auth = GmailAuthenticator()
        self.service = self.auth.authenticate()
        self.processed_db_path = processed_db_path
        self.poll_interval = poll_interval
        self.analysis_callback = analysis_callback
        self.processed_ids = self._load_processed_ids()

    def _load_processed_ids(self):
        """Load previously processed email IDs from a local JSON file."""
        if os.path.exists(self.processed_db_path):
            try:
                with open(self.processed_db_path, 'r') as f:
                    return set(json.load(f))
            except Exception as e:
                logger.error(f"Error loading processed DB: {e}")
        return set()

    def _save_processed_id(self, msg_id):
        """Save a newly processed email ID to the local JSON file."""
        self.processed_ids.add(msg_id)
        try:
            with open(self.processed_db_path, 'w') as f:
                json.dump(list(self.processed_ids), f)
        except Exception as e:
            logger.error(f"Error saving processed DB: {e}")

    def fetch_emails(self):
        """
        Fetch new unread emails from the inbox.
        :return: List of message dictionary objects from the Gmail API.
        """
        if not self.service:
            logger.error("Gmail Service is not available.")
            return []

        try:
            # Query for unread emails in the INBOX
            results = self.service.users().messages().list(
                userId='me', 
                q='is:unread in:inbox'
            ).execute()
            
            return results.get('messages', [])
            
        except HttpError as error:
            logger.error(f"An API error occurred during fetch: {error}")
            return []

    def process_new_emails(self):
        """
        Processes newly fetched emails, extracts metadata, marks as read, 
        and updates the processed database.
        """
        messages = self.fetch_emails()
        
        if not messages:
            logger.info("No new emails found.")
            return

        for msg in messages:
            msg_id = msg['id']
            
            # Avoid duplicate processing
            if msg_id in self.processed_ids:
                continue
                
            try:
                # Fetch full metadata
                message_detail = self.service.users().messages().get(
                    userId='me', id=msg_id, format='full'
                ).execute()
                
                snippet = message_detail.get('snippet', '')
                headers = message_detail.get('payload', {}).get('headers', [])
                
                from_email = "Unknown Sender"
                subject = "No Subject"
                timestamp = "Unknown Date"
                auth_results = "None"
                
                for header in headers:
                    if header['name'] == 'From':
                        from_email = header['value']
                    elif header['name'] == 'Subject':
                        subject = header['value']
                    elif header['name'] == 'Date':
                        timestamp = header['value']
                    elif header['name'] == 'Authentication-Results':
                        auth_results = header['value']
                
                # Here is where we would pass this to our phishing analyzer
                logger.info("--- New Email Detected ---")
                logger.info(f"ID: {msg_id}")
                logger.info(f"From: {from_email}")
                logger.info(f"Subject: {subject}")
                logger.info(f"Date: {timestamp}")
                logger.info(f"Auth: {auth_results}")
                logger.info(f"Snippet: {snippet[:150]}...")
                logger.info("--------------------------\n")
                
                # Hand it off to the app analyzer asynchronously/callback
                self._execute_callback(msg_id)
                
                # Save as processed first so we don't loop if modification fails
                self._save_processed_id(msg_id)
                
                try:
                    # Mark as read (Remove UNREAD label)
                    self.service.users().messages().modify(
                        userId='me', id=msg_id,
                        body={'removeLabelIds': ['UNREAD']}
                    ).execute()
                    logger.info(f"Marked email {msg_id} as read.")
                except HttpError as e:
                    logger.warning("Could not remove UNREAD label (missing 'modify' scope in Google Cloud). Email processed successfully regardless!")
                
            except HttpError as error:
                logger.error(f"An error occurred fetching details for {msg_id}: {error}")
                
    def _execute_callback(self, msg_id):
        if not self.analysis_callback: return
        try:
            # Replaced 'raw' with 'full' to properly extract payload arrays natively.
            full_msg = self.service.users().messages().get(userId='me', id=msg_id, format='full').execute()
            self.analysis_callback(msg_id, full_msg)
        except Exception as e:
            logger.error(f"Failed to execute callback for {msg_id}: {e}")

    def start_monitoring(self):
        """Starts the infinite polling loop."""
        logger.info(f"Starting real-time Gmail monitoring. Polling every {self.poll_interval} seconds...")
        
        if not self.service:
            logger.error("Failed to start monitoring: Authentication failed.")
            return
            
        try:
            while True:
                self.process_new_emails()
                time.sleep(self.poll_interval)
        except KeyboardInterrupt:
            logger.info("Monitoring stopped by user.")

if __name__ == "__main__":
    # Setup basic logging to see output in terminal
    logging.basicConfig(level=logging.INFO, format='[%(asctime)s] %(levelname)s - %(message)s')
    
    # Instantiate and start the fetcher
    fetcher = EmailFetcher(poll_interval=20)  # poll every 20 seconds
    fetcher.start_monitoring()
