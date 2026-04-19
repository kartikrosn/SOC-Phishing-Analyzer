import os.path
import logging
from google.auth.transport.requests import Request
from google.oauth2.credentials import Credentials
from google_auth_oauthlib.flow import InstalledAppFlow
from googleapiclient.discovery import build
from googleapiclient.errors import HttpError

logger = logging.getLogger(__name__)

# If modifying these scopes, delete the file token.json.
# We only need read access for analysis purposes.
SCOPES = ['https://www.googleapis.com/auth/gmail.readonly']

class GmailAuthenticator:
    def __init__(self, credentials_path="credentials.json", token_path="token.json"):
        self.credentials_path = credentials_path
        self.token_path = token_path
        self.creds = None
        
    def authenticate(self):
        """
        Authenticate the user and return the Gmail API service.
        Handles token generation and automatic refreshing.
        """
        # The file token.json stores the user's access and refresh tokens, and is
        # created automatically when the authorization flow completes for the first time.
        if os.path.exists(self.token_path):
            self.creds = Credentials.from_authorized_user_file(self.token_path, SCOPES)
            
        # If there are no (valid) credentials available, let the user log in.
        if not self.creds or not self.creds.valid:
            if self.creds and self.creds.expired and self.creds.refresh_token:
                try:
                    logger.info("Access token expired, refreshing...")
                    self.creds.refresh(Request())
                except Exception as e:
                    logger.error(f"Failed to refresh token: {e}")
                    self.creds = None
            
            # If we couldn't refresh, or there were no credentials, start OAuth flow
            if not self.creds:
                if not os.path.exists(self.credentials_path):
                    raise FileNotFoundError(
                        f"Missing '{self.credentials_path}'. "
                        "Please download it from Google Cloud Console as described in GMAIL_SETUP.md."
                    )
                
                logger.info("Initiating browser OAuth 2.0 flow...")
                flow = InstalledAppFlow.from_client_secrets_file(self.credentials_path, SCOPES)
                self.creds = flow.run_local_server(port=0)
                
            # Save the credentials for the next run
            with open(self.token_path, 'w') as token:
                token.write(self.creds.to_json())
                logger.info(f"Token saved successfully to {self.token_path}")

        try:
            # Build and return the service
            service = build('gmail', 'v1', credentials=self.creds)
            return service
        except HttpError as error:
            logger.error(f"An error occurred building Gmail service: {error}")
            return None

    def test_connection(self):
        """Test the connection by fetching a few recent emails."""
        service = self.authenticate()
        if not service:
            print("Failed to authenticate.")
            return

        try:
            print("Successfully authenticated. Fetching latest 3 messages...")
            # Call the Gmail API
            results = service.users().messages().list(userId='me', maxResults=3).execute()
            messages = results.get('messages', [])

            if not messages:
                print('No messages found.')
                return
                
            for msg in messages:
                # Fetch detailed message metadata (including subject and snippet)
                message = service.users().messages().get(
                    userId='me', id=msg['id'], format='metadata', metadataHeaders=['Subject', 'From']
                ).execute()
                
                snippet = message.get('snippet', '')
                headers = message.get('payload', {}).get('headers', [])
                
                subject = next((header['value'] for header in headers if header['name'] == 'Subject'), "No Subject")
                sender = next((header['value'] for header in headers if header['name'] == 'From'), "Unknown")
                
                print(f"- From: {sender}")
                print(f"  Subject: {subject}")
                print(f"  Snippet: {snippet[:100]}...\n")

        except HttpError as error:
            print(f'An API error occurred: {error}')
            
if __name__ == '__main__':
    logging.basicConfig(level=logging.INFO)
    # Run the test function if executed directly
    auth = GmailAuthenticator(
        credentials_path="../credentials.json", # Adjust path if running from modules folder
        token_path="../token.json"
    )
    auth.test_connection()
