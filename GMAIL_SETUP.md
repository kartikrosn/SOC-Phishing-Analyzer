# Gmail API Setup Guide

This guide explains how to set up the Gmail API for real-time email polling using OAuth 2.0.

## Step 1: Enable the Gmail API in Google Cloud Console

1. Go to the [Google Cloud Console](https://console.cloud.google.com/).
2. Create a new project (e.g., "Phishing Analyzer SOC").
3. In the sidebar, navigate to **APIs & Services > Library**.
4. Search for **Gmail API** and click **Enable**.

## Step 2: Configure the OAuth Consent Screen

1. Navigate to **APIs & Services > OAuth consent screen**.
2. Choose **External** (or **Internal** if using a Google Workspace account) and click **Create**.
3. Fill in the required fields:
   - App name (e.g., "Phishing Analyzer")
   - User support email
   - Developer contact email
4. Click **Save and Continue** until you reach the **Scopes** section.
5. Click **Add or Remove Scopes**. Search for and select:
   - `https://www.googleapis.com/auth/gmail.readonly`
6. Click **Update**, then **Save and Continue**.
7. If your app is set to **External** and in "Testing" mode, add your Gmail address as a **Test User**.

## Step 3: Create OAuth 2.0 Credentials

1. Navigate to **APIs & Services > Credentials**.
2. Click **+ Create Credentials** at the top and select **OAuth client ID**.
3. Select **Desktop app** as the Application type.
4. Give it a name (e.g., "Python Auth Client") and click **Create**.
5. Once created, click the **Download JSON** button (the download icon).
6. Rename the downloaded file to `credentials.json` and move it into your `phishing_analyzer` project directory next to `gmail_auth.py`.

## Step 4: Install Required Packages

In your terminal, activate your virtual environment (if any) and run the following command to install the necessary Google client libraries:

```bash
pip install --upgrade google-api-python-client google-auth-httplib2 google-auth-oauthlib
```

## Step 5: Run Authentication

1. Execute the authentication script:
   ```bash
   python modules/gmail_auth.py
   ```
2. A browser window will open asking you to log into your Google Account.
3. You will see a warning "Google hasn't verified this app" (since it's your local code). Click **Advanced** and then **Go to [App Name] (unsafe)**.
4. Check the box to grant read access to your emails and click **Continue**.
5. The script will generate a `token.json` file in your root directory. This token will automatically be refreshed by the script in the future without needing you to log in repeatedly.
